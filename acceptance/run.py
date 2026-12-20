#!/usr/bin/env python3
"""Run the phase-1 acceptance cases and report which boundaries each run actually crossed.

Usage:
  python3 -I acceptance/run.py [--provider fixture|command] [--case all|success|deny|lost_reply]
                               [--require-integration] [--report OUT.json] [--keep]

Providers:
  fixture  Reads fixtures/<case>.json. It checks that the trace has the right shape (schema v1
           and the case's checks), and it counts every boundary as crossed by a fixture,
           whatever the file says about itself. A fixture can never satisfy an integration case.
  command  Runs the scenario command in acceptance/command.json once per case, in a fresh
           private directory (mode 0700), with CAT_BIND=127.0.0.1, and reads the evidence it
           writes there. A boundary counts as crossed by checked code only if the evidence says
           so AND names a driver whose executable and verdict, hashed now by this script, match
           the SHA-256s that the evidence gives. Fixture entropy or clocks, a dirty revision, or
           a missing driver all make a case fail integration.

Exit status: 0 when every requested case's trace passes (and, with --require-integration,
every case is an integration pass); 1 when a case fails; 2 on bad usage; 3 when the command
provider's scenario is not built yet.

This script binds no socket and touches no trust store. It runs no donor code.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "evidence"))

import cases  # noqa: E402
import validate  # noqa: E402

FIXTURES = os.path.join(ROOT, "fixtures")
COMMAND_CONFIG = os.path.join(HERE, "command.json")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Run:
    def __init__(self, case, provider):
        self.case = case
        self.provider = provider
        self.evidence = None
        self.error = None            # evidence missing or invalid
        self.trace = None            # cases.Findings
        self.crossed = {}            # boundary -> "fixture" | "external" | "checked" | "unattested" | "not_crossed"
        self.integration_problems = []

    @property
    def trace_ok(self):
        return self.error is None and self.trace is not None and self.trace.ok

    @property
    def integration_ok(self):
        required = cases.REQUIRED_BOUNDARIES[self.case]
        return (self.trace_ok and not self.integration_problems
                and all(self.crossed.get(b) == "checked" for b in required))


def evaluate(run, raw):
    try:
        run.evidence = validate.validate_bytes(raw)
    except validate.Invalid as e:
        run.error = f"evidence invalid: {e}"
        return
    run.trace = cases.CASES[run.case](run.evidence)
    if run.evidence["outcome"]["case"] != run.case:
        run.trace.failures.append("evidence_outcome_names_another_case")


def attest_fixture(run):
    """Provenance comes from the provider: a fixture crosses no real boundary."""
    for b in cases.BOUNDARIES:
        run.crossed[b] = "fixture"
    if run.evidence is not None:
        claimed = [e["id"] for e in run.evidence["boundaries"] if e["crossed_by"] == "checked"]
        if claimed:
            run.integration_problems.append(
                f"fixture claims checked boundaries {claimed}; ignored, provider is fixture")
    run.integration_problems.append("provider_is_fixture")


def attest_command(run, config):
    ev = run.evidence
    if ev is None:
        for b in cases.BOUNDARIES:
            run.crossed[b] = "not_crossed"
        return
    if ev["run"]["provider"] != "command":
        run.integration_problems.append("evidence_provider_is_not_command")
    if ev["run"]["fixture"]["entropy"] or ev["run"]["fixture"]["clock"]:
        run.integration_problems.append("fixture_entropy_or_clock_in_run")
    dirty = [r["repo"] for r in ev["run"]["revisions"] if not r["clean"]]
    if dirty:
        run.integration_problems.append(f"dirty_revisions {dirty}")
    hashes = {}
    for role, d in config.get("drivers", {}).items():
        exe = os.path.join(ROOT, d["executable"])
        verdict = os.path.join(ROOT, d["verdict"])
        if os.path.isfile(exe) and os.path.isfile(verdict):
            hashes[role] = (sha256_file(exe), sha256_file(verdict))
    by_id = {e["id"]: e for e in ev["boundaries"]}
    for b in cases.BOUNDARIES:
        e = by_id.get(b)
        if e is None:
            run.crossed[b] = "not_crossed"
        elif e["crossed_by"] == "checked":
            want = hashes.get(e.get("driver"))
            got = (e.get("driver_sha256"), e.get("verdict_sha256"))
            run.crossed[b] = "checked" if want is not None and want == got else "unattested"
        else:
            run.crossed[b] = e["crossed_by"]


def run_fixture(case):
    run = Run(case, "fixture")
    path = os.path.join(FIXTURES, f"{case}.json")
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        run.error = f"fixture unreadable: {e}"
        attest_fixture(run)
        return run
    evaluate(run, raw)
    attest_fixture(run)
    return run


def load_command_config():
    with open(COMMAND_CONFIG, "rb") as f:
        return json.load(f)


def run_command(case, config, keep):
    run = Run(case, "command")
    argv0 = os.path.join(ROOT, config["command"][0])
    if not os.path.isfile(argv0):
        run.error = f"not built: {config['command'][0]}"
        attest_command(run, config)
        return run
    run_dir = tempfile.mkdtemp(prefix=f"cat-{case}-")   # 0700, private to this run
    try:
        out = os.path.join(run_dir, "evidence.json")
        subst = {"case": case, "run_dir": run_dir, "out": out}
        argv = [argv0] + [a.format(**subst) for a in config["command"][1:]]
        slice_ = os.environ.get("CAT_SLICE", "8-15")
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": run_dir,
            "TMPDIR": run_dir,
            "CAT_RUN_DIR": run_dir,
            "CAT_CASE": case,
            "CAT_BIND": "127.0.0.1",
        }
        try:
            with open(os.path.join(run_dir, "stderr.log"), "wb") as errlog:
                subprocess.run(["nice", "-n", "19", "taskset", "-c", slice_] + argv, cwd=ROOT, env=env,
                               timeout=config.get("timeout_s", 600), check=False,
                               stdout=subprocess.DEVNULL, stderr=errlog)
        except subprocess.TimeoutExpired:
            run.error = "scenario timed out"
        if run.error is None:
            try:
                with open(out, "rb") as f:
                    evaluate(run, f.read())
            except OSError as e:
                run.error = f"no evidence written: {e}"
        attest_command(run, config)
        return run
    finally:
        if keep:
            print(f"kept run directory {run_dir}", file=sys.stderr)
        else:
            shutil.rmtree(run_dir, ignore_errors=True)


def report(runs):
    lines = []
    for run in runs:
        trace = "PASS" if run.trace_ok else "FAIL"
        integ = "PASS" if run.integration_ok else "NOT SATISFIED"
        lines.append(f"case {run.case} (provider {run.provider}): trace {trace}; integration {integ}")
        if run.error:
            lines.append(f"  error: {run.error}")
        if run.trace is not None:
            for failure in run.trace.failures:
                lines.append(f"  trace: {failure}")
        counts = {}
        for b in sorted(cases.BOUNDARIES, key=lambda b: int(b[1:])):
            counts.setdefault(run.crossed.get(b, "not_crossed"), []).append(b)
        checked = len(counts.get("checked", []))
        lines.append(f"  boundaries crossed by checked code: {checked}/{len(cases.BOUNDARIES)}")
        for kind in ("checked", "external", "fixture", "unattested", "not_crossed"):
            if kind in counts:
                names = ", ".join(f"{b} {cases.BOUNDARIES[b]}" for b in counts[kind])
                lines.append(f"    {kind}: {names}")
        for p in run.integration_problems:
            lines.append(f"  integration: {p}")
    return "\n".join(lines)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--provider", choices=["fixture", "command"], default="fixture")
    ap.add_argument("--case", choices=["all"] + list(cases.CASES), default="all")
    ap.add_argument("--require-integration", action="store_true")
    ap.add_argument("--report", help="also write a JSON summary here")
    ap.add_argument("--keep", action="store_true", help="keep the command provider's run directories")
    args = ap.parse_args(argv[1:])
    selected = list(cases.CASES) if args.case == "all" else [args.case]
    if args.provider == "fixture":
        runs = [run_fixture(c) for c in selected]
    else:
        config = load_command_config()
        runs = [run_command(c, config, args.keep) for c in selected]
    print(report(runs))
    if args.report:
        summary = [{"case": r.case, "provider": r.provider, "trace_ok": r.trace_ok,
                    "integration_ok": r.integration_ok, "crossed": r.crossed,
                    "failures": (r.trace.failures if r.trace else []) + ([r.error] if r.error else []),
                    "integration_problems": r.integration_problems} for r in runs]
        with open(args.report, "w") as f:
            json.dump(summary, f, indent=2)
    if any(r.error and r.error.startswith("not built") for r in runs):
        return 3
    if not all(r.trace_ok for r in runs):
        return 1
    if args.require_integration and not all(r.integration_ok for r in runs):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
