#!/usr/bin/env python3
"""Run the phase-1 acceptance cases and report which boundary items each run actually crossed.

Usage:
  python3 -I acceptance/run.py [--provider fixture|command] [--case all|success|deny|lost_reply]
                               [--require-integration] [--report OUT.json] [--keep]

Providers:
  fixture  Reads fixtures/<case>.json and checks the trace's shape (schema v3 and the case
           checks). Every item counts as crossed by a fixture, whatever the file says. A
           fixture can never satisfy an integration case.
  command  The launcher. For each case it does the following in a fresh 0700 run directory with
           a fresh run token, and only with RATTLE_SLICE set (rattle-http's slice-lock sets it):
           * starts the `ca` driver itself, from the configured Bazel *verdict* output, which in
             Rattle is the compiled executable (rattle/bazel/rules.bzl `_publish`);
           * checks `openssl version` (tool and library 3.5.5) and runs the mixed-chain recipe
             (acceptance/mixed_chain.py) once per invocation;
           * waits for it to be ready, runs the scenario's OpenSSL checks against it, then
             starts the `enroll` driver;
           * runs the origin checks when the origin is ready, then stops both;
           * requires both drivers to exit 0 and to echo the run token;
           * checks who reported each observation record (B5) and merges the files into
             schema-v3 evidence;
           * fills `run.revisions`, `run.pins`, `run.rattle`, `run.executables`, `run.profile`
             (its revision read from ../rattle-http/docs/PROFILE.md; unreadable refuses the run
             before launch), `boundaries` and `external_checks` itself.
           An item counts as crossed by checked code only when the process that owns it reported
           it, and that process was launched here from an executable that the build manifest
           attests: before launching, the launcher recomputes every fact the manifest binds
           (acceptance/manifest.py) and requires exact equality. When the manifest is missing or
           malformed, anything differs, or RATTLE_SLICE is unset, nothing is launched. There is
           no unattested trial mode in phase 1 (Astra F-R2 S3). The socket items of
           cases.ADAPTER_ITEMS are flagged by the tested socket loop (app/https/net, the
           drivers), not by proved code with functional contracts, so an attested one counts as
           `tested_adapter` ("observed by tested adapter code"), never as checked (CR-10 1(c));
           the HTTPS items are proved observations of `cat_https` and count as checked
           (cases.HTTPS_PROVED_ITEMS, CR-13 (a)).
           Everything this launcher does is trusted test code (THEOREM.md, A-LAUNCH).

Exit status: 0 when every requested case's trace passes (and, with --require-integration,
every case is an integration pass); 1 when a case fails; 2 on bad usage; 3 when a driver is
not built yet. This script listens on no socket (it binds only s_client's local port). Its OpenSSL clients connect only to 127.0.0.1,
and it touches no trust store.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "evidence"))

import cases  # noqa: E402
import manifest  # noqa: E402
import mixed_chain  # noqa: E402
import validate  # noqa: E402

FIXTURES = os.path.join(ROOT, "fixtures")
COMMAND_CONFIG = os.path.join(HERE, "command.json")
REQUIRED_COMPILER_SHA256 = manifest.REQUIRED_COMPILER_SHA256
OPENSSL_VERSION = "3.5.5"
FRAGMENT_KEYS = {"role", "token", "items", "fixture", "handshakes", "failures", "closures", "credentials",
                 "fingerprint_observations", "enrollment", "acme", "http_responses", "http_deliveries", "health",
                 "claims", "outcome"}
LIST_CATEGORIES = ("handshakes", "failures", "closures", "credentials", "fingerprint_observations",
                   "http_responses", "http_deliveries", "claims")
SINGLE_OWNER = {"acme": "ca", "enrollment": "enroll", "health": "enroll", "outcome": "enroll"}
SCHEMA = validate.load_schema(3)
PROFILE_MD = ("rattle-http", "docs", "PROFILE.md")
# The profile lives in the rattle-http repository, published with `rattle_http_shared` (its
# `shared/` directory) at the commit MODULE.bazel pins. The launcher reads PROFILE.md from the
# sibling rattle-http checkout only when that checkout is at exactly that commit with PROFILE.md
# unmodified (publication; CR-11 follow-up).
PROFILE_MODULE = "rattle_http_shared"
# The profile states its own revision in its opening paragraph: "Frozen by ..., **revision N**".
PROFILE_REVISION = re.compile(r"^Frozen by [^\n]*?\*\*revision ([1-9][0-9]{0,3})\*\*", re.M)


def owner(category, record):
    """B5: the one driver that may report this record; "either" for a claim; None if unattributable.

    The CA reports its server side of its connections, the responses it produced, the
    credentials, the lifecycle and the commit observation. `enroll` reports every client-side
    record, both sides of the origin connection, every delivery and the other observations."""
    if not isinstance(record, dict):
        return None
    if category in ("handshakes", "failures", "closures"):
        if record.get("observer") == "client":
            return "enroll"
        if record.get("observer") == "server":
            return {"ca": "ca", "origin": "enroll"}.get(record.get("server_role"))
        return None
    if category == "http_responses":
        return {"ca": "ca", "origin": "enroll"}.get(record.get("server_role"))
    if category == "http_deliveries":
        return "enroll"
    if category == "credentials":
        return "ca"
    if category == "fingerprint_observations":
        return "ca" if record.get("where") == "ca_commit" else "enroll"
    if category == "claims":
        return "either"
    return None


sha256_file = manifest.sha256_file


class Run:
    def __init__(self, case, provider):
        self.case = case
        self.provider = provider
        self.evidence = None
        self.error = None
        self.trace = None
        self.crossed = {}                 # item -> fixture | checked | tested_adapter | unattested | not_crossed
        self.external = {}                # (check, target) -> {"outcome", "observed"?}, run by this launcher
        self.integration_problems = []
        # Astra final #16: the run's start, taken before anything is launched.
        self.started_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.merged = None                # the merged evidence bytes, as validated (command provider)

    @property
    def passed_external(self):
        return {k for k, v in self.external.items() if v["outcome"] == "pass"}

    @property
    def trace_ok(self):
        return self.error is None and self.trace is not None and self.trace.ok

    @property
    def integration_ok(self):
        return (self.trace_ok and not self.integration_problems
                and all(self.crossed.get(i) == expected_crossing(i) for i in cases.REQUIRED_ITEMS[self.case])
                and cases.REQUIRED_EXTERNAL[self.case] <= self.passed_external)


def expected_crossing(item):
    """What an integrating run must show for a required item: an adapter item (a socket item) is
    observed by the tested adapter; every other item is crossed by checked code (CR-10 ruling
    1(c), CR-13 (a))."""
    return "tested_adapter" if item in cases.ADAPTER_ITEMS else "checked"


def evaluate(run, raw, profile_revision=None):
    """Schema v3 only: the v3 path refuses v1 evidence, which cannot express the cases' checks.
    `profile_revision` is the revision the launcher read from PROFILE.md for this run (CR-11);
    the cases refuse command evidence that does not state exactly it."""
    try:
        run.evidence = validate.validate_bytes(raw, version=3)
    except validate.Invalid as e:
        run.error = f"evidence invalid: {e}"
        return
    run.trace = cases.CASES[run.case](run.evidence, profile_revision=profile_revision)
    run.trace.require(run.evidence["run"]["provider"] == run.provider, "evidence_provider_is_not_the_runs")


# ---------------------------------------------------------------------------------------------
# Fixture provider


def run_fixture(case):
    run = Run(case, "fixture")
    try:
        with open(os.path.join(FIXTURES, f"{case}.json"), "rb") as f:
            evaluate(run, f.read())
    except OSError as e:
        run.error = f"fixture unreadable: {e}"
    for item in cases.ALL_ITEMS:
        run.crossed[item] = "fixture"
    if run.evidence is not None:
        claimed = sorted({b["item"] for b in run.evidence["boundaries"]
                          if b["crossed_by"] in ("checked", "tested_adapter")})
        if claimed:
            run.integration_problems.append(f"fixture claims {len(claimed)} checked items; ignored")
    run.integration_problems.append("provider_is_fixture")
    return run


# ---------------------------------------------------------------------------------------------
# Command provider: the launcher


def profile_revision(config):
    """The frozen profile's revision, as PROFILE.md states it (code root's rattle-http); None when
    the file cannot be read or states no revision. Never a literal fallback."""
    path = os.path.join(manifest.paths(config)["code_root"], *PROFILE_MD)
    try:
        with open(path, "rb") as f:
            head = f.read(8192).decode("utf-8", "replace")
    except OSError:
        return None
    m = PROFILE_REVISION.search(head)
    return int(m.group(1)) if m else None


def profile_pinned(config):
    """Whether the code root's rattle-http checkout, which `profile_revision` reads, is at the commit
    MODULE.bazel pins for `rattle_http_shared` with docs/PROFILE.md unmodified."""
    pins = [o.get("commit") for o in manifest.module(config)["overrides"]
            if o["kind"] == "git_override" and o.get("module_name") == PROFILE_MODULE]
    checkout = os.path.join(manifest.paths(config)["code_root"], PROFILE_MD[0])
    head, _ = manifest.git_revision(checkout, untracked=False)
    try:
        dirty = subprocess.run(["git", "-C", checkout, "status", "--porcelain", "--", os.path.join(*PROFILE_MD[1:])],
                               capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return False
    return len(pins) == 1 and head == pins[0] and head != manifest.ZERO_COMMIT and dirty == ""


def evidence_facts(config):
    """The run.revisions, run.pins and run.rattle that the launcher writes into the evidence itself
    rather than accepting from a driver. The build manifest binds more (acceptance/manifest.py)."""
    revisions = manifest.revisions(config)
    pins = []
    try:
        with open(manifest.paths(config)["module_bazel"]) as f:
            text = f.read()
        for m in re.finditer(r'git_override\(\s*module_name\s*=\s*"([a-z0-9_]+)",\s*commit\s*=\s*"([0-9a-f]{40})"', text):
            pins.append({"module": m.group(1), "commit": m.group(2)})
    except OSError:
        pass
    rattle = manifest.rattle(config)
    return revisions, pins, {"commit": rattle["commit"], "compiler_sha256": rattle["compiler_sha256"]}


def last_log_line(path, limit=160):
    """The last non-empty line of a driver's log, printable ASCII only and bounded (the logs
    carry no secret material), for the refusal message; "(none)" when there is none."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 4096))
            tail = f.read().decode("ascii", "replace")
    except OSError:
        return "(none)"
    lines = [l for l in tail.splitlines() if l.strip()]
    if not lines:
        return "(none)"
    line = "".join(c if " " <= c <= "~" else "?" for c in lines[-1].strip())
    return line[:limit]


def read_port(path):
    """The port in a driver's ready file, or None while it is absent, partly written or wrong."""
    try:
        with open(path, "rb") as f:
            port = json.loads(f.read(4096))["port"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return port if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536 else None


def wait_for(path, proc, timeout):
    """The ready file's port once it is complete (a driver may still be writing it), else None."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        port = read_port(path)
        if port is not None:
            return port
        if proc.poll() is not None:
            return read_port(path)
        time.sleep(0.1)
    return None


# S5: what OpenSSL itself observed. Names as OpenSSL 3.5.5 prints them, mapped to code points.
SUITES = {"TLS_AES_256_GCM_SHA384": "0x1302"}
GROUPS = {"X25519MLKEM768": "0x11ec"}
SCHEMES = {"mldsa65": "0x0905", "mldsa87": "0x0906"}
ALGORITHMS = {"ML-DSA-65", "ML-DSA-87"}
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----\n(.*?)-----END CERTIFICATE-----\n", re.S)
_PREFLIGHT = {}


def openssl(run_dir, *args, stdin=b"", timeout=60):
    """OpenSSL with no default trust store (mixed_chain.env_for): -CAfile is the only anchor."""
    r = subprocess.run(["openssl", *args], input=stdin, env=mixed_chain.env_for(run_dir), cwd=run_dir,
                       capture_output=True, timeout=timeout)
    return r.returncode, r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")


def pem_certificates(text):
    """[(pem, der)] of every certificate in the text, in order."""
    out = []
    for m in PEM_RE.finditer(text):
        try:
            der = base64.b64decode("".join(m.group(1).split()), validate=True)
        except ValueError:
            return None
        out.append((m.group(0), der))
    return out


def certificate_record(run_dir, pem):
    """{der_sha256, public_key_alg, signature_alg} as OpenSSL reports them, or None."""
    path = os.path.join(run_dir, "ext-cert.pem")
    with open(path, "w") as f:
        f.write(pem)
    code, out = openssl(run_dir, "x509", "-noout", "-text", "-in", path)
    sig = set(re.findall(r"Signature Algorithm: (\S+)", out))
    pub = re.findall(r"Public Key Algorithm: (\S+)", out)
    if code != 0 or len(sig) != 1 or len(pub) != 1 or not sig <= ALGORITHMS or pub[0] not in ALGORITHMS:
        return None
    der = pem_certificates(pem)[0][1]
    return {"der_sha256": hashlib.sha256(der).hexdigest(), "public_key_alg": pub[0], "signature_alg": sig.pop()}


def run_anchor(run_dir):
    """The run's root as the only certificate of the -CAfile: (path, SHA-256 of its DER, SHA-256 of its
    SPKI TLV, which is what rattle-pki's TrustAnchor::spki() returns); or None."""
    root_der, root_pem = os.path.join(run_dir, "root.der"), os.path.join(run_dir, "root.pem")
    if not os.path.exists(root_pem):
        if not os.path.exists(root_der):
            return None
        code, _ = openssl(run_dir, "x509", "-inform", "DER", "-in", root_der, "-out", root_pem)
        if code != 0:
            return None
    with open(root_pem) as f:
        certs = pem_certificates(f.read())
    if not certs or len(certs) != 1:
        return None
    code, out = openssl(run_dir, "x509", "-in", root_pem, "-pubkey", "-noout")
    keys = re.findall(r"-----BEGIN PUBLIC KEY-----\n(.*?)-----END PUBLIC KEY-----", out, re.S)
    if code != 0 or len(keys) != 1:
        return None
    try:
        spki = base64.b64decode("".join(keys[0].split()), validate=True)
    except ValueError:
        return None
    return root_pem, hashlib.sha256(certs[0][1]).hexdigest(), hashlib.sha256(spki).hexdigest()


def openssl_version_ok(text):
    """`openssl version` names 3.5.5 for both the tool and the library it loaded."""
    m = re.fullmatch(r"OpenSSL (\S+) [^()]*\(Library: OpenSSL (\S+) [^()]*\)\s*", text)
    return m is not None and m.group(1) == m.group(2) == OPENSSL_VERSION


def preflight(run, config):
    """`openssl version` (tool and library) and the mixed-chain recipe, once per invocation."""
    if not config.get("external_checks", True):
        return
    if not _PREFLIGHT:
        try:
            r = subprocess.run(["openssl", "version"], capture_output=True, timeout=30,
                               env={"PATH": "/usr/bin:/bin"})
            ok = r.returncode == 0 and openssl_version_ok(r.stdout.decode("utf-8", "replace"))
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        _PREFLIGHT[("version", "openssl")] = {"outcome": "pass" if ok else "fail"}
        recipe_ok = ok and not mixed_chain.run()
        _PREFLIGHT[("mixed_chain", "openssl")] = {"outcome": "pass" if recipe_ok else "fail"}
    run.external.update(_PREFLIGHT)


def openssl_ok(run):
    return run.external.get(("version", "openssl"), {}).get("outcome") == "pass"


def parse_s_client(run_dir, out, name, anchor_sha256, anchor_spki_sha256=None):
    """The negotiated parameters, the served chain and the verification, as s_client printed them."""
    observed, ok = {}, True
    want = {"Protocol: TLSv1.3": ("version", "0x0304")}
    for line, (k, v) in want.items():
        if re.search(rf"^{re.escape(line)}$", out, re.M):
            observed[k] = v
    for pattern, key, table in ((r"^New, TLSv1\.3, Cipher is (\S+)$", "cipher_suite", SUITES),
                                (r"^Negotiated TLS1\.3 group: (\S+)$", "group", GROUPS),
                                (r"^Peer signature type: (\S+)$", "cv_scheme", SCHEMES)):
        found = re.findall(pattern, out, re.M)
        if len(found) == 1 and found[0] in table:
            observed[key] = table[found[0]]
    alpn = re.findall(r"^ALPN protocol: (\S+)$", out, re.M)
    if alpn == ["http/1.1"]:
        observed["alpn"] = "http/1.1"
    peername = re.findall(r"^Verified peername: (\S+)$", out, re.M)
    verified = (re.search(r"^Verification: OK$", out, re.M) is not None
                and re.search(r"^Verify return code: 0 \(ok\)$", out, re.M) is not None and peername == [name])
    if verified:
        observed["verified_name"] = name
    observed["anchor_der_sha256"] = anchor_sha256
    if anchor_spki_sha256 is not None:
        observed["anchor_spki_sha256"] = anchor_spki_sha256
    certs = pem_certificates(out) or []
    chain = [certificate_record(run_dir, pem) for pem, _ in certs]
    if len(chain) == 2 and None not in chain:
        observed["chain"] = chain
    ok = verified and "chain" in observed and all(observed.get(k) == v for k, v in cases.NEGOTIATED.items())
    return ok, observed


def free_port():
    """A loopback port free at this moment, for s_client's -bind."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    if not 0 < port < 65536:
        raise OSError("no loopback port")
    return port


def openssl_checks(run, run_dir, which, config):
    """Run the scenario's s_client checks against live servers on 127.0.0.1 (S5): verification
    against the run's root only, with a hostname check, and the negotiated suite, group,
    CertificateVerify scheme and ALPN read from what OpenSSL reports, not from its exit status."""
    if not config.get("external_checks", True) or not openssl_ok(run):
        return
    anchor = run_anchor(run_dir)
    for name, port in which:
        result = {"outcome": "fail"}
        if anchor is not None:
            # The client's own port names the connection (conn_id = "c" + client port, as the
            # drivers record it), so the server's records of this connection are attributed to
            # this external check (B5): its client side is OpenSSL, not a Rattle driver.
            local = free_port()
            cmd = ["s_client", "-connect", f"127.0.0.1:{port}", "-bind", f"127.0.0.1:{local}", "-servername", name,
                   "-CAfile", anchor[0],
                   "-no-CApath", "-no-CAstore", "-verify_return_error", "-verify_hostname", name,
                   "-groups", "X25519MLKEM768", "-sigalgs", "mldsa65:mldsa87", "-alpn", "http/1.1", "-tls1_3",
                   "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-showcerts"]
            try:
                code, out = openssl(run_dir, *cmd, timeout=30)
                ok, observed = parse_s_client(run_dir, out, name, anchor[1], anchor[2])
                observed["conn_id"] = f"c{local}"
                observed["tuple"] = {"client_ip": "127.0.0.1", "client_port": local, "server_ip": "127.0.0.1",
                                     "server_port": port}
                result = {"outcome": "pass" if code == 0 and ok else "fail", "observed": observed}
            except (OSError, subprocess.TimeoutExpired):
                pass
        run.external[("s_client", name)] = result


def verify_chain(run, run_dir, config):
    """`openssl verify` of the downloaded chain against the run's root only, with its fingerprints."""
    if not config.get("external_checks", True) or not openssl_ok(run):
        return
    result = {"outcome": "fail"}
    chain_path, anchor = os.path.join(run_dir, "enrolled-chain.pem"), run_anchor(run_dir)
    if os.path.exists(chain_path) and anchor is not None:
        with open(chain_path) as f:
            certs = pem_certificates(f.read()) or []
        if len(certs) == 2:
            leaf, inter = os.path.join(run_dir, "v-leaf.pem"), os.path.join(run_dir, "v-inter.pem")
            for path, (pem, _) in ((leaf, certs[0]), (inter, certs[1])):
                with open(path, "w") as f:
                    f.write(pem)
            code, _ = openssl(run_dir, "verify", "-x509_strict", "-no-CApath", "-no-CAstore", "-CAfile", anchor[0],
                              "-untrusted", inter, "-verify_hostname", "example.test", "-purpose", "sslserver", leaf)
            chain = [certificate_record(run_dir, pem) for pem, _ in certs]
            observed = {"anchor_der_sha256": anchor[1], "anchor_spki_sha256": anchor[2]}
            if None not in chain:
                observed["chain"] = chain
            if code == 0:
                observed["verified_name"] = "example.test"
            result = {"outcome": "pass" if code == 0 and "chain" in observed else "fail", "observed": observed}
    run.external[("verify_chain", "enrolled_chain")] = result


def merge(run, case, token, fragments, facts, executables):
    revisions, pins, rattle, revision = facts
    attested = {e["role"] for e in executables if e["attested"]}
    executables = [{"role": e["role"], "sha256": e["sha256"]} for e in executables]
    ev = {"schema_version": 3, "health": None, "acme": {"transitions": [], "orders": [], "issuers": [], "injections": []}}
    for k in LIST_CATEGORIES:
        ev[k] = []
    fixture = {"entropy": False, "clock": False}
    reported, misattributed, invalid, duplicate, claim_from, seen = {}, set(), set(), set(), {}, set()
    props = SCHEMA["properties"]
    for role, frag in fragments.items():
        if (not isinstance(frag, dict) or set(frag) - FRAGMENT_KEYS or frag.get("role") != role
                or frag.get("token") != token):
            run.integration_problems.append(f"{role}_observations_malformed_or_not_from_this_run")
            continue
        # Closed and bounded before anything is merged (Astra F-R2 S2): the flags, the items, and
        # every record against its schema-v3 definition and its category's bound.
        flags = frag.get("fixture", {})
        if not (isinstance(flags, dict) and set(flags) <= {"entropy", "clock"}
                and all(isinstance(v, bool) for v in flags.values())):
            invalid.add((role, "fixture"))
            flags = {}
        for k in ("entropy", "clock"):
            fixture[k] = fixture[k] or flags.get(k, True)
        items = frag.get("items", [])
        if not (isinstance(items, list) and len(items) <= len(cases.ALL_ITEMS)
                and all(isinstance(i, str) and i in cases.ITEM_BOUNDARY for i in items)
                and len(items) == len(set(items))):
            invalid.add((role, "items"))
            items = []
        for item in items:
            if item.split(":", 1)[0] == role:
                reported[item] = role
        # B5: fragment ownership, per category and per record, before anything is merged.
        for k in LIST_CATEGORIES:
            records = frag.get(k, [])
            if not isinstance(records, list) or len(records) > props[k]["maxItems"]:
                invalid.add((role, k))
                continue
            for rec in records:
                try:
                    validate.check(rec, props[k]["items"], f"$.{role}.{k}")
                except validate.Invalid:
                    invalid.add((role, k))
                    continue
                if owner(k, rec) not in (role, "either"):
                    misattributed.add((role, k))
                    continue
                if k == "claims" and claim_from.setdefault(rec.get("id"), role) != role:
                    misattributed.add((role, k))         # a claim comes from one driver only
                    continue
                key = (k, json.dumps(rec, sort_keys=True))
                if key in seen:
                    duplicate.add((role, k))
                    continue
                seen.add(key)
                ev[k].append(rec)
        for k, who in SINGLE_OWNER.items():
            if k in frag:
                if who != role:
                    misattributed.add((role, k))
                    continue
                try:
                    validate.check(frag[k], props[k], f"$.{role}.{k}")
                except validate.Invalid:
                    invalid.add((role, k))
                    continue
                ev[k] = frag[k]
    for role, k in sorted(invalid):
        run.integration_problems.append(f"fragment_invalid {role} {k}")
    for role, k in sorted(duplicate):
        run.integration_problems.append(f"fragment_duplicate {role} {k}")
    for role, k in sorted(misattributed):
        run.integration_problems.append(f"fragment_ownership {role} {k}")
    ev["http_deliveries"].sort(key=lambda h: h.get("seq", 0) if isinstance(h, dict) else 0)
    ev["run"] = {"run_id": token[:16], "scenario": case, "provider": "command",
                 "started_utc": run.started_utc,
                 "revisions": revisions, "pins": pins, "rattle": rattle,
                 "profile": {"id": "rattle-cat-phase1", "revision": revision, "deviations": sorted(cases.DEVIATIONS)},
                 "fixture": fixture, "executables": executables}
    for item in cases.ALL_ITEMS:
        owner_role = item.split(":", 1)[0]
        if item not in reported:
            run.crossed[item] = "not_crossed"
        else:
            run.crossed[item] = (("tested_adapter" if item in cases.ADAPTER_ITEMS else "checked")
                                 if owner_role in attested else "unattested")
    ev["boundaries"] = [{"id": cases.ITEM_BOUNDARY[i], "item": i, "crossed_by": run.crossed[i]} for i in cases.ALL_ITEMS]
    ev["external_checks"] = [dict({"implementation": "openssl-3.5.5", "check": c, "target": t, "outcome": v["outcome"]},
                                  **({"observed": v["observed"]} if "observed" in v else {}))
                             for (c, t), v in sorted(run.external.items())]
    if fixture["entropy"] or fixture["clock"]:
        run.integration_problems.append("fixture_entropy_or_clock_in_run")
    if not revisions or any(not r["clean"] for r in revisions):
        run.integration_problems.append("dirty_or_unknown_revisions")
    if not pins:
        run.integration_problems.append("no_pins_found")
    if rattle["compiler_sha256"] != REQUIRED_COMPILER_SHA256:
        run.integration_problems.append("compiler_digest_not_the_pinned_rattle_compiler")
    for need in sorted(cases.REQUIRED_EXTERNAL[case] - run.passed_external):
        run.integration_problems.append(f"external_check_missing {need[0]} {need[1]}")
    return ev


def refuse(run, why):
    run.error = f"refused before launch: {why}"
    for item in cases.ALL_ITEMS:
        run.crossed[item] = "not_crossed"
    return run


def run_command(case, config, keep):
    """The command provider. Nothing is launched unless the slice lock is held and the build
    manifest attests both drivers exactly (B4, S6): a missing or malformed manifest, any mismatch,
    and a missing RATTLE_SLICE all refuse before a child process starts."""
    run = Run(case, "command")
    drivers = {}
    for role in ("ca", "enroll"):
        path = manifest.verdict_path(config, role)
        if not os.path.isfile(path):
            run.error = f"not built: {config[role]['verdict']}"
            for item in cases.ALL_ITEMS:
                run.crossed[item] = "not_crossed"
            return run
        drivers[role] = path
    slice_ = os.environ.get("RATTLE_SLICE")
    if not slice_:
        run.integration_problems.append("not_run_under_slice_lock")
        return refuse(run, "not run under slice-lock (RATTLE_SLICE is not set)")
    manifest_problems, role_problems = manifest.check(config)
    run.integration_problems.extend(manifest_problems)
    for r in drivers:
        run.integration_problems.extend(role_problems[r])
    problems = manifest_problems + [p for r in drivers for p in role_problems[r]]
    if problems:
        return refuse(run, f"the build manifest does not attest the drivers ({problems[0]})")
    if not profile_pinned(config):
        run.integration_problems.append("profile_not_at_the_pinned_commit")
        return refuse(run, "profile_not_at_the_pinned_commit (rattle-http is not at rattle_http_shared's pin, "
                           "or its docs/PROFILE.md is modified)")
    return _launch(run, case, config, drivers, attested=set(drivers), slice_=slice_, keep=keep)


def _launch(run, case, config, drivers, attested, slice_, keep):
    """Launch, observe and merge. Reached from the command line only through run_command, after
    the pre-launch checks. The harness self-tests call it directly with stand-in drivers and
    `attested` empty (a test-only path: nothing it reports can count as checked)."""
    revision = profile_revision(config)
    if revision is None:
        run.integration_problems.append("profile_revision_unreadable")
        return refuse(run, "profile_revision_unreadable (rattle-http/docs/PROFILE.md)")
    facts = evidence_facts(config) + (revision,)
    executables = [{"role": r, "sha256": sha256_file(p), "attested": r in attested} for r, p in drivers.items()]
    preflight(run, config)
    token = secrets.token_hex(16)
    run_dir = tempfile.mkdtemp(prefix=f"cat-{case}-")
    prefix = ["nice", "-n", "19", "taskset", "-c", slice_]
    env = {"PATH": "/usr/bin:/bin", "HOME": run_dir, "TMPDIR": run_dir}
    common = ["--run-dir", run_dir, "--token", token, "--case", case, "--bind", "127.0.0.1"]
    timeout = config.get("timeout_s", 600)
    procs, logs = [], []
    try:
        logs.append(open(os.path.join(run_dir, "ca.log"), "wb"))
        ca = subprocess.Popen(prefix + [drivers["ca"]] + common, env=env, cwd=run_dir,
                              stdout=subprocess.DEVNULL, stderr=logs[-1])
        procs.append(ca)
        p1 = wait_for(os.path.join(run_dir, "ca.ready"), ca, 120)
        if p1 is None:
            run.error = "ca driver did not become ready"
        else:
            openssl_checks(run, run_dir, [("cat.test", p1)], config)
            logs.append(open(os.path.join(run_dir, "enroll.log"), "wb"))
            enroll = subprocess.Popen(prefix + [drivers["enroll"]] + common + ["--ca-port", str(p1)], env=env,
                                      cwd=run_dir, stdout=subprocess.DEVNULL, stderr=logs[-1])
            procs.append(enroll)
            p2 = wait_for(os.path.join(run_dir, "origin.ready"), enroll, timeout) if case == "success" else None
            if p2 is not None:
                openssl_checks(run, run_dir, [("example.test", p2)], config)
            open(os.path.join(run_dir, "external.done"), "w").close()
            rc_enroll = enroll.wait(timeout=timeout)
            if case != "deny":
                verify_chain(run, run_dir, config)
            open(os.path.join(run_dir, "stop"), "w").close()
            rc_ca = ca.wait(timeout=60)
            if rc_enroll != 0 or rc_ca != 0:
                run.integration_problems.append(f"driver_exit_status ca={rc_ca} enroll={rc_enroll}")
                for role, rc in (("ca", rc_ca), ("enroll", rc_enroll)):
                    if rc != 0:
                        for log in logs:
                            log.flush()
                        run.integration_problems.append(
                            f"{role}_log_last_line {last_log_line(os.path.join(run_dir, role + '.log'))}")
        fragments = {}
        for role in ("ca", "enroll"):
            try:
                with open(os.path.join(run_dir, f"{role}.observations.json"), "rb") as f:
                    raw = f.read(validate.MAX_EVIDENCE_BYTES + 1)
                if len(raw) > validate.MAX_EVIDENCE_BYTES:
                    run.integration_problems.append(f"{role}_observations_over_1_MiB")
                    continue
                fragments[role] = validate.parse_evidence(raw)
            except (OSError, ValueError, validate.Invalid):
                run.integration_problems.append(f"no_{role}_observations")
        for e in executables:
            if sha256_file(drivers[e["role"]]) != e["sha256"]:
                run.integration_problems.append(f"{e['role']}_executable_changed_during_run")
                e["attested"] = False
        if run.error is None:
            ev = merge(run, case, token, fragments, facts, executables)
            run.merged = json.dumps(ev, indent=1, sort_keys=True).encode()
            evaluate(run, run.merged, revision)
        else:
            for item in cases.ALL_ITEMS:
                run.crossed.setdefault(item, "not_crossed")
        return run
    except subprocess.TimeoutExpired:
        run.error = "driver timed out"
        return run
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
        for log in logs:
            log.close()
        if keep:
            print(f"kept run directory {run_dir}", file=sys.stderr)
        else:
            shutil.rmtree(run_dir, ignore_errors=True)


# ---------------------------------------------------------------------------------------------


def report(runs):
    lines = []
    for run in runs:
        trace = "PASS" if run.trace_ok else "FAIL"
        integ = "PASS" if run.integration_ok else "NOT SATISFIED"
        lines.append(f"case {run.case} (provider {run.provider}): trace {trace}; integration {integ}")
        if run.error:
            lines.append(f"  error: {run.error}")
        if run.trace is not None:
            lines.extend(f"  trace: {x}" for x in run.trace.failures)
            lines.extend(f"  warning: {x}" for x in run.trace.warnings)
        required = cases.REQUIRED_ITEMS[run.case]
        core = [i for i in required if i not in cases.ADAPTER_ITEMS]
        adapter = [i for i in required if i in cases.ADAPTER_ITEMS]
        checked = sum(1 for i in core if run.crossed.get(i) == "checked")
        observed = sum(1 for i in adapter if run.crossed.get(i) == "tested_adapter")
        lines.append(f"  required items crossed by checked code: {checked}/{len(core)}")
        lines.append(f"  required items observed by tested adapter code: {observed}/{len(adapter)}")
        for b, (name, items) in cases.BOUNDARIES.items():
            req = [i for i in items if i in required]
            if req:
                kinds = ", ".join(f"{i}={run.crossed.get(i, 'not_crossed')}" for i in req)
                lines.append(f"    {b} {name}: {kinds}")
        need = cases.REQUIRED_EXTERNAL[run.case]
        lines.append(f"  external checks run by the launcher: {len(need & run.passed_external)}/{len(need)}")
        lines.extend(f"  integration: {p}" for p in run.integration_problems)
    return "\n".join(lines)


ARCHIVE = os.path.join(HERE, "archive")


def build_log_complete(path):
    """The trusted build's log, finished: Bazel's own completion line is in it."""
    try:
        with open(path, "rb") as f:
            text = f.read(1 << 24).decode("utf-8", "replace")
    except OSError:
        return False
    return re.search(r"^INFO: Build completed successfully", text, re.M) is not None


def archive(runs, config, report_rows, root=None):
    """Astra final #16: keep, with each gate result, the validated merged evidence of every case,
    the manifest the launcher checked and the completed build log, under
    acceptance/archive/<first case's started_utc>/ (ignored by git). Returns the directory."""
    stamp = runs[0].started_utc.replace(":", "")
    out = os.path.join(root or ARCHIVE, stamp)
    os.makedirs(out, exist_ok=True)
    for r in runs:
        if r.merged is not None:
            name = f"{r.case}.evidence.json" if r.evidence is not None else f"{r.case}.evidence.INVALID.json"
            with open(os.path.join(out, name), "wb") as f:
                f.write(r.merged)
    p = manifest.paths(config)
    for src, name in ((p["manifest"], "cat-build-manifest.json"),
                      (os.path.join(p["workspace"], config.get("build_log", "bazel-bin/cat-build.log")), "build.log")):
        if os.path.isfile(src):
            shutil.copyfile(src, os.path.join(out, name))
    with open(os.path.join(out, "report.json"), "w") as f:
        json.dump(report_rows, f, indent=2)
    return out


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
        with open(COMMAND_CONFIG, "rb") as f:
            config = json.load(f)
        runs = [run_command(c, config, args.keep) for c in selected]
        log = os.path.join(manifest.paths(config)["workspace"], config.get("build_log", "bazel-bin/cat-build.log"))
        if not build_log_complete(log):
            for r in runs:
                r.integration_problems.append("build_log_missing_or_incomplete")
    rows = [{"case": r.case, "provider": r.provider, "started_utc": r.started_utc, "trace_ok": r.trace_ok,
             "integration_ok": r.integration_ok, "crossed": r.crossed,
             "external": [[c, t, v["outcome"]] for (c, t), v in sorted(r.external.items())],
             "failures": (r.trace.failures if r.trace else []) + ([r.error] if r.error else []),
             "integration_problems": r.integration_problems} for r in runs]
    if args.provider == "command":
        print(f"archived in {archive(runs, config, rows)}")
    print(report(runs))
    if args.report:
        with open(args.report, "w") as f:
            json.dump(rows, f, indent=2)
    if any(r.error and r.error.startswith("not built") for r in runs):
        return 3
    if not all(r.trace_ok for r in runs):
        return 1
    if args.require_integration and not all(r.integration_ok for r in runs):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
