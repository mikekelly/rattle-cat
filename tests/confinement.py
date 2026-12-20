"""CR-9 (Astra final-composition finding 5): the production drivers cannot record a signer
execution except through F's signer, and never link the test-only stand-in.

    python3 -I tests/confinement.py            # from rattle-cat, under slice-lock like any Bazel use

Checks, with `bazel query` over the build graph, failing closed (any query error is a failure):

- `deps(//app/ca:ca)` and `deps(//app/enroll:enroll)` contain no target of `//acme/standin` (the
  stand-in signer) or `//cli` (A's test driver);
- within each closure, the only direct dependants of `//acme/recorder:cat_acme_recorder` (the
  authority that `cat_acme::signer::record_signer_run`/`record_signer_drop` require) are A's
  model and F's signer (`//acme/model`, `//app/signer`);
- the recorder's and the stand-in's declared visibility is exactly that confinement (so a new
  dependant is a build error, not only a failure here).

`check(bazel)` is the importable entry point (for acceptance/manifest.py): it returns a list of
failure strings, empty when every check passes.
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVERS = ("//app/ca:ca", "//app/enroll:enroll")
FORBIDDEN = ("//acme/standin:", "//cli:")
RECORDER = "//acme/recorder:cat_acme_recorder"
RECORDER_USERS = ("//acme/model:", "//app/signer:", "//acme/recorder:")
VISIBILITY = {
    RECORDER: {"//acme/model:__pkg__", "//acme/standin:__pkg__", "//app/signer:__pkg__"},
    "//acme/standin:cat_acme_standin": {"//cli:__pkg__"},
}


def query(bazel, expr, output="label"):
    p = subprocess.run(bazel + ["query", "--output=" + output, "--noshow_progress", expr],
                       cwd=ROOT, capture_output=True, text=True, timeout=600)
    if p.returncode != 0:
        raise RuntimeError("bazel query %r failed: %s" % (expr, p.stderr.strip()[-400:]))
    return p.stdout


def check(bazel=("bazel",)):
    bazel = list(bazel)
    failures = []
    try:
        for d in DRIVERS:
            labels = query(bazel, "deps(%s)" % d).split()
            if not labels:
                failures.append("%s: empty closure" % d)
            bad = [l for l in labels if l.startswith(FORBIDDEN)]
            if bad:
                failures.append("%s links the stand-in or A's test driver: %s" % (d, ", ".join(bad[:5])))
            users = query(bazel, "rdeps(deps(%s), %s, 1)" % (d, RECORDER)).split()
            stray = [u for u in users if not u.startswith(RECORDER_USERS)]
            if stray:
                failures.append("%s: recording authority reachable from %s" % (d, ", ".join(stray[:5])))
        for target, want in VISIBILITY.items():
            got = set()
            for line in query(bazel, target, output="build").splitlines():
                line = line.strip()
                if line.startswith("visibility"):
                    got = {v.strip().strip('"') for v in line.split("[", 1)[1].rsplit("]", 1)[0].split(",") if v.strip()}
            if got != want:
                failures.append("%s visibility %s, expected %s" % (target, sorted(got), sorted(want)))
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as e:
        failures.append("query failed (fail closed): %s" % e)
    return failures


def main():
    failures = check()
    for f in failures:
        print("FAIL " + f)
    print("PASS: confinement" if not failures else "FAIL: %d confinement failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
