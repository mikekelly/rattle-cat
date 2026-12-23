"""Runs //app/https/check:https_check once per check (each check is one process: LogIds and
IssuerIds are taken once per process) and reports each line. Expected: every check `ok`
(F-CR7 landed: consecutive connections retire and reuse the one ServerConfig). Exit 0 iff so.

  python3 -I app/https/check/run.py [path-to-https_check]
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
CHECKS = ["exchange-wholes", "exchange-bytes-7", "exchange-bytes-1", "exchange-large", "truncated", "request-truncated",
          "request-tail", "response-tail", "pre-submit", "garbage-to-server", "two-connections", "three-connections",
          "loopback", "loopback-pin-refused", "loopback-two", "trail-overflow"]
EXPECTED_FAIL = {}


def main():
    exe = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "bazel-bin/app/https/check/https_check")
    bad = 0
    for c in CHECKS:
        p = subprocess.run([exe, c], capture_output=True, timeout=900)
        line = p.stdout.decode(errors="replace").strip()
        want_fail = EXPECTED_FAIL.get(c)
        good = (line == want_fail and p.returncode == 1) if want_fail else (line == f"ok {c}" and p.returncode == 0)
        print(("as expected  " if good else "UNEXPECTED   ") + line)
        bad += 0 if good else 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
