"""Runs //app/https/check:https_check once per check (each check is one process: LogIds and
IssuerIds are taken once per process) and reports each line. Expected today: every check `ok`
except `two-connections` and `loopback-two`, which fail until F-CR7 is ruled (the second connection on one
ServerCredential gets no ServerConfig). Exit 0 iff the results are exactly that expectation.

  python3 -I app/https/check/run.py [path-to-https_check]
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
CHECKS = ["exchange-wholes", "exchange-bytes-7", "exchange-bytes-1", "exchange-large", "truncated", "request-truncated",
          "garbage-to-server", "two-connections",
          "loopback", "loopback-pin-refused", "loopback-two"]
EXPECTED_FAIL = {
    "two-connections": "FAIL two-connections: second connection: no ServerConfig (F-CR7)",
    "loopback-two": "FAIL loopback-two: second connection: no response (client alert Some(0), handshake false); "
                    "server refused 1 for want of a ServerConfig (F-CR7)",
}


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
