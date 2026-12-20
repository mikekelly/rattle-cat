"""Stage 3 in memory (docs/PLAN-F.md F-M3): F's dispatcher and a scripted ACME client through E's
HTTP/1.1 engines, with F's bootstrap and signer, A's transition and B's CSR, preparation and
validation, all in one process (app/memrun). JWS through the test-only `cat_jose_fixture` until
C lands (F-M5).

    python3 -I tests/memrun.py [bazel-bin/app/memrun/memrun]

Each scenario is a script and its expected answers (exact lines; `*` matches the rest of a line).
The counters are the twin's `counters` of operation 0, emitted/actions/successes/signatures/
commits/acks (ACME.md "Required observable outcomes"), then the number of `transition` calls, A's
next intermediate serial, the issued serials and the store's length.
"""

import subprocess
import sys

DEFAULT_BINARY = "bazel-bin/app/memrun/memrun"
T0 = "1766246400"  # 2025-12-20T16:00:00Z
BASE = "https://cat.test:41000"

READY = [
    ("nonce", "200 nonce=yes"),
    ("new-account", f"201 nonce=yes location={BASE}/acme/acct/0"),
    ("new-order example.test", f"201 nonce=yes location={BASE}/acme/order/0 status=pending"),
    ("authz 0", "200 nonce=yes status=pending"),
    ("respond 0", "200 nonce=yes status=valid"),
    ("order 0", "200 nonce=yes status=ready"),
]
VALID = f"200 nonce=yes status=valid certificate={BASE}/acme/cert/0"

SCENARIOS = {
    # ACME.md "Finalize, success": 200 valid, 1/1/1/1/1; the chain validates under the run's
    # root and not under another bootstrap's (the wrong issuer).
    "success": ("approve valid none", [
        ("directory", f"200 nonce=no newNonce={BASE}/acme/new-nonce"),
    ] + READY + [
        ("finalize 0 example.test", VALID),
        ("counters 0", "counters 0 1/1/1/1/1/1 transitions=10 next_serial=3 issued=4 stored=1"),
        ("cert 0", "200 nonce=yes chain=2 leaf=*"),
        ("validate run", "valid"),
        ("validate other", "refused *"),
        ("orders 0", "200 nonce=yes count=1 next=no"),
        ("account 0", "200 nonce=yes status=valid"),
        ("finalize 0 example.test", "403 orderNotReady nonce=yes detail=the order is not ready"),
        ("counters 0", "counters 0 1/1/1/1/1/1 transitions=14 next_serial=3 issued=4 stored=1"),
    ]),
    # Denial under DenyAll with AlwaysValid challenges (F-R2 S1): 403 unauthorized "issuance
    # policy denied", the order invalid with that error, 0/0/0/0/0, no serial.
    "deny": ("deny valid none", READY + [
        ("finalize 0 example.test", "403 unauthorized nonce=yes detail=issuance policy denied"),
        ("counters 0", "counters 0 0/0/0/0/0/0 transitions=8 next_serial=2 issued=3 stored=0"),
        ("order 0", "200 nonce=yes status=invalid detail=issuance policy denied"),
        ("finalize 0 example.test", "403 orderNotReady nonce=yes detail=the order is not ready"),
    ]),
    # T5-lost: the finalize reply is produced after commit and lost; then exactly the recovery
    # sequence (HEAD newNonce, POST-as-GET order, POST-as-GET cert), identical DER, the counters
    # 1/1/1/1/1 unchanged by recovery, never another finalize.
    "lost_reply": ("approve valid response_delivery", READY + [
        ("finalize 0 example.test", "lost"),
        ("counters 0", "counters 0 1/1/1/1/1/1 transitions=10 next_serial=3 issued=4 stored=1"),
        ("nonce", "200 nonce=yes"),
        ("order 0", VALID),
        ("cert 0", "200 nonce=yes chain=2 leaf=@der0"),
        ("der 0", "der 0 @der0"),
        ("validate run", "valid"),
        ("counters 0", "counters 0 1/1/1/1/1/1 transitions=12 next_serial=3 issued=4 stored=1"),
    ]),
    # A repeated request: the reused nonce is badNonce, with a fresh one.
    "repeated_request": ("approve valid none", READY + [
        ("replay", "400 badNonce nonce=yes"),
        ("order 0", "200 nonce=yes status=ready"),
        ("counters 0", "counters 0 0/0/0/0/0/0 transitions=7 next_serial=2 issued=3 stored=0"),
    ]),
    # A wrong account: another account's POST-as-GET and finalize are 403 unauthorized (H9),
    # with no operation created.
    "wrong_account": ("approve valid none", READY + [
        ("as 1", "as 1"),
        ("new-account", f"201 nonce=yes location={BASE}/acme/acct/1"),
        ("order 0", "403 unauthorized nonce=yes detail=the account does not own this resource"),
        ("finalize 0 example.test", "403 unauthorized nonce=yes detail=the account does not own this resource"),
        ("cert 0", "404 malformed nonce=yes detail=no such resource"),
        ("counters 0", "counters 0 0/0/0/0/0/0 transitions=10 next_serial=2 issued=3 stored=0"),
        ("as 0", "as 0"),
        ("order 0", "200 nonce=yes status=ready"),
    ]),
    # Mismatched CSR names: 400 badCSR name_mismatch, the order stays ready; a reserved name is
    # rejectedIdentifier at newOrder.
    "csr_names": ("approve valid none", READY + [
        ("finalize 0 other.test", "400 badCSR nonce=yes detail=CSR refused: name_mismatch"),
        ("order 0", "200 nonce=yes status=ready"),
        ("new-order cat.test", "400 rejectedIdentifier nonce=yes detail=this server issues only for example.test"),
        ("counters 0", "counters 0 0/0/0/0/0/0 transitions=9 next_serial=2 issued=3 stored=0"),
        ("finalize 0 example.test", VALID),
    ]),
    # The injection points (ACME.md "Failure injection points"), each on the finalize (the
    # challenge acknowledgement for challenge_validation).
    "before_authenticate": ("approve valid before_authenticate", READY + [
        ("finalize 0 example.test", "faulted"),
        ("counters 0", "counters 0 0/0/0/0/0/0 transitions=6 next_serial=2 issued=3 stored=0"),
        ("finalize 0 example.test", VALID),  # AUTH-BEFORE: the same nonce is still usable
    ]),
    "after_nonce_invalidate": ("approve valid after_nonce_invalidate", READY + [
        ("finalize 0 example.test", "faulted"),
        ("counters 0", "counters 0 0/0/0/0/0/0 transitions=6 next_serial=2 issued=3 stored=0"),
        ("finalize 0 example.test", "400 badNonce nonce=yes detail=bad or missing nonce"),  # AUTH-AFTER
        ("finalize 0 example.test", VALID),
    ]),
    "before_reservation": ("approve valid before_reservation", READY + [
        ("finalize 0 example.test", "500 serverInternal nonce=yes detail=internal error"),
        ("counters 0", "counters 0 0/0/0/0/0/0 transitions=8 next_serial=2 issued=3 stored=0"),
        ("order 0", "200 nonce=yes status=invalid detail=internal error"),
    ]),
    "after_reservation": ("approve valid after_reservation", READY + [
        ("finalize 0 example.test", "500 serverInternal nonce=yes detail=internal error"),
        ("counters 0", "counters 0 1/0/0/0/0/0 transitions=9 next_serial=3 issued=4 stored=0"),
        ("order 0", "200 nonce=yes status=invalid detail=internal error"),
    ]),
    "after_signing": ("approve valid after_signing", READY + [
        ("finalize 0 example.test", "500 serverInternal nonce=yes detail=internal error"),
        ("counters 0", "counters 0 1/1/1/0/0/1 transitions=10 next_serial=3 issued=4 stored=0"),
        ("order 0", "200 nonce=yes status=processing"),
    ]),
    "challenge_validation": ("approve valid challenge_validation", READY[:4] + [
        ("respond 0", "200 nonce=yes status=invalid detail=challenge validation failed"),
        ("order 0", "200 nonce=yes status=invalid"),
        ("finalize 0 example.test", "403 orderNotReady nonce=yes detail=the order is not ready"),
        ("counters 0", "counters 0 0/0/0/0/0/0 transitions=7 next_serial=2 issued=3 stored=0"),
    ]),
    # F's refusals before and in authenticate, each with exactly one nonce; the directory none.
    "refusals": ("approve valid none", [
        ("directory", f"200 nonce=no newNonce={BASE}/acme/new-nonce"),
        ("new-account", "400 badNonce nonce=yes detail=bad or missing nonce"),
        ("new-account", f"201 nonce=yes location={BASE}/acme/acct/0"),
        ("new-account", f"200 nonce=yes location={BASE}/acme/acct/0"),
        ("nonce-get", "204 nonce=yes"),
        ("order 7", "404 malformed nonce=yes detail=no such resource"),
        ("orders 0 0", "400 malformed nonce=yes detail=malformed request"),
        ("orders 0 1", "400 malformed nonce=yes detail=malformed request"),
        ("orders 0", "200 nonce=yes count=0 next=no"),
    ]),
}


def run(binary, config, script):
    lines = [f"config {config} {T0}"] + [cmd for cmd, _ in script]
    proc = subprocess.run([binary], input="".join(l + "\n" for l in lines).encode(),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600, check=False)
    return proc.returncode, proc.stdout.decode().splitlines()


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BINARY
    checks = 0
    for name, (config, script) in SCENARIOS.items():
        code, out = run(binary, config, script)
        if code != 0 or len(out) != len(script) + 1 or not out[0].startswith("ok "):
            print(f"FAIL {name}: exit {code}, output {out}")
            sys.exit(1)
        bound = {}
        for (cmd, want), got in zip(script, out[1:]):
            for key, value in bound.items():
                want = want.replace(key, value)
            if "@" in want:
                prefix, _, rest = want.partition("@")
                var = "@" + rest.split()[0]
                if not got.startswith(prefix):
                    print(f"FAIL {name}: `{cmd}` gave `{got}`, expected `{want}`")
                    sys.exit(1)
                bound[var] = got[len(prefix):].split()[0]
                want = want.replace(var, bound[var])
            ok = got.startswith(want[:-1]) if want.endswith("*") else got == want
            if not ok:
                print(f"FAIL {name}: `{cmd}` gave `{got}`, expected `{want}`")
                sys.exit(1)
            checks += 1
        counters = [g for g in out[1:] if g.startswith("counters")]
        print(f"ok {name}: {len(script)} lines; {counters[-1] if counters else ''}")
    print(f"PASS: {len(SCENARIOS)} scenarios, {checks} checks")


if __name__ == "__main__":
    main()
