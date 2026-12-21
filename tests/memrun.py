"""Stage 3 in memory (docs/PLAN-F.md F-M3): F's dispatcher and a scripted ACME client through E's
HTTP/1.1 engines, with F's bootstrap and signer, A's transition and B's CSR, preparation and
validation, all in one process (app/memrun). JWS through the test-only `cat_jose_fixture` until
C lands (F-M5); JSON payloads through `cat_wire`'s proved reader. The `client_*` scenarios are
driven by F's ACME client (`cat_client`); the others are hand scripts (negatives, injection points,
pagination).

    python3 -I tests/memrun.py [--fixture] [bazel-bin/app/memrun/memrun]

By default every scenario runs with C (rattle-jose, through F's adapter `cat_jose_c`) on both
sides; `--fixture` is the separate run with the test-only `cat_jose_fixture` instead (C-only
scenarios skipped).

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
        # The validation received this client's key authorization (C's thumbprint): 43 + 1 + 43.
        ("keyauth", "keyauth match=yes len=87"),
        ("finalize 0 example.test", VALID),
        ("counters 0", "counters 0 1/1/1/1/1/1 transitions=10 next_serial=3 issued=4 stored=1"),
        ("cert 0", "200 nonce=yes chain=2 leaf=*"),
        ("served", "served 0"),
        ("validate run", "valid"),
        ("validate other", "refused *"),
        ("orders 0", "200 nonce=yes count=1 next=no"),
        ("account 0", "200 nonce=yes status=valid"),
        ("finalize 0 example.test", "403 orderNotReady nonce=yes detail=the order is not ready"),
        ("counters 0", "counters 0 1/1/1/1/1/1 transitions=14 next_serial=3 issued=4 stored=1"),
        ("policy", "policy approve"),
        # I-5: another account's request for the certificate is refused, and nothing is served.
        ("as 1", "as 1"),
        ("new-account", f"201 nonce=yes location={BASE}/acme/acct/1"),
        ("cert 0", "403 unauthorized *"),
        ("served", "served none"),
        ("cert 1", "404 malformed *"),
        ("served", "served none"),
    ]),
    # Denial under DenyAll with AlwaysValid challenges (F-R2 S1): 403 unauthorized "issuance
    # policy denied", the order invalid with that error, 0/0/0/0/0, no serial.
    "deny": ("deny valid none", READY + [
        ("finalize 0 example.test", "403 unauthorized nonce=yes detail=issuance policy denied"),
        # the request, then the launched policy's denying PolicyResult (R-POLICY), nothing else
        ("trace", "trace refusal=none calls=1,5"),
        ("policy", "policy deny"),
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
        ("committed 0", "committed 0 @der0"),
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
        # ACME.md row 12 with the JSON reader: unknown members, notBefore, a second identifier,
        # a padded or non-canonical CSR, and a POST-as-GET with `{}` are malformed.
        ("post /acme/new-order {\"identifiers\":[{\"type\":\"dns\",\"value\":\"example.test\"}],\"notBefore\":\"x\"}", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/new-order {\"identifiers\":[{\"type\":\"dns\",\"value\":\"a\"},{\"type\":\"dns\",\"value\":\"b\"}]}", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/new-order {\"identifiers\":[{\"type\":\"dns\",\"value\":\"example.test\"}]}", "201 nonce=yes status=pending"),
        ("post /acme/order/0/finalize {\"csr\":\"AAA=\"}", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/order/0/finalize {\"csr\":\"AB\"}", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/order/0/finalize {\"csr\":\"AAAA\"}", "403 orderNotReady nonce=yes detail=the order is not ready"),
        ("post /acme/order/0 {}", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/order/0 _", "200 nonce=yes status=pending"),
        # C's JSON parse first (CR-9 #4): JSON with whitespace, reordered members and escapes is
        # read as JSON; numbers are outside the subset; a challenge ack must be a well-formed
        # object; a known key's newAccount ignores its members but must still parse.
        ("post /acme/new-order {\t\"identifiers\":[{\"value\":\"example.test\",\t\"type\":\"dns\"}]}\t", "201 nonce=yes status=pending"),
        ("post /acme/order/0/finalize {\"csr\":\"\\u0041AAA\"}", "403 orderNotReady nonce=yes detail=the order is not ready"),
        ("post /acme/chall/0 {\"anything\":1}", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/chall/0 {", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/chall/0 {}}", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/chall/0 []", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/chall/0 {\"anything\":[true,null]}", "200 nonce=yes status=valid"),
        ("post /acme/new-account x", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/new-account {\"contact\":[]}", "200 nonce=yes status=valid"),  # a known key ignores every member
        ("as 1", "as 1"),
        ("post /acme/new-account {\"contact\":[]}", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/new-account {\"onlyReturnExisting\":true}", "400 malformed nonce=yes detail=malformed request"),
        ("post /acme/new-account {\"termsOfServiceAgreed\":true}", "201 nonce=yes status=valid"),
    ]),
}

# Pagination of the orders list (PLAN.md §R, CR-2): 16 owned orders are one page; 17 are two, the
# first with `Link: <…?cursor=16>;rel="next"`; 256 are 16 pages, the last at cursor=240. Malformed
# and out-of-range cursors are 400 malformed, checked after the owner is authorized.
def orders(n):
    return [("new-order example.test", f"201 nonce=yes location={BASE}/acme/order/{i} status=pending") for i in range(n)]


START = [("nonce", "200 nonce=yes"), ("new-account", f"201 nonce=yes location={BASE}/acme/acct/0")]
SCENARIOS["pages_16"] = ("approve valid none", START + orders(16) + [
    ("orders 0", "200 nonce=yes count=16 next=no"),
    ("orders 0 16", "400 malformed nonce=yes detail=malformed request"),
])
SCENARIOS["pages_17"] = ("approve valid none", START + orders(17) + [
    ("orders 0", "200 nonce=yes count=16 next=yes"),
    ("show", f"200 OK | Content-Type: application/json | Link: <{BASE}/directory>;rel=\"index\" | Link: <{BASE}/acme/acct/0/orders?cursor=16>;rel=\"next\" | Replay-Nonce: *"),
    ("orders 0 16", "200 nonce=yes count=1 next=no"),
    ("orders 0 17", "400 malformed nonce=yes detail=malformed request"),
    ("orders 0 016", "400 malformed nonce=yes detail=malformed request"),
    ("orders 0 0", "400 malformed nonce=yes detail=malformed request"),
    ("orders 0 x", "400 malformed nonce=yes detail=malformed request"),
    ("as 1", "as 1"),
    ("new-account", f"201 nonce=yes location={BASE}/acme/acct/1"),
    ("orders 0 16", "403 unauthorized nonce=yes detail=the account does not own this resource"),
    ("orders 0 99", "403 unauthorized nonce=yes detail=the account does not own this resource"),
])
SCENARIOS["pages_256"] = ("approve valid none", START + orders(256) + [
    ("orders 0", "200 nonce=yes count=16 next=yes"),
    ("orders 0 224", "200 nonce=yes count=16 next=yes"),
    ("orders 0 240", "200 nonce=yes count=16 next=no"),
    ("orders 0 256", "400 malformed nonce=yes detail=malformed request"),
    ("new-order example.test", "500 serverInternal nonce=yes detail=internal error"),
])


# C-CR4's integration cases (rattle-http WORKSTREAMS.md, CR-7): one bounded parser decides both
# the verdict and whether the nonce is identified. A duplicate `payload` is unreadable: malformed,
# the nonce not consumed (the same nonce then works); an extra envelope member is readable:
# malformed, the nonce consumed (badNonce after); a bad `alg` is readable: row 6, consumed.
SCENARIOS["c_cr4"] = ("approve valid none", READY + [
    ("dup-payload /acme/order/0", "400 malformed nonce=yes detail=malformed request"),
    ("prev-nonce", "prev-nonce"),
    ("order 0", "200 nonce=yes status=ready"),
    ("extra-header /acme/order/0", "400 malformed nonce=yes detail=malformed request"),
    ("prev-nonce", "prev-nonce"),
    ("order 0", "400 badNonce nonce=yes detail=bad or missing nonce"),
    ("bad-alg /acme/order/0", "400 badSignatureAlgorithm nonce=yes detail=only ML-DSA-65 is supported"),
    ("prev-nonce", "prev-nonce"),
    ("order 0", "400 badNonce nonce=yes detail=bad or missing nonce"),
    ("order 0", "200 nonce=yes status=ready"),
])
C_ONLY = {"c_cr4"}

# CR-9 #3: what each dispatch crossed (Ca::crossed), the only source of the `ca` driver's
# authenticate, verify_jws, verify_csr, transition, signer and issue_leaf items. A method, media
# type or nonce refusal crosses nothing (no verify_jws); a finalize refused at row 12, before B's
# CSR verification, crosses no verify_csr; B's refusal crosses authenticate and a transition, not
# verify_csr.
SCENARIOS["crossed"] = ("approve valid none", READY + [
    ("crossed", "crossed auth=1 csr=0 transitions=1 signer=0 leaves=0"),
    ("trace", "trace refusal=none calls=1"),
    ("prev-nonce", "prev-nonce"),
    ("order 0", "400 badNonce nonce=yes detail=bad or missing nonce"),
    ("crossed", "crossed auth=0 csr=0 transitions=0 signer=0 leaves=0"),
    ("trace", "trace refusal=bad_nonce calls="),
    ("variant get /acme/order/0", "405 *"),
    ("crossed", "crossed auth=0 csr=0 transitions=0 signer=0 leaves=0"),
    ("trace", "trace refusal=method calls="),
    ("variant ctype /acme/order/0", "415 *"),
    ("crossed", "crossed auth=0 csr=0 transitions=0 signer=0 leaves=0"),
    ("trace", "trace refusal=media_type calls="),
    ("post /acme/order/0/finalize {\"csr\":\"AB\"}", "400 malformed nonce=yes detail=malformed request"),
    ("crossed", "crossed auth=0 csr=0 transitions=0 signer=0 leaves=0"),
    ("trace", "trace refusal=malformed calls="),
    ("post /acme/order/0/finalize {\"csr\":\"AAAA\"}", "400 badCSR *"),
    ("crossed", "crossed auth=1 csr=0 transitions=1 signer=0 leaves=0"),
    ("trace", "trace refusal=none calls=1"),
    ("finalize 0 example.test", VALID),
    ("crossed", "crossed auth=1 csr=1 transitions=4 signer=1 leaves=1"),
    # request, approving PolicyResult, SignExecuted, SignCompleted(Signed)
    ("trace", "trace refusal=none calls=1,4,7,9"),
    ("directory", f"200 nonce=no newNonce={BASE}/acme/new-nonce"),
    ("crossed", "crossed auth=0 csr=0 transitions=0 signer=0 leaves=0"),
    ("trace", "trace refusal=none calls="),
])

# Stage 3 with F's ACME client (cat_client, S6) driving the exchange (memrun `client`): the
# success, deny and lost_reply traces end to end, and the client's guards.
CLIENT_OK = "client nonce:200 new-account:201 new-order:201 authz:200 respond:200 authz:200"
SCENARIOS["client_success"] = ("approve valid none", [
    ("client", CLIENT_OK + " finalize:200 cert:200 => installed leaf=@fp der-match=yes"),
    ("counters 0", "counters 0 1/1/1/1/1/1 transitions=11 next_serial=3 issued=4 stored=1"),
    ("der 0", "der 0 @fp"),
    ("committed 0", "committed 0 @fp"),
    ("committed 1", "committed 1 none"),
])
SCENARIOS["client_deny"] = ("deny valid none", [
    ("client", CLIENT_OK + " finalize:403 => stop denied"),  # T5-deny: final, nothing installed
    ("counters 0", "counters 0 0/0/0/0/0/0 transitions=8 next_serial=2 issued=3 stored=0"),
    ("der 0", "der 0 none"),
    ("committed 0", "committed 0 none"),
])
SCENARIOS["client_lost_reply"] = ("approve valid response_delivery", [
    # T5-lost: exactly the recovery sequence after the lost finalize reply, never another
    # finalize; the installed leaf is the committed DER; 1/1/1/1/1 unchanged by recovery.
    ("client", CLIENT_OK + " finalize:lost nonce:200 order:200 cert:200 => installed leaf=@fp der-match=yes"),
    ("counters 0", "counters 0 1/1/1/1/1/1 transitions=12 next_serial=3 issued=4 stored=1"),
    ("der 0", "der 0 @fp"),
])
SCENARIOS["client_invalid"] = ("approve invalid none", [
    ("client", "client nonce:200 new-account:201 new-order:201 authz:200 respond:200 => stop rejected"),
    ("counters 0", "counters 0 0/0/0/0/0/0 transitions=5 next_serial=2 issued=3 stored=0"),
])
SCENARIOS["client_uncertain"] = ("approve valid after_signing", [
    # H4: the order stays processing; the client polls it (the first poll, then MAX_POLLS = 64
    # more) and installs nothing.
    ("client", CLIENT_OK + " finalize:500" + " order:200" * 65 + " => stop exhausted"),
    ("counters 0", "counters 0 1/1/1/0/0/1 transitions=75 next_serial=3 issued=4 stored=0"),
])


def run(binary, config, script, jose="c"):
    lines = [f"config {config} {T0} {jose}"] + [cmd for cmd, _ in script]
    proc = subprocess.run([binary], input="".join(l + "\n" for l in lines).encode(),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600, check=False)
    return proc.returncode, proc.stdout.decode().splitlines()


def main():
    args = sys.argv[1:]
    jose = "c"
    if args and args[0] == "--fixture":
        jose = "fixture"
        args = args[1:]
    binary = args[0] if args else DEFAULT_BINARY
    checks = 0
    ran = 0
    for name, (config, script) in SCENARIOS.items():
        if jose == "fixture" and name in C_ONLY:
            continue
        ran += 1
        code, out = run(binary, config, script, jose)
        if code != 0 or len(out) != len(script) + 1 or not out[0].startswith("ok "):
            print(f"FAIL {name}: exit {code}, {len(out)} lines for {len(script)} commands, last {out[-3:]}")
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
    print(f"PASS ({jose}): {ran} scenarios, {checks} checks")


if __name__ == "__main__":
    main()
