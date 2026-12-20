"""A's §A.7 traces through the proved driver, expecting exactly the twin's known answers.

    python3 -I tests/acme_traces.py [bazel-bin/cli/acmecli]

The driver (cli/src/main.rt) starts from `cat_acme::fixture::bootstrap`, exactly the twin's
`bootstrap` with Kats.antt's keys (root [1], intermediate [2], cat.test leaf [3], DER [4]), and
every state change goes through `cat_acme::acme::transition` (exactly the twin's `step`, its
overflow rows included) or the signer stand-in (exactly `signer_step`). The counters are the
twin's `counters` of op 0 (of the input's op, for an op input), printed as
emitted/actions/successes/signatures/commits/acks. Each expected line is the twin's answer in
acme/twin/specs/Kats.antt or OpKats.antt, cited by theorem name.
"""

import os
import subprocess
import sys

DEFAULT_BINARY = "bazel-bin/cli/acmecli"

EXAMPLE = b"example.test".hex()
CAT = b"cat.test".hex()
TOK = "4d"  # the challenge token [77] F generated
SIG = "2a"  # the signer's signature [42]
GOOD_CSR = f"ok 07 09 {EXAMPLE}"  # der [7], key [9], names [example.test]
FINALIZE = f"by 0 finalize 0 07 {GOOD_CSR}"
Z = "0/0/0/0/0/0"


def run(binary, lines):
    proc = subprocess.run(
        [binary], input="".join(line + "\n" for line in lines).encode(),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
    return proc.returncode, proc.stdout.decode().splitlines()


def require(ok, message):
    if not ok:
        print(f"FAIL: {message}")
        sys.exit(1)


# Kats.antt's prefixes, as (input line, the twin's answer).
TO_READY = [
    ("1000 key 05 new-account", f"reply-201-account-0 - {Z}"),
    (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {Z}"),
    ("1001 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {Z}"),  # challenge_effect
    ("1002 challenge-result 0 1 valid", f"applied - {Z}"),
    ("1002 order 0", "order ready - -"),  # success_ready
]
TO_POLICY = TO_READY + [
    (f"1003 {FINALIZE}", f"noreply evaluate-0 {Z}"),  # success_finalize_defers, _evaluates
]
TO_SIGNING = TO_POLICY + [
    ("1003 policy 0 approve", f"noreply sign-0-2 1/0/0/0/0/0"),  # success_policy_defers, p1_sign
]
TO_EXECUTED = TO_SIGNING + [
    (f"1003 signer-run 0 produced {SIG}", "applied - 1/1/1/0/0/0"),
    ("1003 executed 0", "applied - 1/1/1/0/0/1"),
]
TO_VALID = TO_EXECUTED + [
    (f"1003 signed 0 {SIG} 0", "reply-200-order-0 - 1/1/1/1/1/1"),  # success_signed_reply
]
ORDERED = [
    (f"1000 key 05 new-order - {TOK}", f"reply-400-accountDoesNotExist - {Z}"),
    ("1000 key 05 new-account", f"reply-201-account-0 - {Z}"),
    (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {Z}"),
]

TRACES = {
    "success": ("approve", TO_VALID + [
        ("1003 order 0", "order valid 0 -"),  # success_valid
        ("1003 issued", "issued 4 store 1 tokens 0"),  # success_issued, success_counters
        ("1003 cert 0", f"cert 2 {SIG}"),  # success_chain
    ]),
    "deny": ("deny", TO_POLICY + [
        ("1003 policy 0 approve", f"stale-mismatch - {Z}"),  # deny_approve_stale
        ("1003 policy 0 deny", f"reply-403-unauthorized - {Z}"),  # deny_reply, deny_counters
        ("1003 order 0", "order invalid - unauthorized"),  # deny_invalid, deny_error
        ("1004 policy 0 approve", f"stale-wrongstage - {Z}"),  # deny_then_approve_stale
        ("1004 issued", "issued 3 store 0 tokens 0"),  # deny_no_serial
    ]),
    # response_delivery: the commit's reply is lost; the order and its certificate are recovered
    # by POST-as-GET, unchanged, and nothing finalizes, approves or signs again.
    "lost_reply": ("approve", TO_VALID + [
        ("1004 by 0 get-order 0", "reply-200-order-0 - 1/1/1/1/1/1"),  # lost_reply_order
        ("1005 by 0 get-cert 0", "reply-200-cert-0 - 1/1/1/1/1/1"),  # lost_reply_cert
        ("1005 order 0", "order valid 0 -"),  # lost_reply_same_orders
        ("1005 cert 0", f"cert 2 {SIG}"),  # lost_reply_same_store
        ("1005 issued", "issued 4 store 1 tokens 0"),  # lost_reply_counters
        (f"1005 {FINALIZE}", "reply-403-orderNotReady - 1/1/1/1/1/1"),  # overlap_valid
        (f"1005 signed 0 {SIG} 0", "stale-wrongstage - 1/1/1/1/1/1"),  # repeat_completion_stale
        (f"1005 signer-run 0 produced {SIG}", "stale-notoken - 1/1/1/1/1/1"),
    ]),
    "overlapping_finalize": ("approve", TO_POLICY + [
        (f"1003 {FINALIZE}", f"reply-403-orderNotReady - {Z}"),  # overlap_processing(_state)
        ("1003 issued", "issued 3 store 0 tokens 0"),
    ] + TO_SIGNING[len(TO_POLICY):] + [
        (f"1003 {FINALIZE}", "reply-403-orderNotReady - 1/0/0/0/0/0"),
        ("1003 policy 0 approve", "stale-wrongstage - 1/0/0/0/0/0"),
        (f"1003 signer-run 0 produced {SIG}", "applied - 1/1/1/0/0/0"),
        (f"1003 signer-run 0 produced {SIG}", "stale-notoken - 1/1/1/0/0/0"),  # stale_second_signer_run
        ("1003 executed 0", "applied - 1/1/1/0/0/1"),
        (f"1003 signed 0 {SIG} 0", "reply-200-order-0 - 1/1/1/1/1/1"),
        (f"1004 {FINALIZE}", "reply-403-orderNotReady - 1/1/1/1/1/1"),  # overlap_valid(_counters)
        ("1004 issued", "issued 4 store 1 tokens 0"),
    ]),
    # after_signing: P8, the order never expires, then P9 (uncertain_*).
    "uncertain": ("approve", TO_EXECUTED + [
        ("1003 uncertain 0", "reply-500-serverInternal - 1/1/1/0/0/1"),  # uncertain_reply, _counters
        ("1003 order 0", "order processing - -"),  # uncertain_processing
        ("9000 by 0 get-order 0", "reply-200-order-0 - 1/1/1/0/0/1"),
        ("9000 order 0", "order processing - -"),  # uncertain_no_expiry
        ("9000 not-signed 0", "stale-mismatch - 1/1/1/0/0/1"),  # uncertain_not_signed_stale
        ("9000 found 0 2b 0", "stale-mismatch - 1/1/1/0/0/1"),  # uncertain_wrong_sig
        (f"9000 found 0 {SIG} 0", "applied - 1/1/1/1/1/1"),  # uncertain_found(_counters)
        ("9000 order 0", "order valid 0 -"),  # uncertain_found_valid
        (f"9001 found 0 {SIG} 0", "stale-wrongstage - 1/1/1/1/1/1"),  # uncertain_found_twice
    ]),
    "expiry_pending": ("approve", ORDERED + [
        ("4599 by 0 get-order 0", f"reply-200-order-0 - {Z}"),
        ("4599 order 0", "order pending - -"),  # expiry_before
        ("4600 by 0 get-order 0", f"reply-200-order-0 - {Z}"),
        ("4600 order 0", "order invalid - -"),  # expiry_after
        ("4600 authz 0", "authz invalid"),  # expiry_authz
    ]),
    "expiry_ready": ("approve", TO_READY + [
        (f"4600 {FINALIZE}", f"reply-403-orderNotReady - {Z}"),  # expiry_finalize(_counters)
        ("4600 order 0", "order invalid - -"),  # expiry_ready
        ("4600 issued", "issued 3 store 0 tokens 0"),
    ]),
    "before_reservation": ("approve", TO_POLICY + [
        ("1003 policy-lost 0", f"reply-500-serverInternal - {Z}"),  # before_reservation_*
        ("1003 issued", "issued 3 store 0 tokens 0"),  # before_reservation_no_serial
        ("1003 order 0", "order invalid - serverInternal"),  # before_reservation_invalid
    ]),
    "after_reservation": ("approve", TO_SIGNING + [
        ("1003 signer-drop 0", "applied - 1/0/0/0/0/0"),
        ("1003 executed 0", "stale-mismatch - 1/0/0/0/0/0"),  # after_reservation_executed_stale
        ("1003 not-executed 0", "reply-500-serverInternal - 1/0/0/0/0/0"),  # after_reservation_*
        ("1003 issued", "issued 4 store 0 tokens 0"),  # after_reservation_serial_burned
        ("1003 order 0", "order invalid - serverInternal"),  # after_reservation_invalid
    ]),
    "challenge_validation": ("approve", TO_READY[:3] + [
        ("1002 challenge-result 0 1 invalid", f"applied - {Z}"),
        ("1002 order 0", "order invalid - -"),  # challenge_validation_order
        ("1002 authz 0", "authz invalid"),  # challenge_validation_authz
    ]),
    "challenge_stale_attempt": ("approve", TO_READY + [
        ("1003 challenge-result 0 1 invalid", f"stale-wrongstage - {Z}"),  # challenge_stale_attempt
    ]),
    "sign_failed": ("approve", TO_SIGNING + [
        ("1003 signer-run 0 error", "applied - 1/1/0/0/0/0"),
        ("1003 executed 0", "applied - 1/1/0/0/0/1"),
        ("1003 signed 0 - 0", "stale-mismatch - 1/1/0/0/0/1"),  # sign_failed_no_signed
        ("1003 sign-failed 0 1", "reply-500-serverInternal - 1/1/0/0/0/1"),  # sign_failed_*
        ("1003 order 0", "order invalid - serverInternal"),  # sign_failed_invalid
    ]),
    "b1_false_uncertainty": ("approve", TO_SIGNING + [
        ("1003 signer-run 0 error", "applied - 1/1/0/0/0/0"),
        ("1003 executed 0", "applied - 1/1/0/0/0/1"),
        ("1003 uncertain 0", "stale-mismatch - 1/1/0/0/0/1"),  # b1_uncertain_stale
        ("1003 sign-failed 0 1", "reply-500-serverInternal - 1/1/0/0/0/1"),
        ("1003 order 0", "order invalid - serverInternal"),  # b1_invalid, b1_counters
    ]),
    "p1a_exhausted": ("approve 2 100000000", TO_POLICY + [
        ("1003 policy 0 approve", f"reply-500-serverInternal - {Z}"),  # p1a_reply, p1a_no_sign
        ("1003 issued", "issued 3 store 0 tokens 0"),  # p1a_no_serial_issued
        ("1003 order 0", "order invalid - serverInternal"),  # p1a_invalid
    ]),
    "p1b_windowless": ("approve 9223372036854775808 900", TO_POLICY + [
        ("1003 policy 0 approve", f"reply-500-serverInternal - {Z}"),  # p1b_reply, p1b_no_sign
        ("1003 issued", "issued 4 store 0 tokens 0"),  # p1b_serial_burned
        ("1003 order 0", "order invalid - serverInternal"),  # p1b_invalid
    ]),
    "finalize_pending": ("approve", ORDERED + [
        (f"1001 {FINALIZE}", f"reply-403-orderNotReady - {Z}"),  # finalize_pending
        ("1001 order 0", "order pending - -"),  # finalize_pending_stays
    ]),
    "deadline": ("approve", ORDERED[1:] + [
        ("4599 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {Z}"),
        ("4600 challenge-result 0 1 valid", f"stale-wrongstage - {Z}"),  # deadline_result_stale
        ("4600 order 0", "order invalid - -"),  # deadline_order_invalid
    ]),
    "signer_untimed": ("approve", ORDERED + [
        ("4600 signer-drop 0", f"stale-notoken - {Z}"),
        ("4600 order 0", "order pending - -"),  # signer_untimed
    ]),
    "refusals": ("approve", [
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-400-accountDoesNotExist - {Z}"),  # refuse_unknown_account
        ("1000 key 02 new-account", f"reply-400-badPublicKey - {Z}"),  # refuse_issuer_key_account
        ("1000 key 05 new-account", f"reply-201-account-0 - {Z}"),
        (f"1000 by 0 new-order {CAT} {TOK}", f"reply-400-rejectedIdentifier - {Z}"),  # refuse_reserved
        (f"1000 by 0 new-order {EXAMPLE},{EXAMPLE} {TOK}", f"reply-400-malformed - {Z}"),  # refuse_two_names
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {Z}"),
        ("1001 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {Z}"),
        ("1002 challenge-result 0 1 valid", f"applied - {Z}"),
        ("1003 key 05 new-account", f"reply-200-account-0 - {Z}"),  # existing_account
        (f"1003 by 0 finalize 0 07 ok 08 09 {EXAMPLE}", f"reply-400-badCSR-derMismatch - {Z}"),  # refuse_der_mismatch
        (f"1003 by 0 finalize 0 07 ok 07 09 {CAT}", f"reply-400-badCSR-nameMismatch - {Z}"),  # refuse_names_mismatch
        (f"1003 by 0 finalize 0 07 ok 07 05 {EXAMPLE}", f"reply-400-badCSR-keyProhibited - {Z}"),  # refuse_account_key_csr
        (f"1003 by 0 finalize 0 07 ok 07 03 {EXAMPLE}", f"reply-400-badCSR-keyProhibited - {Z}"),  # refuse_leaf_key_csr
        ("1003 by 0 finalize 0 07 err bad-signature", f"reply-400-badCSR-badSignature - {Z}"),  # refuse_bad_csr
        ("1003 by 0 finalize 0 07 none", f"reply-500-serverInternal - {Z}"),  # refuse_no_csr
        ("1003 order 0", "order ready - -"),  # bad_csr_stays_ready
        ("1003 policy 3 approve", "stale-nosuchid - 0/0/0/0/0/0"),
    ] + TO_VALID[len(TO_READY):] + [
        ("1004 key 09 new-account", "reply-400-badPublicKey - 1/1/1/1/1/1"),  # refuse_csr_key_account
        ("1004 key 06 new-account", "reply-201-account-1 - 1/1/1/1/1/1"),
        ("1005 by 1 get-order 0", "reply-403-unauthorized - 1/1/1/1/1/1"),  # refuse_other_order
        ("1005 by 1 get-authz 0", "reply-403-unauthorized - 1/1/1/1/1/1"),  # refuse_other_authz
        ("1005 by 1 get-challenge 0", "reply-403-unauthorized - 1/1/1/1/1/1"),  # refuse_other_challenge
        ("1005 by 1 respond 0", "reply-403-unauthorized - 1/1/1/1/1/1"),  # refuse_other_respond
        ("1005 by 1 get-cert 0", "reply-403-unauthorized - 1/1/1/1/1/1"),  # refuse_other_cert
        ("1005 by 1 get-account 0", "reply-403-unauthorized - 1/1/1/1/1/1"),  # refuse_other_account
        (f"1005 by 1 finalize 0 07 {GOOD_CSR}", "reply-403-unauthorized - 1/1/1/1/1/1"),  # refuse_other_finalize
        ("1005 by 1 get-order 7", "reply-404-malformed - 1/1/1/1/1/1"),  # refuse_unknown_order
        ("1005 by 1 other", "reply-400-malformed - 1/1/1/1/1/1"),
    ]),
    "stale_ops": ("approve", TO_POLICY + [
        ("1003 policy 3 approve", f"stale-nosuchid - {Z}"),  # stale_unknown_op
        ("1003 executed 0", f"stale-wrongstage - {Z}"),  # stale_sign_before_policy
    ] + TO_EXECUTED[len(TO_POLICY):] + [
        (f"1003 signed 1 {SIG} 0", f"stale-nosuchid - {Z}"),  # stale_other_op
        (f"1003 signed 0 {SIG} 1", "stale-mismatch - 1/1/1/0/0/1"),  # stale_other_entry
        ("1003 signed 0 2b 0", "stale-mismatch - 1/1/1/0/0/1"),  # p6_wrong_sig
        ("1003 signer-drop 0", "stale-notoken - 1/1/1/0/0/1"),
    ]),
    # The twin's overflow rows: R2's `now + lifetime` reaching 2^64 is 500 serverInternal, but only
    # after the account, one-name, reserved/allowed and capacity guards, so those refusals keep
    # their answers at the boundary; just below it the order is created; R8's owner check comes
    # before its own overflow row.
    "overflow": ("approve", [
        ("1000 key 05 new-account", f"reply-201-account-0 - {Z}"),
        (f"18446744073709550000 by 0 new-order {EXAMPLE} {TOK}", f"reply-500-serverInternal - {Z}"),  # overflow_new_order
        ("18446744073709550000 order 0", "order none"),  # overflow_no_order
        (f"18446744073709548016 by 1 new-order {EXAMPLE} {TOK}", f"reply-400-accountDoesNotExist - {Z}"),
        (f"18446744073709548016 key 06 new-order {EXAMPLE} {TOK}", f"reply-400-accountDoesNotExist - {Z}"),
        (f"18446744073709548016 by 0 new-order {CAT} {TOK}", f"reply-400-rejectedIdentifier - {Z}"),
        (f"18446744073709548016 by 0 new-order {EXAMPLE},{EXAMPLE} {TOK}", f"reply-400-malformed - {Z}"),
        (f"18446744073709548016 by 0 new-order {EXAMPLE} {TOK}", f"reply-500-serverInternal - {Z}"),
        ("18446744073709548016 issued", "issued 3 store 0 tokens 0"),
        (f"18446744073709548015 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {Z}"),  # overflow_boundary
        ("18446744073709548015 key 06 new-account", f"reply-201-account-1 - {Z}"),
        ("18446744073709548015 by 1 respond 0", f"reply-403-unauthorized - {Z}"),
        ("18446744073709548015 by 1 get-order 0", f"reply-403-unauthorized - {Z}"),
        ("18446744073709548015 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {Z}"),
        ("18446744073709548015 order 0", "order pending - -"),
    ]),
}


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BINARY
    require(os.access(binary, os.X_OK), f"{binary} is not an executable; build //cli:acmecli")
    checks = 0
    for name, (config, steps) in TRACES.items():
        code, out = run(binary, [f"config {config}"] + [line for line, _ in steps])
        require(code == 0, f"{name}: exit status {code}, output {out!r}")
        want = ["ok"] + [answer for _, answer in steps]
        require(len(out) == len(want), f"{name}: {len(out)} lines, expected {len(want)}: {out!r}")
        for line, got, expected in zip(["config"] + [line for line, _ in steps], out, want):
            require(got == expected, f"{name}: {line!r} answered {got!r}, expected {expected!r}")
            checks += 1
    # Malformed input stops with status 2; a missing config is malformed.
    for lines in (["config maybe"], ["1003 policy 0 approve"], ["config approve", "1003 policy x approve"],
                  ["config approve", "1003 policy 0 perhaps"], ["config approve", "now issued"],
                  ["config approve", "1000 by 0 finalize 0 07 ok 07 09"], ["config approve", "1000 key zz new-account"]):
        code, _ = run(binary, lines)
        require(code == 2, f"{lines!r}: exit status {code}, expected 2")
        checks += 1
    print(f"PASS: {len(TRACES)} traces, {checks} checks")


if __name__ == "__main__":
    main()
