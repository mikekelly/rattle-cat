"""A's §A.7 traces through the proved driver, expecting exactly the twin's known answers.

    python3 -I tests/acme_traces.py [bazel-bin/cli/acmecli]

The driver (cli/src/main.rt) starts from `cat_acme::fixture::bootstrap`, exactly the twin's
`bootstrap` with Kats.antt's keys (root [1], intermediate [2], cat.test leaf [3], DER [4]), and
every state change goes through `cat_acme::acme::transition` (exactly the twin's `step` on every
timed input, its overflow rows included) or the stand-in signer (exactly the twin's `step` on
`SignerIn`, with the consumed authorization's whole token). Each answer ends with the twin's
`counters` of every operation, emitted/actions/successes/signatures/commits/acks, joined by `,`
(`-` before the first). Each expected line is the twin's answer in acme/twin/specs/Kats.antt,
OpKats.antt or acme/laws/specs/Traces.antt, cited by theorem name.

The `order`, `orders`, `authz`, `challenge`, `cert` and `issued` lines are diagnostic reads of the state, outside the
trace semantics (no expiry, no ownership check, no transition); so is the driver's end-of-input
cleanup (it drops each authorization it still holds through the stand-in, unprinted).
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
N = "-"  # no operation yet
Z = "0/0/0/0/0/0"  # op 0, untouched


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
    ("1000 key 05 new-account", f"reply-201-account-0 - {N}"),
    (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),
    ("1001 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {N}"),  # challenge_effect
    ("1002 challenge-result 0 1 valid", f"applied - {N}"),
    ("1002 order 0", "order ready - -"),  # success_ready
]
TO_POLICY = TO_READY + [
    (f"1003 {FINALIZE}", f"noreply evaluate-0 {Z}"),  # success_finalize_defers, _evaluates
]
TO_SIGNING = TO_POLICY + [
    ("1003 policy 0 approve", "noreply sign-0-2 1/0/0/0/0/0"),  # success_policy_defers, p1_sign
]
TO_EXECUTED = TO_SIGNING + [
    (f"1003 signer-run 0 produced {SIG}", "applied - 1/1/1/0/0/0"),
    ("1003 executed 0", "applied - 1/1/1/0/0/1"),
]
TO_VALID = TO_EXECUTED + [
    (f"1003 signed 0 {SIG} 0", "reply-200-order-0 - 1/1/1/1/1/1"),  # success_signed_reply
]
ORDERED = [
    (f"1000 key 05 new-order - {TOK}", f"reply-400-accountDoesNotExist - {N}"),
    ("1000 key 05 new-account", f"reply-201-account-0 - {N}"),
    (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),
]
# Laws Traces.antt's `two_ready`: orders 0 and 1 of account 0, both ready.
TWO_READY = [
    ("1000 key 05 new-account", f"reply-201-account-0 - {N}"),
    (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),
    (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-1 - {N}"),
    ("1001 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {N}"),
    ("1001 by 0 respond 1", f"reply-200-challenge-1 validate-1-1-{TOK}-05 {N}"),
    ("1002 challenge-result 0 1 valid", f"applied - {N}"),
    ("1002 challenge-result 1 1 valid", f"applied - {N}"),
]
CSR2 = f"ok 08 0a {EXAMPLE}"  # Traces.antt `csr2`: der [8], key [10]
FINALIZE1 = f"by 0 finalize 1 08 {CSR2}"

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
    # response_delivery: the commit's reply is lost. Recovery is exactly GetOrder then GetCert,
    # with no further finalize (THEOREM.md). The HEAD newNonce that precedes them is F's (the
    # nonce is not in A's model) and is outside this driver.
    "lost_reply": ("approve", TO_VALID + [
        ("1004 by 0 get-order 0", "reply-200-order-0 - 1/1/1/1/1/1"),  # lost_reply_order
        ("1005 by 0 get-cert 0", "reply-200-cert-0 - 1/1/1/1/1/1"),  # lost_reply_cert, _counters
        ("1005 order 0", "order valid 0 -"),  # lost_reply_same_orders
        ("1005 cert 0", f"cert 2 {SIG}"),  # lost_reply_same_store
        ("1005 issued", "issued 4 store 1 tokens 0"),
    ]),
    # Loss of each read's reply (R3-R7, R9): after the finalize's own reply was delivered, the
    # owner reads, the reply is lost, and the owner reads again: the same reply, and the state
    # unchanged (the diagnostic reads before and after; GetCert names the same stored DER and
    # the chain's intermediate is the bootstrap's). R5's lost poll is this get-order pair, not a
    # lost finalize (that is `lost_reply`): no finalize is sent here at all.
    "lost_reads": ("approve", TO_VALID + [
        ("1004 order 0", "order valid 0 -"),
        ("1004 orders 0", "orders 0"),
        ("1004 authz 0", "authz valid"),
        ("1004 challenge 0", "challenge valid 1 1002 -"),
        ("1004 cert 0", f"cert 2 {SIG}"),
        ("1004 issued", "issued 4 store 1 tokens 0"),
        ("1004 by 0 get-account 0", "reply-200-account-0 - 1/1/1/1/1/1"),
        ("1005 by 0 get-account 0", "reply-200-account-0 - 1/1/1/1/1/1"),  # its reply was lost; the same reply
        ("1006 by 0 get-orders 0", "reply-200-orders-0 - 1/1/1/1/1/1"),
        ("1007 by 0 get-orders 0", "reply-200-orders-0 - 1/1/1/1/1/1"),  # its reply was lost; the same reply
        ("1008 by 0 get-order 0", "reply-200-order-0 - 1/1/1/1/1/1"),
        ("1009 by 0 get-order 0", "reply-200-order-0 - 1/1/1/1/1/1"),  # its reply was lost; the same reply
        ("1010 by 0 get-authz 0", "reply-200-authz-0 - 1/1/1/1/1/1"),
        ("1011 by 0 get-authz 0", "reply-200-authz-0 - 1/1/1/1/1/1"),  # its reply was lost; the same reply
        ("1012 by 0 get-challenge 0", "reply-200-challenge-0 - 1/1/1/1/1/1"),
        ("1013 by 0 get-challenge 0", "reply-200-challenge-0 - 1/1/1/1/1/1"),  # its reply was lost; the same reply
        ("1014 by 0 get-cert 0", "reply-200-cert-0 - 1/1/1/1/1/1"),
        ("1015 by 0 get-cert 0", "reply-200-cert-0 - 1/1/1/1/1/1"),  # its reply was lost; the same reply
        ("1016 order 0", "order valid 0 -"),
        ("1016 orders 0", "orders 0"),
        ("1016 authz 0", "authz valid"),
        ("1016 challenge 0", "challenge valid 1 1002 -"),
        ("1016 cert 0", f"cert 2 {SIG}"),
        ("1016 issued", "issued 4 store 1 tokens 0"),
    ]),
    # A repeated finalize while processing and after valid, and repeated sign inputs: refused,
    # nothing created, no second Sign.
    "overlapping_finalize": ("approve", TO_POLICY + [
        (f"1003 {FINALIZE}", f"reply-403-orderNotReady - {Z}"),  # overlap_processing(_state)
        ("1003 policy 1 approve", f"stale-nosuchid - {Z}"),  # same_order_no_second_sign
        ("1003 issued", "issued 3 store 0 tokens 0"),
    ] + TO_SIGNING[len(TO_POLICY):] + [
        (f"1003 {FINALIZE}", "reply-403-orderNotReady - 1/0/0/0/0/0"),
        ("1003 policy 1 approve", "stale-nosuchid - 1/0/0/0/0/0"),  # same_order_no_second_sign
        (f"1003 signer-run 0 produced {SIG}", "applied - 1/1/1/0/0/0"),
        (f"1003 signer-run 0 produced {SIG}", "stale-notoken - 1/1/1/0/0/0"),  # stale_second_signer_run
        ("1003 executed 0", "applied - 1/1/1/0/0/1"),
        (f"1003 signed 0 {SIG} 0", "reply-200-order-0 - 1/1/1/1/1/1"),
        (f"1004 {FINALIZE}", "reply-403-orderNotReady - 1/1/1/1/1/1"),  # overlap_valid(_counters)
        (f"1004 signed 0 {SIG} 0", "stale-wrongstage - 1/1/1/1/1/1"),  # repeat_completion_stale
        (f"1004 signer-run 0 produced {SIG}", "stale-notoken - 1/1/1/1/1/1"),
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
        ("4599 by 0 get-order 0", f"reply-200-order-0 - {N}"),
        ("4599 order 0", "order pending - -"),  # expiry_before
        ("4600 by 0 get-order 0", f"reply-200-order-0 - {N}"),
        ("4600 order 0", "order invalid - -"),  # expiry_after
        ("4600 authz 0", "authz invalid"),  # expiry_authz
    ]),
    "expiry_ready": ("approve", TO_READY + [
        (f"4600 {FINALIZE}", f"reply-403-orderNotReady - {N}"),  # expiry_finalize(_counters)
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
        ("1002 challenge-result 0 1 invalid", f"applied - {N}"),
        ("1002 order 0", "order invalid - -"),  # challenge_validation_order
        ("1002 authz 0", "authz invalid"),  # challenge_validation_authz
        ("1002 challenge 0", "challenge invalid 1 - unauthorized"),
    ]),
    # A result for a challenge that is already valid (Kats challenge_stale_attempt).
    "challenge_result_after_valid": ("approve", TO_READY + [
        ("1003 challenge-result 0 1 invalid", f"stale-wrongstage - {N}"),  # challenge_stale_attempt
        ("1003 challenge 0", "challenge valid 1 1002 -"),
    ]),
    # A live wrong attempt: the challenge is processing at attempt 1 and a result for attempt 2
    # (or 0) arrives: Stale Mismatch, the challenge stays processing; the right one applies.
    "challenge_wrong_attempt": ("approve", TO_READY[:3] + [
        ("1002 challenge 0", "challenge processing 1 - -"),
        ("1002 challenge-result 0 2 valid", f"stale-mismatch - {N}"),
        ("1002 challenge-result 0 0 invalid", f"stale-mismatch - {N}"),
        ("1002 challenge 0", "challenge processing 1 - -"),
        ("1002 authz 0", "authz pending"),
        ("1002 challenge-result 0 1 valid", f"applied - {N}"),
        ("1002 challenge 0", "challenge valid 1 1002 -"),
        ("1002 order 0", "order ready - -"),
    ]),
    # R4 (A-CR3): the owner's order list names its orders that are not invalid, in creation
    # order (order 3 fails its challenge and leaves the visible list); another account gets 403,
    # an unknown account 404; a repeat after a lost reply answers the same, state unchanged.
    "get_orders": ("approve", [
        ("1000 key 05 new-account", f"reply-201-account-0 - {N}"),
        ("1000 key 06 new-account", f"reply-201-account-1 - {N}"),
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),
        (f"1000 by 1 new-order {EXAMPLE} {TOK}", f"reply-201-order-1 - {N}"),
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-2 - {N}"),
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-3 - {N}"),
        ("1001 by 0 respond 3", f"reply-200-challenge-3 validate-3-1-{TOK}-05 {N}"),
        ("1001 orders 0", "orders 0 2 3"),
        ("1002 challenge-result 3 1 invalid", f"applied - {N}"),
        ("1002 order 3", "order invalid - -"),
        ("1002 by 0 get-orders 0", f"reply-200-orders-0 - {N}"),
        ("1002 orders 0", "orders 0 2"),
        ("1002 by 0 get-orders 0", f"reply-200-orders-0 - {N}"),  # the reply was lost; repeated
        ("1002 orders 0", "orders 0 2"),
        ("1001 by 1 get-orders 1", f"reply-200-orders-1 - {N}"),
        ("1001 orders 1", "orders 1"),
        ("1001 by 1 get-orders 0", f"reply-403-unauthorized - {N}"),
        ("1001 by 0 get-orders 7", f"reply-404-malformed - {N}"),
        ("1001 by 7 get-orders 7", f"reply-404-malformed - {N}"),
        ("1001 key 05 get-orders 0", f"reply-400-malformed - {N}"),
    ]),
    # response_delivery for the other POSTs: each reply is lost and the request repeated. The
    # state is as committed: newAccount with the same key returns the same account; newOrder is
    # not idempotent and creates a new order; a repeated challenge ack returns the challenge
    # unchanged, with no second validation.
    "lost_other_posts": ("approve", [
        ("1000 key 05 new-account", f"reply-201-account-0 - {N}"),
        ("1000 key 05 new-account", f"reply-200-account-0 - {N}"),  # existing_account
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-1 - {N}"),
        ("1000 orders 0", "orders 0 1"),
        ("1001 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {N}"),
        ("1001 by 0 respond 0", f"reply-200-challenge-0 - {N}"),
        ("1001 challenge 0", "challenge processing 1 - -"),
        ("1002 challenge-result 0 1 valid", f"applied - {N}"),
        ("1002 by 0 respond 0", f"reply-200-challenge-0 - {N}"),
        ("1002 challenge 0", "challenge valid 1 1002 -"),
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
    # Duplicate and reordered signer and sign inputs (Traces.antt).
    "duplicates_reordered": ("approve", TO_POLICY + [
        ("1003 signer-drop 0", f"stale-notoken - {Z}"),  # reorder_drop_before_policy
        ("1003 executed 0", f"stale-wrongstage - {Z}"),  # stale_sign_before_policy
    ] + TO_SIGNING[len(TO_POLICY):] + [
        ("1003 policy 0 approve", "stale-wrongstage - 1/0/0/0/0/0"),  # dup_policy_result
        ("1003 executed 0", "stale-mismatch - 1/0/0/0/0/0"),
        (f"1003 signer-run 0 produced {SIG}", "applied - 1/1/1/0/0/0"),
        ("1003 not-executed 0", "stale-mismatch - 1/1/1/0/0/0"),  # reorder_not_executed_after_run
        (f"1003 signed 0 {SIG} 0", "stale-wrongstage - 1/1/1/0/0/0"),  # reorder_completed_before_executed
        ("1003 signer-drop 0", "stale-notoken - 1/1/1/0/0/0"),  # dup_signer_drop_after_run
        ("1003 executed 0", "applied - 1/1/1/0/0/1"),
        ("1003 executed 0", "stale-wrongstage - 1/1/1/0/0/1"),  # dup_sign_executed
        (f"1003 signed 0 {SIG} 0", "reply-200-order-0 - 1/1/1/1/1/1"),
    ]),
    # A genuine two-operation record mismatch: op 0's record is entry 0, op 1's is entry 1
    # (Traces.antt `two_signed`); each op is shown the other's existing record, at P6 and at P9.
    "two_op_records": ("approve", TWO_READY + [
        (f"1003 {FINALIZE}", f"noreply evaluate-0 {Z}"),
        (f"1003 {FINALIZE1}", f"noreply evaluate-1 {Z},{Z}"),
        ("1003 policy 0 approve", f"noreply sign-0-2 1/0/0/0/0/0,{Z}"),
        ("1003 policy 1 approve", "noreply sign-1-3 1/0/0/0/0/0,1/0/0/0/0/0"),
        (f"1003 signer-run 0 produced {SIG}", "applied - 1/1/1/0/0/0,1/0/0/0/0/0"),
        ("1003 signer-run 1 produced 2b", "applied - 1/1/1/0/0/0,1/1/1/0/0/0"),
        ("1003 executed 0", "applied - 1/1/1/0/0/1,1/1/1/0/0/0"),
        ("1003 signed 0 2b 1", "stale-mismatch - 1/1/1/0/0/1,1/1/1/0/0/0"),  # other_op_record
        ("1003 signed 0 2b 0", "stale-mismatch - 1/1/1/0/0/1,1/1/1/0/0/0"),  # other_signature
        (f"1003 signed 0 {SIG} 0", "reply-200-order-0 - 1/1/1/1/1/1,1/1/1/0/0/0"),  # own_record
        ("1003 executed 1", "applied - 1/1/1/1/1/1,1/1/1/0/0/1"),
        ("1003 uncertain 1", "reply-500-serverInternal - 1/1/1/1/1/1,1/1/1/0/0/1"),
        (f"1004 found 1 {SIG} 0", "stale-mismatch - 1/1/1/1/1/1,1/1/1/0/0/1"),
        ("1004 found 1 2b 1", "applied - 1/1/1/1/1/1,1/1/1/1/1/1"),
        ("1004 order 1", "order valid 1 -"),
        ("1004 issued", "issued 5 store 2 tokens 0"),
    ]),
    # Finalize by the owner and by another account at every status (Traces.antt finalize_*):
    # order 0 pending, 1 ready, 2 processing, 3 valid, 4 invalid (challenge failed), 5 invalid
    # (expired); account 1 owns nothing. Ownership is decided before status.
    "finalize_matrix": ("approve", [
        ("1000 key 05 new-account", f"reply-201-account-0 - {N}"),
        ("1000 key 06 new-account", f"reply-201-account-1 - {N}"),
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-1 - {N}"),
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-2 - {N}"),
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-3 - {N}"),
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-4 - {N}"),
        (f"10 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-5 - {N}"),
        ("1001 by 0 respond 1", f"reply-200-challenge-1 validate-1-1-{TOK}-05 {N}"),
        ("1001 by 0 respond 2", f"reply-200-challenge-2 validate-2-1-{TOK}-05 {N}"),
        ("1001 by 0 respond 3", f"reply-200-challenge-3 validate-3-1-{TOK}-05 {N}"),
        ("1001 by 0 respond 4", f"reply-200-challenge-4 validate-4-1-{TOK}-05 {N}"),
        ("1002 challenge-result 1 1 valid", f"applied - {N}"),
        ("1002 challenge-result 2 1 valid", f"applied - {N}"),
        ("1002 challenge-result 3 1 valid", f"applied - {N}"),
        ("1002 challenge-result 4 1 invalid", f"applied - {N}"),
        (f"1003 by 0 finalize 2 07 {GOOD_CSR}", f"noreply evaluate-0 {Z}"),
        (f"1003 by 0 finalize 3 08 {CSR2}", f"noreply evaluate-1 {Z},{Z}"),
        ("1003 policy 1 approve", f"noreply sign-1-2 {Z},1/0/0/0/0/0"),
        (f"1003 signer-run 1 produced {SIG}", f"applied - {Z},1/1/1/0/0/0"),
        ("1003 executed 1", f"applied - {Z},1/1/1/0/0/1"),
        (f"1003 signed 1 {SIG} 0", f"reply-200-order-3 - {Z},1/1/1/1/1/1"),
        ("4000 by 0 get-order 5", f"reply-200-order-5 - {Z},1/1/1/1/1/1"),  # order 5 expires here
        ("4000 order 0", "order pending - -"),
        ("4000 order 1", "order ready - -"),
        ("4000 order 2", "order processing - -"),
        ("4000 order 3", "order valid 0 -"),
        ("4000 order 4", "order invalid - -"),
        ("4000 order 5", "order invalid - -"),
        (f"4000 by 1 finalize 0 07 {GOOD_CSR}", f"reply-403-unauthorized - {Z},1/1/1/1/1/1"),  # finalize_pending_other
        (f"4000 by 1 finalize 1 07 {GOOD_CSR}", f"reply-403-unauthorized - {Z},1/1/1/1/1/1"),  # finalize_ready_other
        (f"4000 by 1 finalize 2 07 {GOOD_CSR}", f"reply-403-unauthorized - {Z},1/1/1/1/1/1"),  # finalize_processing_other
        (f"4000 by 1 finalize 3 07 {GOOD_CSR}", f"reply-403-unauthorized - {Z},1/1/1/1/1/1"),  # finalize_valid_other
        (f"4000 by 1 finalize 4 07 {GOOD_CSR}", f"reply-403-unauthorized - {Z},1/1/1/1/1/1"),
        (f"4000 by 1 finalize 5 07 {GOOD_CSR}", f"reply-403-unauthorized - {Z},1/1/1/1/1/1"),  # finalize_invalid_other
        (f"4000 by 1 finalize 9 07 {GOOD_CSR}", f"reply-404-malformed - {Z},1/1/1/1/1/1"),
        (f"4000 by 0 finalize 0 07 {GOOD_CSR}", f"reply-403-orderNotReady - {Z},1/1/1/1/1/1"),  # finalize_pending_owner
        (f"4000 by 0 finalize 2 07 {GOOD_CSR}", f"reply-403-orderNotReady - {Z},1/1/1/1/1/1"),
        (f"4000 by 0 finalize 3 07 {GOOD_CSR}", f"reply-403-orderNotReady - {Z},1/1/1/1/1/1"),
        (f"4000 by 0 finalize 4 07 {GOOD_CSR}", f"reply-403-orderNotReady - {Z},1/1/1/1/1/1"),
        (f"4000 by 0 finalize 5 07 {GOOD_CSR}", f"reply-403-orderNotReady - {Z},1/1/1/1/1/1"),  # finalize_invalid_owner
        (f"4000 by 0 finalize 9 07 {GOOD_CSR}", f"reply-404-malformed - {Z},1/1/1/1/1/1"),  # finalize_unknown
        (f"4000 by 0 finalize 1 07 {GOOD_CSR}", f"noreply evaluate-2 {Z},1/1/1/1/1/1,{Z}"),
    ]),
    # Capacity at a small fixture configuration (Traces.antt small_cfg): 1 account, 1 order.
    "capacity_small": ("approve 9223372036854775808 100000000 1 1 1", [
        ("1000 key 05 new-account", f"reply-201-account-0 - {N}"),
        ("1000 key 06 new-account", f"reply-500-serverInternal - {N}"),  # capacity_accounts
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-500-serverInternal - {N}"),  # capacity_orders
        ("1000 order 1", "order none"),
    ]),
    # One outstanding operation (Traces.antt outstanding_cfg): the second finalize is refused
    # while the first is open, the order stays ready, and is accepted once it resolves.
    "capacity_outstanding": ("approve 9223372036854775808 100000000 64 256 1", TWO_READY + [
        (f"1003 {FINALIZE}", f"noreply evaluate-0 {Z}"),
        (f"1003 {FINALIZE1}", f"reply-500-serverInternal - {Z}"),  # capacity_outstanding
        ("1003 order 1", "order ready - -"),
        ("1003 policy 0 approve", "noreply sign-0-2 1/0/0/0/0/0"),
        (f"1003 signer-run 0 produced {SIG}", "applied - 1/1/1/0/0/0"),
        ("1003 executed 0", "applied - 1/1/1/0/0/1"),
        (f"1003 signed 0 {SIG} 0", "reply-200-order-0 - 1/1/1/1/1/1"),
        (f"1003 {FINALIZE1}", f"noreply evaluate-1 1/1/1/1/1/1,{Z}"),  # capacity_released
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
    # The preparation domain (B-CR1): before 60 s, P1b (prep_too_early).
    "prep_too_early": ("approve", [
        ("10 key 05 new-account", f"reply-201-account-0 - {N}"),
        (f"10 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),
        ("11 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {N}"),
        ("12 challenge-result 0 1 valid", f"applied - {N}"),
        (f"30 {FINALIZE}", f"noreply evaluate-0 {Z}"),
        ("30 policy 0 approve", f"reply-500-serverInternal - {Z}"),  # prep_too_early(_stage)
        ("30 issued", "issued 4 store 0 tokens 0"),
    ]),
    # From 2050 on (2524608000), P1b; the second before, P1 (prep_too_late, prep_last_second).
    "prep_too_late": ("approve 9223372036854775808 9000000000", [
        ("2524607000 key 05 new-account", f"reply-201-account-0 - {N}"),
        (f"2524607000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),
        ("2524607001 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {N}"),
        ("2524607002 challenge-result 0 1 valid", f"applied - {N}"),
        (f"2524608000 {FINALIZE}", f"noreply evaluate-0 {Z}"),
        ("2524608000 policy 0 approve", f"reply-500-serverInternal - {Z}"),  # prep_too_late
        ("2524608000 order 0", "order invalid - serverInternal"),
    ]),
    "prep_last_second": ("approve 9223372036854775808 9000000000", [
        ("2524607000 key 05 new-account", f"reply-201-account-0 - {N}"),
        (f"2524607000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),
        ("2524607001 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {N}"),
        ("2524607002 challenge-result 0 1 valid", f"applied - {N}"),
        (f"2524608000 {FINALIZE}", f"noreply evaluate-0 {Z}"),
        ("2524607999 policy 0 approve", "noreply sign-0-2 1/0/0/0/0/0"),  # prep_last_second
    ]),
    # B-CR4: a full CSR-verification log is 500, not badCSR, and the order stays ready.
    "log_full": ("approve", TO_READY + [
        ("1003 by 0 finalize 0 07 err log-full", f"reply-500-serverInternal - {N}"),  # log_full_500
        ("1003 order 0", "order ready - -"),  # log_full_stays_ready
    ]),
    "finalize_pending": ("approve", ORDERED + [
        (f"1001 {FINALIZE}", f"reply-403-orderNotReady - {N}"),  # finalize_pending
        ("1001 order 0", "order pending - -"),  # finalize_pending_stays
    ]),
    "deadline": ("approve", ORDERED[1:] + [
        ("4599 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {N}"),
        ("4600 challenge-result 0 1 valid", f"stale-wrongstage - {N}"),  # deadline_result_stale
        ("4600 challenge 0", "challenge invalid 1 - -"),  # deadline_challenge_invalid
        ("4600 order 0", "order invalid - -"),  # deadline_order_invalid
    ]),
    "signer_untimed": ("approve", ORDERED + [
        ("4600 signer-drop 0", f"stale-notoken - {N}"),
        ("4600 order 0", "order pending - -"),  # signer_untimed
    ]),
    "refusals": ("approve", [
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-400-accountDoesNotExist - {N}"),  # refuse_unknown_account
        ("1000 key 02 new-account", f"reply-400-badPublicKey - {N}"),  # refuse_issuer_key_account
        ("1000 key 05 new-account", f"reply-201-account-0 - {N}"),
        (f"1000 by 0 new-order {CAT} {TOK}", f"reply-400-rejectedIdentifier - {N}"),  # refuse_reserved
        (f"1000 by 0 new-order {EXAMPLE},{EXAMPLE} {TOK}", f"reply-400-malformed - {N}"),  # refuse_two_names
        (f"1000 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),
        ("1001 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {N}"),
        ("1002 challenge-result 0 1 valid", f"applied - {N}"),
        ("1003 key 05 new-account", f"reply-200-account-0 - {N}"),  # existing_account
        (f"1003 by 0 finalize 0 07 ok 08 09 {EXAMPLE}", f"reply-400-badCSR-derMismatch - {N}"),  # refuse_der_mismatch
        (f"1003 by 0 finalize 0 07 ok 07 09 {CAT}", f"reply-400-badCSR-nameMismatch - {N}"),  # refuse_names_mismatch
        (f"1003 by 0 finalize 0 07 ok 07 05 {EXAMPLE}", f"reply-400-badCSR-keyProhibited - {N}"),  # refuse_account_key_csr
        (f"1003 by 0 finalize 0 07 ok 07 03 {EXAMPLE}", f"reply-400-badCSR-keyProhibited - {N}"),  # refuse_leaf_key_csr
        ("1003 by 0 finalize 0 07 err bad-signature", f"reply-400-badCSR-badSignature - {N}"),  # refuse_bad_csr
        ("1003 by 0 finalize 0 07 none", f"reply-500-serverInternal - {N}"),  # refuse_no_csr
        ("1003 order 0", "order ready - -"),  # bad_csr_stays_ready
        ("1003 policy 3 approve", f"stale-nosuchid - {N}"),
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
        (f"1003 signed 1 {SIG} 0", "stale-nosuchid - 1/1/1/0/0/1"),  # stale_other_op
        (f"1003 signed 0 {SIG} 1", "stale-mismatch - 1/1/1/0/0/1"),  # stale_other_entry
        ("1003 signed 0 2b 0", "stale-mismatch - 1/1/1/0/0/1"),  # p6_wrong_sig
        ("1003 signer-drop 0", "stale-notoken - 1/1/1/0/0/1"),
    ]),
    # The twin's overflow rows: R2's `now + lifetime` reaching 2^64 is 500 serverInternal, but only
    # after the account, one-name, reserved/allowed and capacity guards, so those refusals keep
    # their answers at the boundary; just below it the order is created; R8's owner check comes
    # before its own overflow row.
    "overflow": ("approve", [
        ("1000 key 05 new-account", f"reply-201-account-0 - {N}"),
        (f"18446744073709550000 by 0 new-order {EXAMPLE} {TOK}", f"reply-500-serverInternal - {N}"),  # overflow_new_order
        ("18446744073709550000 order 0", "order none"),  # overflow_no_order
        (f"18446744073709548016 by 1 new-order {EXAMPLE} {TOK}", f"reply-400-accountDoesNotExist - {N}"),
        (f"18446744073709548016 key 06 new-order {EXAMPLE} {TOK}", f"reply-400-accountDoesNotExist - {N}"),
        (f"18446744073709548016 by 0 new-order {CAT} {TOK}", f"reply-400-rejectedIdentifier - {N}"),
        (f"18446744073709548016 by 0 new-order {EXAMPLE},{EXAMPLE} {TOK}", f"reply-400-malformed - {N}"),
        (f"18446744073709548016 by 0 new-order {EXAMPLE} {TOK}", f"reply-500-serverInternal - {N}"),
        ("18446744073709548016 issued", "issued 3 store 0 tokens 0"),
        (f"18446744073709548015 by 0 new-order {EXAMPLE} {TOK}", f"reply-201-order-0 - {N}"),  # overflow_boundary
        ("18446744073709548015 key 06 new-account", f"reply-201-account-1 - {N}"),
        ("18446744073709548015 by 1 respond 0", f"reply-403-unauthorized - {N}"),
        ("18446744073709548015 by 1 get-order 0", f"reply-403-unauthorized - {N}"),
        ("18446744073709548015 by 0 respond 0", f"reply-200-challenge-0 validate-0-1-{TOK}-05 {N}"),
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
