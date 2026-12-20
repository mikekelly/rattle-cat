"""A's §A.7 traces through the proved driver, expecting exactly the twin's known answers.

    python3 -I tests/acme_traces.py [bazel-bin/cli/acmecli]

The driver (cli/src/main.rt) starts from the twin's state after Kats.antt's `to_policy` (account
0, order 0 for example.test validated and finalized at 1003 with CSR key [9]; op 0 at
PolicyPending), which acme/model/specs/Fixture.antt proves equal to `run cfg s0 to_policy`.
Every state change goes through `op_transition` (the twin's `op_step`) or the signer stand-in
(the twin's `signer_step`), and the counters are the twin's `counters`, printed as
emitted/actions/successes/signatures/commits/acks. The expected lines are the twin's answers in
acme/twin/specs/Kats.antt and OpKats.antt (cited by theorem name); the request rows, row C and
expiry are not refined, so their inputs answer `unsupported` and nothing runs.
"""

import os
import subprocess
import sys

DEFAULT_BINARY = "bazel-bin/cli/acmecli"

# P1's Sign: op 0, intermediate serial 2 (Kats p1_sign).
SIGN = "sign-0-2"
SIG = "2a"  # the signer's signature [42]


def run(binary, lines):
    proc = subprocess.run(
        [binary], input="".join(line + "\n" for line in lines).encode(),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
    return proc.returncode, proc.stdout.decode().splitlines()


def require(ok, message):
    if not ok:
        print(f"FAIL: {message}")
        sys.exit(1)


# Each trace: its config, then (input line, the twin's answer) pairs.
TO_SIGNING = [
    ("1003 policy 0 approve", f"noreply {SIGN} 1/0/0/0/0/0"),  # success_policy_defers, p1_sign
]
TO_EXECUTED = TO_SIGNING + [
    (f"1003 signer-run 0 produced {SIG}", "applied - 1/1/1/0/0/0"),
    ("1003 executed 0", "applied - 1/1/1/0/0/1"),
]
TO_VALID = TO_EXECUTED + [
    (f"1003 signed 0 {SIG} 0", "reply-200-order-0 - 1/1/1/1/1/1"),  # success_signed_reply
]

TRACES = {
    "success": ("approve", TO_VALID + [
        ("1003 order 0", "order valid 0 -"),  # success_valid
        ("1003 issued", "issued 4 store 1 tokens 0"),  # success_issued, success_counters
        ("1003 cert 0", f"cert 2 {SIG}"),
    ]),
    "deny": ("deny", [
        ("1003 policy 0 approve", "stale-mismatch - 0/0/0/0/0/0"),  # deny_approve_stale
        ("1003 policy 0 deny", "reply-403-unauthorized - 0/0/0/0/0/0"),  # deny_reply, deny_counters
        ("1003 order 0", "order invalid - unauthorized"),  # deny_invalid, deny_error
        ("1004 policy 0 approve", "stale-wrongstage - 0/0/0/0/0/0"),  # deny_then_approve_stale
        ("1004 issued", "issued 3 store 0 tokens 0"),  # deny_no_serial
    ]),
    # response_delivery: the reply of the commit is lost; the order and its certificate are
    # unchanged, and nothing can finalize, approve or sign again (R5/R9 are not refined).
    "lost_reply": ("approve", TO_VALID + [
        ("1004 get-order 0", "unsupported"),
        ("1005 get-cert 0", "unsupported"),
        ("1004 order 0", "order valid 0 -"),  # lost_reply_same_orders
        ("1005 cert 0", f"cert 2 {SIG}"),  # lost_reply_same_store
        (f"1005 signed 0 {SIG} 0", "stale-wrongstage - 1/1/1/1/1/1"),  # repeat_completion_stale
        ("1005 policy 0 approve", "stale-wrongstage - 1/1/1/1/1/1"),
        (f"1005 signer-run 0 produced {SIG}", "stale-notoken - 1/1/1/1/1/1"),
        ("1005 finalize 0 07", "unsupported"),
        ("1005 issued", "issued 4 store 1 tokens 0"),  # lost_reply_counters
    ]),
    # overlapping_finalize, at the operation level: a second approval while signing and after
    # valid is stale, and a second signer run has no token, so a second Sign cannot happen.
    "overlapping": ("approve", TO_SIGNING + [
        ("1003 policy 0 approve", "stale-wrongstage - 1/0/0/0/0/0"),
        ("1003 finalize 0 07", "unsupported"),
        (f"1003 signer-run 0 produced {SIG}", "applied - 1/1/1/0/0/0"),
        (f"1003 signer-run 0 produced {SIG}", "stale-notoken - 1/1/1/0/0/0"),  # stale_second_signer_run
        ("1003 executed 0", "applied - 1/1/1/0/0/1"),
        ("1003 executed 0", "stale-wrongstage - 1/1/1/0/0/1"),
        (f"1003 signed 0 {SIG} 0", "reply-200-order-0 - 1/1/1/1/1/1"),
        ("1004 policy 0 approve", "stale-wrongstage - 1/1/1/1/1/1"),
        ("1004 issued", "issued 4 store 1 tokens 0"),
    ]),
    # after_signing: P8 then P9 (uncertain_*).
    "uncertain": ("approve", TO_EXECUTED + [
        ("1003 uncertain 0", "reply-500-serverInternal - 1/1/1/0/0/1"),  # uncertain_reply, _counters
        ("1003 order 0", "order processing - -"),  # uncertain_processing
        ("1004 not-signed 0", "stale-mismatch - 1/1/1/0/0/1"),  # uncertain_not_signed_stale
        ("1004 found 0 2b 0", "stale-mismatch - 1/1/1/0/0/1"),  # uncertain_wrong_sig
        (f"1004 found 0 {SIG} 0", "applied - 1/1/1/1/1/1"),  # uncertain_found, _found_counters
        ("1004 order 0", "order valid 0 -"),  # uncertain_found_valid
        (f"1005 found 0 {SIG} 0", "stale-wrongstage - 1/1/1/1/1/1"),  # uncertain_found_twice
        ("1005 issued", "issued 4 store 1 tokens 0"),
    ]),
    "before_reservation": ("approve", [
        ("1003 policy-lost 0", "reply-500-serverInternal - 0/0/0/0/0/0"),  # before_reservation_*
        ("1003 issued", "issued 3 store 0 tokens 0"),  # before_reservation_no_serial
        ("1003 order 0", "order invalid - serverInternal"),  # before_reservation_invalid
        ("1003 policy 0 approve", "stale-wrongstage - 0/0/0/0/0/0"),
    ]),
    "after_reservation": ("approve", TO_SIGNING + [
        ("1003 signer-drop 0", "applied - 1/0/0/0/0/0"),
        ("1003 executed 0", "stale-mismatch - 1/0/0/0/0/0"),  # after_reservation_executed_stale
        ("1003 not-executed 0", "reply-500-serverInternal - 1/0/0/0/0/0"),  # after_reservation_*
        ("1003 issued", "issued 4 store 0 tokens 0"),  # after_reservation_serial_burned
        ("1003 order 0", "order invalid - serverInternal"),  # after_reservation_invalid
        (f"1003 signer-run 0 produced {SIG}", "stale-notoken - 1/0/0/0/0/0"),
    ]),
    "sign_failed": ("approve", TO_SIGNING + [
        ("1003 signer-run 0 error", "applied - 1/1/0/0/0/0"),
        ("1003 executed 0", "applied - 1/1/0/0/0/1"),
        ("1003 signed 0 - 0", "stale-mismatch - 1/1/0/0/0/1"),  # sign_failed_no_signed
        ("1003 sign-failed 0 1", "reply-500-serverInternal - 1/1/0/0/0/1"),  # sign_failed_*
        ("1003 order 0", "order invalid - serverInternal"),  # sign_failed_invalid
    ]),
    # Astra's B1: no false uncertainty after a definite signing failure (b1_uncertain_stale).
    "b1_false_uncertainty": ("approve", TO_SIGNING + [
        ("1003 signer-run 0 error", "applied - 1/1/0/0/0/0"),
        ("1003 executed 0", "applied - 1/1/0/0/0/1"),
        ("1003 uncertain 0", "stale-mismatch - 1/1/0/0/0/1"),
        ("1003 order 0", "order processing - -"),
        ("1003 sign-failed 0 1", "reply-500-serverInternal - 1/1/0/0/0/1"),
    ]),
    "stale": ("approve", [
        ("1003 policy 3 approve", "stale-nosuchid - 0/0/0/0/0/0"),  # stale_unknown_op
        ("1003 executed 0", "stale-wrongstage - 0/0/0/0/0/0"),  # stale_sign_before_policy
        ("1003 policy 0 deny", "stale-mismatch - 0/0/0/0/0/0"),  # p2_stale_under_approve
    ] + TO_EXECUTED + [
        (f"1003 signed 1 {SIG} 0", "stale-nosuchid - 0/0/0/0/0/0"),  # stale_other_op
        (f"1003 signed 0 {SIG} 1", "stale-mismatch - 1/1/1/0/0/1"),  # stale_other_entry
        ("1003 signed 0 2b 0", "stale-mismatch - 1/1/1/0/0/1"),  # p6_wrong_sig
        ("1003 signer-drop 0", "stale-notoken - 1/1/1/0/0/1"),
        ("1003 challenge-result 0 1 invalid", "unsupported"),
    ]),
}


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BINARY
    require(os.access(binary, os.X_OK), f"{binary} is not an executable; build //cli:acmecli")
    checks = 0
    for name, (policy, steps) in TRACES.items():
        code, out = run(binary, [f"config {policy}"] + [line for line, _ in steps])
        require(code == 0, f"{name}: exit status {code}")
        want = ["ok"] + [answer for _, answer in steps]
        require(len(out) == len(want), f"{name}: {len(out)} lines, expected {len(want)}: {out!r}")
        for (line, _), got, expected in zip([("config", None)] + steps, out, want):
            require(got == expected, f"{name}: {line!r} answered {got!r}, expected {expected!r}")
            checks += 1
    # Malformed input stops with status 2; a missing config is malformed.
    for lines in (["config maybe"], ["1003 policy 0 approve"], ["config approve", "1003 policy x approve"],
                  ["config approve", "1003 policy 0 perhaps"], ["config approve", "now policy 0 approve"]):
        code, _ = run(binary, lines)
        require(code == 2, f"{lines!r}: exit status {code}, expected 2")
        checks += 1
    print(f"PASS: {len(TRACES)} traces, {checks} checks")


if __name__ == "__main__":
    main()
