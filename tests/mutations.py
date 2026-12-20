"""The planted bugs of A (rattle-cat docs/PLAN.md §A.8, corrected after Astra's review S4), as exact
patches: applies bug ID to the working tree. Plants 1–12 are in the twin (acme/twin; 10–12 are
the real denial and reserved-name plants of revision 3); plants m1–m9, m2b and m4b are in the
implementation (acme/model, crate `cat_acme`), whose `transition` is proved equal to the twin's
`step` (m2 and m4 are the arbitrary-state binding and accounting-only plants; m2b and m4b their
reachable and effect-level counterparts, after Astra's A-R3 B2).

    python3 -I tests/mutations.py ID          # plant bug ID (1–12: twin; m1–m9, m2b, m4b: implementation)
    python3 -I tests/mutations.py --check     # every patch matches exactly once, nothing written

Plant only in a disposable checkout (CONVENTIONS.md, "Twins, mutation and planted bugs"; Astra
S7), never in the main one: `git -C ~/code/rattle-cat worktree add <dir> HEAD`, plant there, build
`//acme/twin:cat_acme_twin //acme/laws:cat_acme_laws` (twin plants) or `//acme/model:cat_acme`
(implementation plants) through slice-lock, record which theorem or goal fails first, then
`git checkout -- acme` there; expunge and remove the worktree at the end. Each replacement must
match exactly once, or nothing is written. The results are in docs/PROOFS.md, §A.2 (twin) and
§A.3 (implementation).
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OP = "acme/twin/specs/Op.antt"
ACME = "acme/twin/specs/Acme.antt"
M_ACME = "acme/model/src/acme.rt"
M_OP = "acme/model/src/op.rt"
M_FIX = "acme/model/src/fixture.rt"

BUGS = {
    1: ("A second Sign for an order: finalize accepted whatever the order's status, so a second "
        "operation is created on the same order and can be driven through approval",
        [(ACME, "      (cond (not (order_is_ready x.status)) (refuse s 403 orderNotReady)\n      (elim csr [",
                "      (cond false (refuse s 403 orderNotReady)\n      (elim csr [")]),
    2: ("A completion accepted with another operation's record: the binding of the record to the "
        "operation, its TBS and the signature is bypassed (any ok record)",
        [(OP, "  | Some r ↦ cond (entry_matches s e o r.tbs sig) (commit s o p r sig, [], out) (stale s Mismatch) ]",
              "  | Some r ↦ cond (elim (get_elem? s.records e.ix) [ None ↦ false | Some x ↦ x.ok ]) "
              "(commit s o p r sig, [], out) (stale s Mismatch) ]")]),
    3: ("The finalize reply before the commit: P6 checks the record, replies 200 and only accepts the "
        "signature; the commit would come later",
        [(OP, "  Signed sig e ↦ commit_if s o p sig e (Reply (Ok200 (OrderR p.order)))",
              "  Signed sig e ↦ elim p.reservation [ None ↦ stale s Mismatch | Some r ↦ "
              "cond (entry_matches s e o r.tbs sig) "
              "(put_op s o (record p { signatures = 1 }), [], Reply (Ok200 (OrderR p.order))) (stale s Mismatch) ]")]),
    4: ("Deny still emits a Sign (P2 counts a Sign effect)",
        [(OP, "(record p { stage = Denied; decision = Some Deny })",
              "(record p { stage = Denied; decision = Some Deny; emitted = 1 })")]),
    5: ("Bootstrap and ACME serials collide: the next intermediate serial starts at 1",
        [(ACME, "intermediate = record { value = 2 } };", "intermediate = record { value = 1 } };")]),
    6: ("Reconcile(NotSigned) accepted after execution: P10 without its NotInvoked guard",
        [(OP, "  | NotSigned ↦\n    cond (not_invoked o s.history)\n",
              "  | NotSigned ↦\n    cond true\n")]),
    7: ("A VerifiedCsr whose DER is not the finalize payload's accepted (R10 drops the DER check)",
        [(ACME, "  cond (not (bytes_eqb c.der der)) (refuse s 400 (badCSR DerMismatch))",
                "  cond false (refuse s 400 (badCSR DerMismatch))")]),
    8: ("orderNotReady disclosed to a non-owner: R10 checks the status before ownership",
        [(ACME, "      cond (not (same_account a x.account)) (refuse s 403 unauthorized)\n"
                "      (cond (not (order_is_ready x.status)) (refuse s 403 orderNotReady)\n",
                "      cond (not (order_is_ready x.status)) (refuse s 403 orderNotReady)\n"
                "      (cond (not (same_account a x.account)) (refuse s 403 unauthorized)\n")]),
    9: ("A reserved name accepted by newOrder (R2 without the reserved-name check)",
        [(ACME, "      cond (bytes_eqb n cfg.reserved || not (bytes_eqb n cfg.allowed))",
                "      cond (not (bytes_eqb n cfg.allowed))")]),
}

# The implementation's plants: each a code change a developer could make, against the contract
# `(s.new, result.0, result.1) ≡ specs.acme.step cfg.now s.old input now` and the per-function
# contracts that mirror the twin's definitions.
MODEL_BUGS = {
    "m1": ("A second Sign on a repeated finalize: a finalize on a `processing` order is treated as "
           "a retry and accepted, creating a second operation (and a second Sign) for the order",
           [(M_ACME, "    if !order_is_ready(s.orders[o.ix].status) {\n        return refuse(403, Problem::OrderNotReady);\n    }\n    match csr {",
                     "    let st = s.orders[o.ix].status;\n"
                     "    let retry = match st {\n"
                     "        OrderStatus::Pending => false,\n"
                     "        OrderStatus::Ready => false,\n"
                     "        OrderStatus::Processing => true,\n"
                     "        OrderStatus::Valid => false,\n"
                     "        OrderStatus::Invalid => false,\n"
                     "    };\n"
                     "    if !order_is_ready(st) && !retry {\n        return refuse(403, Problem::OrderNotReady);\n    }\n    match csr {")]),
    "m2": ("Arbitrary-state binding: `entry_matches` drops the record's operation binding, so "
           "another operation's ok record with the same TBS and signature commits this one (no "
           "reachable state has two operations with one TBS: serials are fresh)",
           [(M_OP, "    r.op.ix == o.ix && (r.ok && (tbs_eq(&r.tbs, t) && bytes_eq(&r.sig, sig)))",
                   "    r.ok && (tbs_eq(&r.tbs, t) && bytes_eq(&r.sig, sig))")]),
    "m3": ("The success reply before the commit: P6 checks the record, accepts the signature and "
           "replies 200, leaving the store insert and the order's `valid` to a later commit",
           [(M_OP, "            // P6\n            let order = s.ops[o.ix].order;\n"
                   "            commit_if(s, o, sig, e, Outcome::Reply(HttpReply::Ok200(Resource::OrderR(order))))\n",
                   "            // P6: reply now; the certificate is stored by the commit that follows\n"
                   "            let order = s.ops[o.ix].order;\n"
                   "            let matched = match &s.ops[o.ix].reservation {\n"
                   "                None => false,\n"
                   "                Some(r) => entry_matches(&*s, e, o, &r.tbs, &sig),\n"
                   "            };\n"
                   "            if !matched {\n"
                   "                return (Vec::new(), Outcome::Stale(StaleReason::Mismatch));\n"
                   "            }\n"
                   "            s.ops[o.ix].signatures = 1;\n"
                   "            (Vec::new(), Outcome::Reply(HttpReply::Ok200(Resource::OrderR(order))))\n")]),
    "m4": ("Accounting only: P2 records the denial but counts a Sign effect as emitted "
           "(`op.emitted = 1`, the twin's `sign_effects_emitted`); it returns no effect",
           [(M_OP, "                p.stage = Stage::Denied;\n                p.decision = Some(Decision::Deny);\n",
                   "                p.stage = Stage::Denied;\n                p.decision = Some(Decision::Deny);\n"
                   "                p.emitted = 1;\n")]),
    "m2b": ("A reachable cross-operation completion: P6/P9 admit any successful indexed record whose "
            "signature is the supplied one, bypassing both the record's operation and the "
            "reservation's TBS (witness: `signed 0 2b 1` in tests/acme_traces.py two_op_records, "
            "op 1's record presented for op 0)",
            [(M_OP, "            if !entry_matches(&*s, e, o, &r.tbs, &sig) {\n",
                    "            if !(e.ix < s.records.len() && (s.records[e.ix].ok && bytes_eq(&s.records[e.ix].sig, &sig))) {\n")]),
    "m4b": ("Deny emits a genuine Sign: P2 returns `Effect::Sign(auth)` with the authorization P1 "
            "would make (the next serial, the window), and `emitted` stays 0",
            [(M_OP, "            fail_order(s, order, Problem::Unauthorized);\n"
                    "            (Vec::new(), Outcome::Reply(HttpReply::Fail(403, Problem::Unauthorized)))\n",
                    "            fail_order(s, order, Problem::Unauthorized);\n"
                    "            let mut effects = Vec::new();\n"
                    "            if let Some(w) = tbs_window(cfg, now) {\n"
                    "                let r = reservation_of(&s.ops[o.ix], s.next_serial.intermediate, w);\n"
                    "                effects.push(Effect::Sign(SignAuthorization { op: o, tbs: copy_tbs(&r.tbs) }));\n"
                    "            }\n"
                    "            (effects, Outcome::Reply(HttpReply::Fail(403, Problem::Unauthorized)))\n")]),
    "m5": ("A bootstrap and an ACME serial colliding: the intermediate's next serial starts at the "
           "bootstrap leaf's serial 1",
           [(M_FIX, "intermediate: Serial { value: 2 } },", "intermediate: Serial { value: 1 } },")]),
    "m6": ("`Reconcile(NotSigned)` accepted after `SignExecuted`: P10 trusts the `Uncertain` stage "
           "and drops its `NotInvoked` guard",
           [(M_OP, "        Finding::NotSigned => {\n            if !not_invoked(o, &s.history) {\n"
                   "                return (Vec::new(), Outcome::Stale(StaleReason::Mismatch));\n            }\n",
                   "        Finding::NotSigned => {\n")]),
    "m7": ("A CSR whose DER is not the finalize payload's accepted: R10 compares only the lengths",
           [(M_ACME, "    if !bytes_eq(&c.der, &der) {\n",
                     "    if c.der.len() != der.len() {\n")]),
    "m8": ("Ownership checked after status disclosure: R10 answers orderNotReady to a non-owner",
           [(M_ACME, "    if a.ix != s.orders[o.ix].account.ix {\n        return refuse(403, Problem::Unauthorized);\n    }\n"
                     "    if !order_is_ready(s.orders[o.ix].status) {\n        return refuse(403, Problem::OrderNotReady);\n    }\n",
                     "    if !order_is_ready(s.orders[o.ix].status) {\n        return refuse(403, Problem::OrderNotReady);\n    }\n"
                     "    if a.ix != s.orders[o.ix].account.ix {\n        return refuse(403, Problem::Unauthorized);\n    }\n")]),
    "m9": ("Expiry not applied first: `transition` runs the row on the unexpired state and expires "
           "afterwards (a response to a challenge whose authorization expired at `now` still emits "
           "ValidateChallenge, and a late valid result still validates it)",
           [(M_ACME, "    expire(s, now);\n    match input {\n", "    let out = match input {\n"),
            (M_ACME, "        Input::OpIn(i) => op_transition(s, cfg, i, now),\n    }\n}",
                     "        Input::OpIn(i) => op_transition(s, cfg, i, now),\n    };\n    expire(s, now);\n    out\n}")]),
}
BUGS.update({
    10: ("Deny emits a Sign effect and counts it (P2 returns Sign with emitted = 1)",
         [(OP, "  (fail_order (put_op s o (record p { stage = Denied; decision = Some Deny })) p.order unauthorized,\n"
               "   [], Reply (Fail 403 unauthorized))",
               "  (fail_order (put_op s o (record p { stage = Denied; decision = Some Deny; emitted = 1 })) p.order unauthorized,\n"
               "   [ Sign (record { op = o; tbs = leaf_tbs p.request.csr s.next_serial.intermediate "
               "(record { nb = 0; na = 1 }) }) ], Reply (Fail 403 unauthorized))")]),
    11: ("Deny emits a Sign effect without counting it (P2 returns Sign, emitted stays 0)",
         [(OP, "  (fail_order (put_op s o (record p { stage = Denied; decision = Some Deny })) p.order unauthorized,\n"
               "   [], Reply (Fail 403 unauthorized))",
               "  (fail_order (put_op s o (record p { stage = Denied; decision = Some Deny })) p.order unauthorized,\n"
               "   [ Sign (record { op = o; tbs = leaf_tbs p.request.csr s.next_serial.intermediate "
               "(record { nb = 0; na = 1 }) }) ], Reply (Fail 403 unauthorized))")]),
    12: ("The actual reserved name accepted by newOrder under the normal configuration (R2 accepts the "
         "allowed or the reserved name)",
         [(ACME, "      cond (bytes_eqb n cfg.reserved || not (bytes_eqb n cfg.allowed))",
                 "      cond (not (bytes_eqb n cfg.allowed || bytes_eqb n cfg.reserved))")]),
})

BUGS.update(MODEL_BUGS)


def patched(n):
    _, patches = BUGS[n]
    texts = {}
    for path, old, new in patches:
        text = texts.get(path) or (ROOT / path).read_text()
        if text.count(old) != 1:
            raise SystemExit(f"bug {n}: the text to replace occurs {text.count(old)} times in {path}")
        texts[path] = text.replace(old, new)
    return texts


def main():
    if sys.argv[1:] == ["--check"]:
        for n in BUGS:
            patched(n)
        print(f"all {len(BUGS)} patches match exactly once")
        return
    arg = sys.argv[1] if len(sys.argv) == 2 else ""
    n = int(arg) if arg.isdigit() else arg
    if n not in BUGS:
        raise SystemExit(f"usage: mutations.py ID | --check, ID one of {list(BUGS)}")
    for path, text in patched(n).items():
        (ROOT / path).write_text(text)
    print(f"planted bug {n}: {BUGS[n][0]}")


if __name__ == "__main__":
    main()
