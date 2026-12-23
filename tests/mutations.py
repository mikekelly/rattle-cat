"""The planted bugs of A (rattle-cat docs/PLAN.md §A.8, corrected after Astra's review S4), as exact
patches: applies bug ID to the working tree. Plants 1–12 are in the twin (acme/twin; 10–12 are
the real denial and reserved-name plants of revision 3); plants m1–m9, m2b and m4b are in the
implementation (acme/model, crate `cat_acme`), whose `transition` is proved equal to the twin's
`step` (m2 and m4 are the arbitrary-state binding and accounting-only plants; m2b and m4b their
reachable and effect-level counterparts, after Astra's A-R3 B2).

    python3 -I tests/mutations.py ID          # plant bug ID (1–12: twin; m1–m9, m2b, m4b: implementation;
                                              # f1–f9: F-M2's nonce store, authenticate and JOSE instance;
                                              # f10–f16: F-M3's dispatcher, at the commit they name;
                                              # f18–f19: F's signer history, CR-9 finding 5;
                                              # f20–: the dispatcher's run invariant)
    python3 -I tests/mutations.py --check     # every patch matches exactly once, nothing written

Plant only in a disposable checkout (CONVENTIONS.md, "Twins, mutation and planted bugs"; Astra
S7), never in the main one: `git worktree add <dir> HEAD`, plant there, build
`//acme/twin:cat_acme_twin //acme/laws:cat_acme_laws` (twin plants) or `//acme/model:cat_acme`
(implementation plants), record which theorem or goal fails first, then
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

# F-M2's plants (rattle-cat docs/PLAN-F.md §4; CONVENTIONS.md mandatory F plants; Astra F-R2 S6):
# the NonceStore (`cat_nonce`), `authenticate` (`cat_auth`) and the test JOSE instance
# (`cat_jose_fixture`, built against the `Jose` trait's clauses). Build the named crate.
F_NONCE = "app/nonce/src/lib.rt"
F_AUTH = "app/auth/src/lib.rt"
F_FIX = "app/jose_fixture/src/lib.rt"
F_VERIFY = ("    let j = match jose.verify_jws(log, body, route.url.as_slice(), keys) {\n"
            "        Err(e) => return Err(from_jws(e)),\n        Ok(j) => j,\n    };\n")
F_CONSUME = ("    // Row 5: the nonce is invalidated now, before any later check.\n"
             "    match store.consume(&n) {\n        Consume::Unknown => return Err(Refusal::BadNonce),\n"
             "        Consume::Consumed => {}\n    }\n")

F_BUGS = {
    "f1": ("A nonce consumable twice: `consume` returns Consumed but leaves the nonce outstanding "
           "(build //app/nonce:cat_nonce)",
           [(F_NONCE, "        self.outstanding = outstanding;\n        self.invalidated = invalidated;\n",
                      "        let _ = outstanding;\n        self.invalidated = invalidated;\n")]),
    "f2": ("A nonce left valid after a request that fails its signature: `authenticate` consumes the "
           "nonce only after `verify_jws` succeeds (build //app/auth:cat_auth)",
           [(F_AUTH, F_CONSUME + "    // Rows 6–11: C, in this dispatch's log.\n" + F_VERIFY,
                     "    // Rows 6–11: C, in this dispatch's log.\n" + F_VERIFY + F_CONSUME)]),
    "f3": ("`authenticate` accepting without its ok entry: the request carries an entry index past the "
           "end of the log (build //app/auth:cat_auth)",
           [(F_AUTH, F_VERIFY, F_VERIFY + "    let JwsVerified { header, payload, entry: _ } = j;\n"
                               "    let j = JwsVerified { header, payload, entry: log.len() };\n")]),
    "f4": ("`authenticate` accepting with an entry for another message: it verifies the first half of "
           "the body, not the body received (build //app/auth:cat_auth)",
           [(F_AUTH, "    let j = match jose.verify_jws(log, body, route.url.as_slice(), keys) {\n",
                     "    let (half, _) = body.split_at(body.len() / 2);\n"
                     "    let j = match jose.verify_jws(log, half, route.url.as_slice(), keys) {\n")]),
    "f5": ("An entry for another key: the instance looks the kid's key up under the header's url, not "
           "its kid (build //app/jose_fixture:cat_jose_fixture, proved against the Jose trait)",
           [(F_FIX, "            KeyRef::Kid(kid) => match keys.account(kid.as_slice()) {\n",
                    "            KeyRef::Kid(_kid) => match keys.account(h.url.as_slice()) {\n")]),
    "f6": ("An entry for another purpose: the instance verifies the signature as a CSR self-signature "
           "(CsrSelf) of P, not as a JWS (build //app/jose_fixture:cat_jose_fixture)",
           [(F_FIX, "        if !sig::verify_jws(log, &pk, p.as_slice(), q.as_slice(), &Sig65::from_bytes(sig_bytes)) {\n",
                    "        if !sig::verify_csr_sig(log, &pk, p.as_slice(), &Sig65::from_bytes(sig_bytes)) {\n")]),
    "f7": ("`authenticate` accepting with an entry from before the call: the request points at the "
           "log's first entry (build //app/auth:cat_auth)",
           [(F_AUTH, F_VERIFY, F_VERIFY + "    let JwsVerified { header, payload, entry: _ } = j;\n"
                               "    let j = JwsVerified { header, payload, entry: 0 };\n")]),
    "f8": ("A substituted signature (Astra F-R2 S6): the instance verifies another signature than the "
           "body's (build //app/jose_fixture:cat_jose_fixture)",
           [(F_FIX, "&Sig65::from_bytes(sig_bytes)) {\n            return Err(JwsError::BadSignature);",
                    "&Sig65::from_bytes([0u8; 3309])) {\n            return Err(JwsError::BadSignature);")]),
    "f9": ("An entry from another operation's log (Astra F-R2 S6): `authenticate` verifies in a second "
           "log that the caller passes, not the dispatch's (build //app/auth:cat_auth)",
           [(F_AUTH, "    log: &mut CryptoLog,\n    keys: &K,\n",
                     "    log: &mut CryptoLog,\n    other_log: &mut CryptoLog,\n    keys: &K,\n"),
            (F_AUTH, "    let j = match jose.verify_jws(log, body, route.url.as_slice(), keys) {\n",
                     "    let j = match jose.verify_jws(other_log, body, route.url.as_slice(), keys) {\n")]),
}

BUGS.update(F_BUGS)

# F-M3's mandatory dispatcher plants (PLAN-F §4; CONVENTIONS.md), in `cat_dispatch`
# (build //app/dispatch:cat_dispatch).
F_DISP = "app/dispatch/src/lib.rt"

F_BUGS_DISPATCH = {
    "f10": ("A refused request reaching `transition`: on an `authenticate` refusal the dispatcher "
            "still steps A (an `OtherOperation` request) before it answers the refusal",
            [(F_DISP, "            ca.refusal = Some(r);\n"
                      "            return respond(&mut ca.nonces, ca.base.as_slice(), src, render::refusal(r), date, Path::Refused(r));\n",
                      "            ca.refusal = Some(r);\n"
                      "            if let Some(core) = ca.core.take() {\n"
                      "                let (core, _, _) = step_plain(core, &mut ca.transitions, &mut ca.calls, "
                      "plain(APrincipal::ByAccount(AccountId { ix: 0 }), Operation::OtherOperation), clock);\n"
                      "                ca.core = Some(core);\n"
                      "            }\n"
                      "            return respond(&mut ca.nonces, ca.base.as_slice(), src, render::refusal(r), date, Path::Refused(r));\n")]),
    "f11": ("`Replay-Nonce` missing on an error response: the finalization path adds it only below 400",
            [(F_DISP, "    fs.push(field(b\"Replay-Nonce\", cat_wire::text::b64url(&n).as_slice()));\n",
                      "    if head.status < 400 {\n"
                      "        fs.push(field(b\"Replay-Nonce\", cat_wire::text::b64url(&n).as_slice()));\n"
                      "    }\n")]),
    "f12": ("A `SignAuthorization` executed twice, by copying the token (it is linear: no `Clone`)",
            [(F_DISP, "    let (_ran, _log, executed) = signer.execute(ids, &mut acme, auth, prepared, e);\n",
                      "    let again = auth.clone();\n"
                      "    let (_ran, _log, executed) = signer.execute(ids, &mut acme, auth, prepared, e);\n"
                      "    let _ = signer.execute(ids, &mut acme, again, prepared, e);\n")]),
    "f12b": ("A `SignAuthorization` executed twice, by calling the signer twice with the same token",
             [(F_DISP, "    let (_ran, _log, executed) = signer.execute(ids, &mut acme, auth, prepared, e);\n",
                       "    let (_ran, _log, executed) = signer.execute(ids, &mut acme, auth, prepared, e);\n"
                       "    let _ = signer.execute(ids, &mut acme, auth, prepared, e);\n")]),
    "f13": ("`transition` given a CSR whose DER differs from the authenticated payload: the finalize "
            "input carries the payload's DER with a byte appended",
            [(F_DISP, "                            let i = finalize_input(&log, who, o, der, &v);\n",
                      "                            let mut der = der;\n"
                      "                            der.push(0);\n"
                      "                            let i = finalize_input(&log, who, o, der, &v);\n")]),
    "f14": ("A `PolicyResult` not from the configured policy: the dispatcher builds Approve itself "
            "(as from a request), bypassing `policy_input`",
            [(F_DISP, "    let pin = policy_input(&core.pair.cfg, op);\n",
                      "    let pin = Input::OpIn(OpInput::PolicyResult(op, Decision::Approve(Profile::ApprovedLeafProfile)));\n")]),
    "f14b": ("A `PolicyResult` not from the configured policy, inside the one builder `policy_input`",
             [(F_DISP, "    Input::OpIn(OpInput::PolicyResult(op, decide(cfg.policy)))\n",
                       "    Input::OpIn(OpInput::PolicyResult(op, Decision::Approve(Profile::ApprovedLeafProfile)))\n")]),
    "f14c": ("A `PolicyResult` not from the configured policy, stepped inside `dispatch` itself after "
             "the request (bypassing `resolve` and `policy_input`)",
             [(F_DISP, "    let (core, pending, out) = step_plain(core, &mut ca.transitions, &mut ca.calls, input, clock);\n",
                       "    let (core, pending, out) = step_plain(core, &mut ca.transitions, &mut ca.calls, input, clock);\n"
                       "    let (core, _, _) = step_plain(core, &mut ca.transitions, &mut ca.calls, "
                       "Input::OpIn(OpInput::PolicyResult(OpId { ix: 0 }, Decision::Approve(Profile::ApprovedLeafProfile))), clock);\n")]),
    "f15": ("The serial invariant broken on P1b: A allocates a serial with no `Sign`, and B's counter "
            "is not advanced (no serial taken, none burned)",
            [(F_DISP, "    let alloc = if after == before { None } else { signer.take_serial() };\n",
                      "    let alloc = if after == before || effects.len() == 0 { None } else { signer.take_serial() };\n")]),
    "f16": ("A certificate rendered from bytes that are not the committed certificate's: `cert_der` "
            "reads the issued list at the certificate id instead of the committed record",
            [(F_DISP, "    let e = core.certs[k];\n", "    let e = k;\n")]),
}

BUGS.update(F_BUGS_DISPATCH)

# The evidence record of A's transitions (cat_dispatch `step`, clause `trail`; I5); re-anchored for CR-9 #14.
F_BUGS_TRAIL = {
    "f17": ("A transition omitted from the evidence record: `step` records a call's entries only "
            "when its input decides no cause (kind 0), so a denial, a challenge failure or a "
            "reconcile leaves no entry",
            [(F_DISP, "    let core = if *transitions == t0 { core } else { noted(recorded(core, kind, ph), obs::note_of(fin, &out)) };\n",
                      "    let core = if *transitions == t0 { core } else if kind != 0 { noted(core, obs::note_of(fin, &out)) } else { noted(recorded(core, kind, ph), obs::note_of(fin, &out)) };\n")]),
}

BUGS.update(F_BUGS_TRAIL)

# F's signer history (cat_signer `execute`, CR-9 finding 5; I4: `Invoked` no later than the
# signing call), at 0b80edb.
F_SIGNER = "app/signer/src/lib.rt"
F_BUGS_SIGNER = {
    "f18": ("`Invoked` appended AFTER the signing call: the signer calls `issue_by_intermediate` "
            "(through `invoke_once`) first and records `Invoked(op)` in its history afterwards",
            [(F_SIGNER, "        self.history.push(HistEntry::Invoked(op));\n"
                        "        match invoke_once(&self.history, op, &mut log, &self.inter, prepared, iid, rnd) {\n",
                        "        let called = invoke_once(&self.history, op, &mut log, &self.inter, prepared, iid, rnd);\n"
                        "        self.history.push(HistEntry::Invoked(op));\n"
                        "        match called {\n")]),
    "f19": ("`Invoked` never appended: the signer calls without recording the invocation in its history",
            [(F_SIGNER, "        self.history.push(HistEntry::Invoked(op));\n"
                        "        match invoke_once(&self.history, op, &mut log, &self.inter, prepared, iid, rnd) {\n",
                        "        match invoke_once(&self.history, op, &mut log, &self.inter, prepared, iid, rnd) {\n")]),
}

BUGS.update(F_BUGS_SIGNER)

# The dispatcher's run invariant (docs/HANDOFF.md "First open proof obligations" 2; the roadmap's
# item 8), one clause at a time, in `cat_dispatch` (build //app/dispatch:cat_dispatch).
F_BUGS_RUN = {
    "f20": ("Refusal isolation, the `Dropped` case: an authentication refusal whose response nonce "
            "cannot be drawn still steps A (an `OtherOperation` request) before it is dropped; the "
            "answered refusal is unchanged, so clause (a) (`refused`) does not see it",
            [(F_DISP, "            ca.refusal = Some(r);\n"
                      "            return respond(&mut ca.nonces, ca.base.as_slice(), src, render::refusal(r), date, Path::Refused(r));\n",
                      "            ca.refusal = Some(r);\n"
                      "            let d = respond(&mut ca.nonces, ca.base.as_slice(), src, render::refusal(r), date, Path::Refused(r));\n"
                      "            if let Dispatched::Dropped = d {\n"
                      "                if let Some(core) = ca.core.take() {\n"
                      "                    let (core, _, _) = step_plain(core, &mut ca.transitions, &mut ca.calls, "
                      "plain(APrincipal::ByAccount(AccountId { ix: 0 }), Operation::OtherOperation), clock);\n"
                      "                    ca.core = Some(core);\n"
                      "                }\n"
                      "            }\n"
                      "            return d;\n")]),
    "f21": ("The dispatch trace not reset at the start of a dispatch: a refusal's trace then holds the "
            "earlier dispatch's calls",
            [(F_DISP, "    ca.refusal = None;\n    ca.calls = Vec::new();\n", "    ca.refusal = None;\n")]),
    "f22": ("R-POLICY at the launch: `Ca::bootstrap` configures the CA to approve whatever policy the "
            "launch selected (a `deny` run would issue)",
            [(F_DISP, "        let cfg = cat_acme::production::production_config(policy, signer.int_info().not_after());\n",
                      "        let cfg = cat_acme::production::production_config(Policy::ApproveAll, signer.int_info().not_after());\n")]),
    "f23": ("R-POLICY at the selection: the `deny` case selects the approving policy",
            [(F_DISP, "        Some((Policy::DenyAll, Inject::None))\n", "        Some((Policy::ApproveAll, Inject::None))\n")]),
    "f24": ("R-POLICY over the history: `step_at` drops its policy precondition, so a caller may step "
            "a `PolicyResult` of any decision into A",
            [(F_DISP, "fn step_at(core: Core, transitions: &mut u64, input: Input, now: u64)\n"
                      "    -> (Core, Vec<Effect>, Outcome, u64, Option<SerialAlloc>)\n"
                      "    // (d) at every step: a `PolicyResult` stepped into A is the configured policy's decision.\n"
                      "    requires policy {\n"
                      "        (o : specs.st.OpId) (d : specs.st.Decision) → input ≡ specs.acme.OpIn (specs.op.PolicyResult o d)\n"
                      "        → d ≡ specs.st.decide core.pair.cfg.policy\n"
                      "    }\n",
                      "fn step_at(core: Core, transitions: &mut u64, input: Input, now: u64)\n"
                      "    -> (Core, Vec<Effect>, Outcome, u64, Option<SerialAlloc>)\n")]),
    "f25": ("I-6: C's committed DER given for a certificate whose order is not `valid` (the status "
            "check dropped from `committed_der`)",
            [(F_DISP, "    match j.status {\n        OrderStatus::Valid => {}\n        _ => return None,\n    }\n", "")]),
    "f26": ("I-6: C's committed DER given for a certificate whose order is not its operation's order "
            "(the order check dropped from `committed_der`)",
            [(F_DISP, "    if p.order.ix != x.order.ix {\n        return None;\n    }\n    cert_der(core, k)\n",
                      "    let _ = p;\n    cert_der(core, k)\n")]),
    "f27": ("I-5: the certificate served to any authenticated account (the owner check dropped from "
            "`certificate`; A's own check is all that is left)",
            [(F_DISP, "    if o.account.ix != a {\n        return None;\n    }\n    let d = match committed_der(core, k) {\n",
                      "    let _ = (o, a);\n    let d = match committed_der(core, k) {\n")]),
    "f28": ("I-5: the chain in the wrong order (the intermediate first)",
            [(F_DISP, "    let body = joined(first, second.as_slice());\n", "    let body = joined(second, first.as_slice());\n")]),
    "f29": ("I-5: another answer to a certificate request sent as rendered (the `non_200` guard dropped)",
            [(F_DISP, "                None => non_200(render::reply(&core.pair.acme, ca.base.as_slice(), r, false, cursor, denied, None)),\n",
                      "                None => render::reply(&core.pair.acme, ca.base.as_slice(), r, false, cursor, denied, None),\n")]),
    "f30": ("The key table's construction: a row names account i but carries the first account's key",
            [(F_DISP, "                    rows.push(KeyRow { kid: joined(copy(base), paths::path_of(Target::Account(i), None).as_slice()), ix: i, key: pk });\n",
                      "                    let _ = pk;\n"
                      "                    let first = match cat_acme::view::account(s, AccountId { ix: 0 }) {\n"
                      "                        Some(f) => public65(f.key.as_slice()),\n"
                      "                        None => None,\n"
                      "                    };\n"
                      "                    if let Some(k0) = first {\n"
                      "                        rows.push(KeyRow { kid: joined(copy(base), paths::path_of(Target::Account(i), None).as_slice()), ix: i, key: k0 });\n"
                      "                    }\n")]),
    "f31": ("I-7's refusal mapping: a bad signature answered as malformed (build //app/auth:cat_auth)",
            [(F_AUTH, "        JwsError::BadSignature => Refusal::Unauthorized,\n", "        JwsError::BadSignature => Refusal::Malformed,\n")]),
    "f34": ("The route's canonical target: the dispatcher answers a routed resource for any request "
            "target (the canonical check dropped), so the signed URL need not be the resource's",
            [(F_DISP, "    if !bytes_eq(paths::path_of(target, cursor).as_slice(), req.target.as_slice()) {\n",
                      "    if false && !bytes_eq(paths::path_of(target, cursor).as_slice(), req.target.as_slice()) {\n")]),
    "f35": ("The key table's kid: a row's kid is the account's orders URL, not its own",
            [(F_DISP, "joined(copy(base), paths::path_of(Target::Account(i), None).as_slice()), ix: i, key: pk });\n",
                      "joined(copy(base), paths::path_of(Target::Orders(i), None).as_slice()), ix: i, key: pk });\n")]),
    "f36": ("P's side of the account-key association: the client names its key by `jwk` on every request, "
            "not by the account URL (build //app/client:cat_client)",
            [("app/client/src/lib.rt", "            _ => SignKey::Kid(copy(&self.account_url)),\n", "            _ => SignKey::Jwk,\n")]),
    "f37": ("P's side: the account URL also taken from a challenge reply's Location (build //app/client:cat_client)",
            [("app/client/src/lib.rt", "                        self.phase = Phase::AwaitingAuthz;\n",
                                       "                        self.phase = Phase::AwaitingAuthz;\n"
                                       "                        if let Some(l) = &location {\n"
                                       "                            self.account_url = copy(l.as_slice());\n"
                                       "                        }\n")]),
    "f32": ("I-7's refusal side, C's errors through F's trait: the adapter answers a URL mismatch as "
            "malformed (build //app/jose_c:cat_jose_c)",
            [("app/jose_c/src/lib.rt", "        CRefusal::WrongUrl => FErr::WrongUrl,\n", "        CRefusal::WrongUrl => FErr::Malformed,\n")]),
    "f33": ("I-7's refusal side, the trait's exact refusals: an instance that checks the URL before the "
            "key form (build //app/jose_fixture:cat_jose_fixture)",
            [(F_FIX, "        if is_jwk(&h.key) != keys.expects_jwk() {\n            return Err(JwsError::Malformed);\n        }\n"
                     "        if !eq_bytes(h.url.as_slice(), expected_url) {\n            return Err(JwsError::WrongUrl);\n        }\n",
                     "        if !eq_bytes(h.url.as_slice(), expected_url) {\n            return Err(JwsError::WrongUrl);\n        }\n"
                     "        if is_jwk(&h.key) != keys.expects_jwk() {\n            return Err(JwsError::Malformed);\n        }\n")]),
    "f38": ("Clause 7, A's half: P5 accepts SignNotExecuted whenever the signer has not invoked, also while "
            "the token is still outstanding (A's twin); a later SignerRun then leaves an operation off Signing "
            "with acks < sign_actions. H1's acks <= sign_actions still holds, H1-acks does not "
            "(build //acme/laws:cat_acme_laws)",
            [("acme/twin/specs/Op.antt", "sign_not_executed s o = with_op s o Signing λ p.\n  cond (not_invoked o s.history)\n",
                                         "sign_not_executed s o = with_op s o Signing λ p.\n  cond (not (invoked o s.history))\n")]),
    "f39": ("A's exact sign-event accounting: P2 counts an emission that it never emits, for every operation "
            "but the first (A's twin; the KATs use the first); the bounds still hold, H1-sign-events-exact does "
            "not (build //acme/laws:cat_acme_laws)",
            [("acme/twin/specs/Op.antt", "(record p { stage = Denied; decision = Some Deny })",
                                         "(record p { stage = Denied; decision = Some Deny; emitted = cond (eqb o.ix 0) 0 1 })")]),
}

BUGS.update(F_BUGS_RUN)

# The HTTPS adapter's loops and observations (roadmap items 7 and 6 for F; HANDOFF items 6, 8, 9;
# R-APP), in `cat_https` (plant, then `bazel run //app/https:cat_https.dev`).
F_HTTPS = "app/https/src/lib.rt"
F_BUGS_HTTPS = {
    "f40": ("The server's write loop records the offered bytes as sent before TLS accepted them (also on "
            "back pressure, when E is told nothing)",
            [(F_HTTPS, "        let TStep { consumed, actions } = tls.step(TlsEvent::AppSend(&chunk), now);\n"
                       "        'acts: for a in actions {\n"
                       "            acts.push(a);\n"
                       "        }\n"
                       "        if consumed == 0 {\n"
                       "            return Sent::Blocked;\n"
                       "        }\n"
                       "        if consumed != k {\n"
                       "            return Sent::Broken;\n"
                       "        }\n"
                       "        put(&mut self.sent, &chunk);\n",
                       "        put(&mut self.sent, &chunk);\n"
                       "        let TStep { consumed, actions } = tls.step(TlsEvent::AppSend(&chunk), now);\n"
                       "        'acts: for a in actions {\n"
                       "            acts.push(a);\n"
                       "        }\n"
                       "        if consumed == 0 {\n"
                       "            return Sent::Blocked;\n"
                       "        }\n"
                       "        if consumed != k {\n"
                       "            return Sent::Broken;\n"
                       "        }\n")]),
    "f41": ("`ServerRead::respond` answers whatever E's phase (as a GET), not only a dispatched request",
            [(F_HTTPS, "            SPhase::Dispatched(m) => Some(*m),\n            _ => None,\n",
                       "            _ => Some(Method::Get),\n")]),
    "f42": ("The server's read loop gives E only the new chunk, dropping the bytes E had not consumed",
            [(F_HTTPS, "        let inp = joined(&self.pending, d);\n"
                       "        let st = self.http.input(&inp);\n"
                       "        put(&mut self.admitted, d);\n"
                       "        self.pending = dropped(&inp, st.consumed);\n"
                       "        Some(st)\n"
                       "    }\n\n"
                       "    /// The admitted stream.\n",
                       "        let inp = copy(d);\n"
                       "        let st = self.http.input(&inp);\n"
                       "        put(&mut self.admitted, d);\n"
                       "        self.pending = dropped(&inp, st.consumed);\n"
                       "        Some(st)\n"
                       "    }\n\n"
                       "    /// The admitted stream.\n")]),
    "f43": ("`ServerWrite::responded` without E's encoder check: E's 500 in place of r would count as r",
            [(F_HTTPS, "        match encode_response(self.method, &self.resp, 73728) {\n"
                       "            Ok(_) => true,\n"
                       "            Err(_) => false,\n"
                       "        }\n",
                       "        true\n")]),
    "f44": ("`ServerWrite::responded` without the `Closed` check: a response still being sent counts",
            [(F_HTTPS, "        if !closed {\n            return false;\n        }\n        match encode_response(",
                       "        let _ = closed;\n        match encode_response(")]),
    "f45": ("`ClientRead::answer` without the acknowledgement check: a response delivered before the whole "
            "request was accepted counts",
            [(F_HTTPS, "        if self.acked != self.req.len() {\n            return None;\n        }\n        let done = ",
                       "        let done = ")]),
    "f46": ("`ClientRead::health` reads the status only: any 200 body counts as the health body",
            [(F_HTTPS, "            Some(q) => q.status == 200 && same(&q.body, b\"rattle-cat ok\\n\"),\n",
                       "            Some(q) => q.status == 200,\n")]),
    "f47": ("`ClientRead::send` reports a broken offer when E has nothing queued (so a `Done` client is not idle)",
            [(F_HTTPS, "        let n = self.http.output().len();\n"
                       "        if n == 0 {\n"
                       "            return Sent::Idle;\n"
                       "        }\n"
                       "        let k = chunk_len(n);\n"
                       "        if self.req.len() - self.acked < k {\n",
                       "        let n = self.http.output().len();\n"
                       "        if n == 0 {\n"
                       "            return Sent::Broken;\n"
                       "        }\n"
                       "        let k = chunk_len(n);\n"
                       "        if self.req.len() - self.acked < k {\n")]),
    "f48": ("`ClientRead::submit` keeps a request witness with two extra bytes (not E's queue, not r's "
            "serialization)",
            [(F_HTTPS, "        let st = http.submit(r);\n        let req = copy(http.output());\n",
                       "        let st = http.submit(r);\n        let req = joined(http.output(), b\"\\r\\n\");\n")]),
    "f49": ("`failure_view` names this endpoint the decider of the peer's alert (the side inferred, not the origin's)",
            [(F_HTTPS, "        FailOrigin::PeerAlert => (Decider::Peer, Category::Unknown),\n",
                       "        FailOrigin::PeerAlert => (Decider::This, Category::Unknown),\n")]),
    "f50": ("`failure_view` calls every message refusal a certificate refusal, validation error or not",
            [(F_HTTPS, "            if validated {\n                (Decider::This, Category::Certificate)\n",
                       "            if true {\n                (Decider::This, Category::Certificate)\n")]),
    "f51": ("ClientTls preserves the number of AppData actions but loses their payloads",
            [(F_HTTPS, "TlsAction::AppData(d) => out.push(TlsAction::AppData(d)),",
                       "TlsAction::AppData(d) => out.push(TlsAction::AppData(Vec::new())),")]),
    "f52": ("The server silently sends an extra byte before offering the response prefix",
            [(F_HTTPS, "        let k = chunk_len(n);\n"
                       "        let chunk = copy(&self.http.output()[..k]);\n",
                       "        let k = chunk_len(n);\n"
                       "        let chunk = copy(&self.http.output()[..k]);\n"
                       '        let _ = tls.step(TlsEvent::AppSend(b"x"), now);\n')]),
    "f53": ("The receive history forgets the earlier payloads on every step",
            [("app/https/specs/Link.antt", "delivered (prefix ++ appdata st.0) rest",
              "delivered (appdata st.0) rest")]),
    "f54": ("The client reports a byte consumed even on a stopped engine",
            [(F_HTTPS, "        (consumed, out, done)\n", "        (1, out, done)\n")]),
    "f55": ("The reader loses the bytes after the first AppData action by closing admission too soon",
            [(F_HTTPS, "Some(st) => (Receipt::Input(st), self.reading()),",
                       "Some(st) => (Receipt::Input(st), false),")]),
    "f56": ("The response reader claims a live batch after an authenticated EOF",
            [(F_HTTPS, "TlsAction::AppEof { close_notify } => (Receipt::Signal, false),",
                       "TlsAction::AppEof { close_notify } => (Receipt::Signal, live),")]),
    "f57": ("The adapter replaces each original TLS action with NeedInput in the returned batch",
            [(F_HTTPS, "out.push((a, tag));", "out.push((TlsAction::NeedInput, tag));")]),
    "f58": ("The stream calculation omits the first ignored chunk",
            [("app/https/specs/Admission.antt", "skipped a Tail = appdata [ a ]", "skipped a Tail = []")]),
    "f59": ("The run calculation loses later deliveries when a batch ends the read",
            [("app/https/specs/Link.antt", "tail ≡ omitted ps ++ appdata (emitted3 rest)", "tail ≡ omitted ps")]),
    "f60": ("Allow the client prefix to lose the last acknowledged byte",
            [(F_HTTPS, "sent.new ≡ take self.new.acked self.new.req",
                       "sent.new ≡ take (self.new.acked - 1) self.new.req")]),
    "f61": ("Claim a response was opened on the server's request interval",
            [("app/https/specs/Exchange.antt", "Opened cc cs (serialize_response q.method r)",
              "Opened sc ss (serialize_response q.method r)")]),
    "f62": ("Claim a request opened with an extra trailing byte",
            [("app/https/specs/Exchange.antt", "Opened sc ss (serialize_request q)",
              "Opened sc ss (serialize_request q ++ [ 0 ])")]),
    "f63": ("A send fabricates a received byte",
            [(F_HTTPS, "        put(sent, &chunk);\n        let st = self.http.written(k);",
                       '        acts.push(TlsAction::AppData(copy(b"x")));\n'
                       "        put(sent, &chunk);\n        let st = self.http.written(k);")]),
    "f64": ("Forget the server's own completion at retirement",
            [(F_HTTPS, "        (tls.retire(), facts)\n", "        (tls.retire(), None)\n")]),
    "f65": ("Present the full network buffer again after TLS consumed a prefix",
            [(F_HTTPS, "let ok = self.consume(k);\n        (k, actions, done, ok)\n    }\n\n"
                       "    #[partial]\n    fn client_step(",
                       "let ok = self.consume(0);\n        (k, actions, done, ok)\n    }\n\n"
                       "    #[partial]\n    fn client_step(")]),
    "f66": ("Reverse the network chunks accepted by NetIn",
            [("app/https/specs/Buffer.antt", "chunks (Push x true q ∷ ops) = x ∷ chunks ops",
              "chunks (Push x true q ∷ ops) = chunks ops ++ [ x ]")]),
    "f67": ("Join ciphertext queue additions in reverse order",
            [("app/https/specs/Peer.antt", "ciphertext (o ∷ os) = delta o.0 o.2 ++ ciphertext os",
              "ciphertext (o ∷ os) = ciphertext os ++ delta o.0 o.2")]),
    "f68": ("Change a close to a request for input while keeping every AppData byte",
            [(F_HTTPS, "TlsAction::Close => out.push(TlsAction::Close),",
                       "TlsAction::Close => out.push(TlsAction::NeedInput),")]),
    "f69": ("Identify the original completion with an empty list of actions",
            [("app/https/specs/Connection.antt", "(d.3 ≡ first_hc (trace-actions ts))",
              "(d.3 ≡ first_hc [])")]),
    "f70": ("Use the final queue in place of the queue at handshake completion",
            [("app/https/specs/Connection.antt", "FlightRecord mid.1 d.1 sg (prepend (written c pre) (output mid.0)) f",
              "FlightRecord mid.1 d.1 sg (prepend (written c pre) (output d.0)) f")]),
    "f71": ("Discard the earlier accepted offers from the send counter",
            [("app/https/specs/Path.antt", "d.5 ≡ length (tx ++ accepted ts) % WRAP",
              "d.5 ≡ length (accepted ts) % WRAP")]),
    "f72": ("Lose the remaining TLS deliveries after the reader stops",
            [("app/https/specs/Flow.antt", "tail ≡ omitted ps ++ appdata (trace-actions ts)",
              "tail ≡ omitted ps")]),
    "f73": ("Bind the acknowledged TLS send to the HTTP suffix instead of the prefix",
            [(F_HTTPS, "acts.old acts.new (take k read.old.http.out) k",
                       "acts.old acts.new (drop k read.old.http.out) k")]),
    "f74": ("Put the closing alert before the application's encrypted records",
            [("app/https/specs/Peer.antt", "(wire ≡ payload ++ rec)", "(wire ≡ rec ++ payload)")]),
}

BUGS.update(F_BUGS_HTTPS)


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
