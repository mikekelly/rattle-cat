# Proof records

## A. The ACME twin and its laws (worker T)

Crates: `acme/twin` (`cat_acme_twin`, the specification) and `acme/laws` (`cat_acme_laws`, the
theorems). Verdict: `bazel build //acme/twin:cat_acme_twin
//acme/laws:cat_acme_laws` exits 0. No axiom, no `unproved`, no
`proved = False`, no raised step limit, no `prove!`. Every law over runs has the premise
`bootstrap cfg root inter leaf ider ≡ Some s0` and holds for every configuration and every finite
list `es` of `(input, now)` events, the signer's inputs among them. H1's `sign_actions` is A-CR1's
(count of `Invoked(op)`), which INTERFACES I4 adopted when A-CR1 was approved in CR-1 (rattle-http
`6b82fbb`); H1 is therefore proved for the frozen definition.

### A.1 Theorems (`acme/laws/specs/Laws.antt` unless noted)

| Law | Theorems |
|---|---|
| H1 | `H1` (per operation), `H1-counters` (every OperationId), `H1-order` (per order: every op of order j is its op; the order's counters satisfy the chain), `op-unique`, `H1-global` (the sums over all operations satisfy the chain; emitted sum ≤ number of operations) |
| H2 | `H2-emission` (rev 3: a step emitting `Sign t` is the accepted configured `PolicyResult(t.op, Approve)`; the stored request names t.op; the reservation is exactly `reservation_of` the request at the allocated serial and `tbs_window cfg now`; emitted 0 → 1; tokens = old ++ [t]; every other operation unchanged), `H2-unique`, `H2-sign-fresh`, `H2-reservation`, `H2-tokens` |
| H3 | `Steps.H3-stale-no-op`, `Steps.H3-only-outstanding`, `Steps.H3-challenge`, `Steps.H3-stage` (positive), `Rev3.disabled-run`, `Rev3.disabled-drop` (a signer input without its exact token), `Rev3.unbound-completion`, `Rev3.unbound-reconcile` (a record failing the binding at the right stage) |
| H4 | `H4-uncertain`, `H4-uncertain-record` (exactly one ok record with the reservation's TBS, signatures 0, commits 0, order processing), `H4-resolution` (only FoundSignature with that record resolves, and commits), `H4-no-sign`, `H4-suffix` (once an op has left PolicyPending, no later step after any further inputs emits a Sign for its order), `H4-once`, `H4-no-not-signed`, `H4-P10-stale` |
| H5 | `H5`, `H5-exact` (uniqueness of the ok record), `H5-reply`, `Rev3.supplied-completion`, `Rev3.supplied-reconcile` (the entry supplied to an accepted P6/P9 is the committed certificate's witness) |
| H6 | `H6`, `H6-monotone`, `Rev3.history-prefix` (the signer history only grows, NotInvoked included), `Rev3.fields-step` (finalize time and payload DER immutable), `chain-stable`, `ider-fixed` |
| H7 | `H7-from-sign` (from an actual Sign effect: the approval input and the accepted finalize at position k with all pre-state facts), `H7-history`, `H7`, `Accept.accepted-finalize` |
| H8 | `H8-no-sign-effect` and `Rev3.denyall-no-sign` (DenyAll: no step emits any Sign effect), `H8-no-sign` (counter), `H8-denial`, `H8-denial-history`, `H8-deny-history` |
| H9 | `H9-deferred-all` (every deferred reply, 200/403/500: the op, its order owned by the requester, the accepted finalize that created it), `Steps.H9-owner-only`, `Steps.H9-before-status`, `Accept.H9-errors`, `Accept.H9-new-account`, `Accept.H9-deferred`, `H9-deferred-owner` |
| H10 | `Steps.H10-not-ready`, `Steps.H10-bad-csr` (ownership-qualified, no effects) |
| H11 | `H11`, `H11-append-only` |
| Overflow rows | `Rev3.overflow-new-order-500`, `Rev3.overflow-respond-500` (exact 500 when the preceding guards pass), `Accept.overflow-new-order`, `Accept.overflow-respond`; twin `overflow_*` |
| H12 | `H12`, `H12-production` (the closed phase-1 configuration: `example.test` allowed, `cat.test` reserved), `Accept.H12-refused` |
| RETRY | `Retry.RETRY` (A inputs), `Retry.expire-twice`, `Retry.expire-idem`, `Retry.signer-untimed` |

Known answers: `acme/twin/specs/Kats.antt`, `OpKats.antt`, `acme/laws/specs/Traces.antt`.

### A.2 Planted bugs of the twin (`tests/mutations.py` ids 1–12, disposable worktree)

Campaign of 20 December 2026, 17:46–17:48 UTC, worktree `rattle-cat-mut3` at
`20bbd3a` (baseline build exit 0; the worktree was then removed and its output base expunged; an
earlier campaign of ids 1–9 ran at 17:18 in `rattle-cat-mut` at `0d07d08`). Each plant was built
twice: the twin with its known answers, then the twin without them (`Kats.antt` and `OpKats.antt`
removed) with the laws. "First refused" lists the declarations the checker refused (only those;
theorems resting on them fail with them and are not listed). "Intended property" is the
high-level law the plant is meant to violate; where the two differ, the row says so. Not every
plant is refused by both layers: plant 9 passes the twin's known answers.

| # | Bug (patch) | Where | Known answers refusing it | Laws: first refused declarations | Intended property, and attribution |
|---|---|---|---|---|---|
| 1 | Finalize accepted in any status (a second op on the same order) | `Acme.finalize` | `overlap_processing`, `overlap_processing_state`, `overlap_valid`, `same_order_no_second_sign` (the approval of the second op emits no Sign) | `Link.invl-finalize`, `Steps.H10-not-ready`, `Steps.H10-bad-csr`, `Accept.accepted-finalize`, `Denial.rq-ord-op`, `Denial.invd2-request`, `Stable.vkeep-request` | op uniqueness and per-order H1 (`op-unique`, `H1-order` rest on `invl-finalize`'s order↔op link); H10 |
| 2 | Any ok record accepted at P6/P9 (operation, TBS and signature binding bypassed) | `Op.commit_if` | `uncertain_wrong_sig`, `p6_wrong_sig` | `Inv1.op-self-completed`, `Inv1.op-self-reconcile`, `Link.os-valid`, `Rev3.unbound-completion`, `Rev3.unbound-reconcile`, `Rev3.supplied-completion`, `Rev3.supplied-reconcile`, `resolve-step`; traces `other_op_record`, `other_signature` | the supplied-entry theorems and H5's clause (`os-valid`); H1 (signatures ≤ successes). `H5-exact` is a uniqueness clause and is not the theorem that refuses it |
| 3 | P6 replies 200 and records the signature without committing (no commit at all) | `Op.sign_completed` | `success_valid`, `success_counters`, `lost_reply_*`, `success_chain`, … | `Link.os-valid`, `Link.reply-valid`, `Rev3.supplied-completion`, `Uncertain.q9-self`; traces `corrected_*`, `capacity_released` | H5-reply (`reply-valid`) |
| 4 | P2 sets emitted = 1 (accounting only; no effect) | `Op.deny` | `deny_counters` | `Deny.op-self8`, `Request.q7-self`, `History.approved-by` | H8 counter form; this plant does not emit a Sign (A-R2 B5): see 10 and 11 |
| 5 | Next intermediate serial starts at the bootstrap's 1 | `Acme.bootstrap_state` | 32 answers (`p1_sign`, `success_*`, `uncertain_*`, …) | `Serials.invs-bootstrap`; traces with exact serials | H2 (`H2-unique`, `H2-sign-fresh`) |
| 6 | P10 without its NotInvoked guard | `Op.reconcile` | `uncertain_not_signed_stale` | `H4-P10-stale`, `resolve-step` | H4 (P10 never enabled; resolution only by the matching FoundSignature) |
| 7 | R10 without the CSR-DER check | `Acme.finalize_csr` | `refuse_der_mismatch`, `bad_csr_stays_ready` | `Accept.accepted-finalize`, `Request.q7-new` | the acceptance-step lemma; H7 |
| 8 | R10 checks status before ownership | `Acme.finalize` | `refuse_other_finalize` | `Steps.H9-before-status`; traces `finalize_{pending,processing,valid,invalid}_other` | H9 (the ready non-owner case still gets 403; the distinguishing cases are the non-ready ones) |
| 9 | R2 without the reserved-name check | `Acme.new_order` | **none** (under the normal configuration the allowed-name check still refuses `cat.test`) | `Accept.H12-refused`, `Names.rq-new-order`, `Names.rq-new-authz` | H12 for configurations where allowed = reserved (generalized-configuration plant) |
| 10 | P2 returns a `Sign` effect and sets emitted = 1 | `Op.deny` | `deny_counters`, `deny_no_effects` | `Rev3.denyall-no-sign`, `Rev3.emits`, `Serials.sign-step`, `Grow.sign-shape`, `Deny.op-self8`, `Request.q7-self`, `History.approved-by` | H8 at the effect level (`denyall-no-sign`, `H8-no-sign-effect`) and the emission theorem |
| 11 | P2 returns a `Sign` effect, emitted stays 0 (effect only) | `Op.deny` | `deny_no_effects` | `Rev3.denyall-no-sign`, `Rev3.emits`, `Serials.sign-step`, `Grow.sign-shape` | H8 at the effect level; the counter-only laws (H8-no-sign) do not see it |
| 12 | R2 accepts the allowed or the reserved name (the actual `cat.test` under the normal configuration) | `Acme.new_order` | `refuse_reserved` | `Accept.H12-refused`, `Names.rq-new-order`, `Names.rq-new-authz` | H12 (and `H12-production`) |

### A.3 Planted bugs in the implementation (`tests/mutations.py` m1–m9, m2b, m4b, run in a disposable worktree)

Crate `acme/model` (`cat_acme`): `transition` is proved equal to the twin's `step` (every timed
input; the stand-in signer is proved equal to `step` on `SignerIn`), and every function under it
carries the contract of the twin definition it mirrors, so a plant is refused by the contract of
the function it touches.

**Campaign of 20 December 2026, 18:00–18:08 UTC, against the revision-3 model** (twin
`f748bec` Op.antt rev 3 and later twin commits; model `1e110be`; plants at `120b5ef`). Worktree
`rattle-cat-mut4` at `120b5ef`: baseline `bazel build //acme/model:cat_acme`
green first (exit 0); then one plant at a time, `git checkout -- acme` between plants; the
worktree's output base expunged and the worktree removed afterwards. Every plant was refused at
"Checking the theorem of //acme/model:cat_acme" (exit 1: a goal the tactic cannot prove, never a
parse or type error). Line numbers are those of the planted source.

| # | Bug | Where | First refused declaration: goal | Intended property (distinguishing witness) |
|---|---|---|---|---|
| m1 | A finalize on a `processing` order treated as a retry and accepted (a second operation, a second Sign) | `acme.rt` `finalize` | `acme-finalize`: `returns` (line 708) | One operation per order, so one Sign (H2). Witness: `overlapping_finalize`, finalize while processing (twin 403 orderNotReady, `overlap_processing`) |
| m2 | Arbitrary-state binding: `entry_matches` drops `r.op = o` (another op's ok record with the same TBS and signature) | `op.rt` `entry_matches` | `op-entry_matches`: `returns` (line 232) | The record names the operation (I4 production record). Witness only in an arbitrary state: no reachable state has two operations with one TBS (fresh serials, `Laws.antt` H2) |
| m2b | A reachable cross-operation completion: P6/P9 admit any ok indexed record whose signature is the supplied one, bypassing the record's operation and the reservation's TBS | `op.rt` `commit_if` | `op-commit_if`: `returns` (line 487) | A commit only from this operation's own production record for its reservation (H5, H7). Witness: `two_op_records`, `signed 0 2b 1` (op 1's record for op 0: twin `stale-mismatch`, `other_op_record`; the plant commits op 0 with op 1's signature) |
| m3 | P6 checks the record, sets `signatures = 1` and replies 200; the commit (store insert and `valid`) is omitted | `op.rt` `sign_completed` | `op-sign_completed`: `returns` (line 538) | Reply only after commit (H5). Witness: `success`, `signed 0 2a 0` (twin: store 1, order valid) |
| m4 | Accounting only: P2 sets `emitted = 1`; no effect is returned | `op.rt` `policy_result` | `op-policy_result`: `returns` (line 387) | The `sign_effects_emitted` counter under denial is 0 (H8 counters). Witness: `deny`, counters 0/0/0/0/0/0 |
| m4b | Deny emits a genuine `Effect::Sign(auth)` (the authorization P1 would make: next serial, window), `emitted` stays 0 | `op.rt` `policy_result` | `op-policy_result`: `returns` (line 391) | No Sign effect under DenyAll, at the effect level (H8, `denyall-no-sign`). Witness: `deny`, `policy 0 deny` (twin: no effects, `deny_no_effects`; the plant returns a Sign for serial 2 with counters 0/0/0/0/0/0) |
| m5 | The intermediate's next serial starts at 1, the bootstrap leaf's | `fixture.rt` `bootstrap` | `fixture-bootstrap`: `returns` (line 70) | Unique serials (H2). Witness: `success`, P1's `sign-0-2` |
| m6 | P10 drops its `NotInvoked` guard (`NotSigned` accepted after `SignExecuted`) | `op.rt` `reconcile` | `op-reconcile`: `returns` (line 553) | No `NotSigned` after execution (H4). Witness: `uncertain`, `not-signed 0` (twin `stale-mismatch`) |
| m7 | R10 compares only the lengths of the CSR's DER and the payload | `acme.rt` `finalize_csr` | `acme-finalize_csr`: `returns-then-not-names_eq` (line 615) | The CSR is the payload's (H7). Witness: two equal-length different DERs (`refusals`, `ok 08 …` for payload 07) |
| m8 | R10 discloses non-ready status before checking ownership | `acme.rt` `finalize` | `acme-finalize`: `returns-then-not-order_is_ready` (line 684) | Ownership before status (H9). Witness: `finalize_matrix`, a non-owner on a non-ready order (twin 403 unauthorized) |
| m9 | Expiry applied after the row instead of before | `acme.rt` `transition` | `acme-transition`: `returns` (line 860) | Every timed input sees the expired state (row X). Witness: `RespondChallenge` at a pending authorization's expiry instant (twin: 200 with no effect) |

Finding: none. Every implementation plant, including the reachable cross-operation completion
(m2b) and the real denial Sign (m4b), is refused by the refinement proof at the function that
contains it. m2 and m4 remain in the campaign as the arbitrary-state binding and accounting-only
plants; m2b and m4b are the mandatory witnesses that A-R3 B2 asked for.

#### History: the first campaign (17:25–17:27 UTC, at `cc60c75`, before revision 3)

Crate `acme/model` (`cat_acme`): `transition` is proved equal to the twin's `step`, and every
function under it carries the contract of the twin definition it mirrors, so a plant is refused by
the contract of the function it touches. Campaign of 20 December 2026, 17:25–17:27 UTC, worktree
`rattle-cat-mut2` at `cc60c75` (baseline `bazel build //acme/model:cat_acme`
green first; one plant at a time, `git checkout -- acme` between plants; output base expunged and
worktree removed afterwards). Every plant was refused at "Checking the theorem of
//acme/model:cat_acme" (a goal the tactic cannot prove, never a parse or type error). "Caught by"
names the refused declaration and its first open goal, at the line of the planted source.

| # | Bug | Where | Caught by (declaration: first open goal) |
|---|---|---|---|
| m1 | A second Sign on a repeated finalize: a finalize on a `processing` order treated as a retry and accepted (a second operation, a second Sign) | `acme.rt` `finalize` | `acme-finalize`: `returns` (line 686), `≡ specs.acme.finalize …` |
| m2 | A completion accepted for a different operation: `entry_matches` drops `r.op = o`, so another operation's ok record with the same TBS and signature commits this one | `op.rt` `entry_matches` | `op-entry_matches`: `returns` (line 231), `≡ specs.op.entry_matches …` |
| m3 | The success reply before the commit: P6 checks the record, sets `signatures = 1` and replies 200; the store insert and `valid` are left to a later commit | `op.rt` `sign_completed` | `op-sign_completed`: `returns` (line 536), `≡ specs.op.sign_completed …` |
| m4 | Deny still emits Sign: P2 records the denial with `emitted = 1` (the `sign_effects_emitted` counter, as twin plant 4) | `op.rt` `policy_result` | `op-policy_result`: `returns` (line 385), `≡ specs.op.policy_result …` |
| m5 | Bootstrap and ACME serials colliding: the intermediate's next serial starts at 1, the bootstrap leaf's | `fixture.rt` `bootstrap` | `fixture-bootstrap`: `returns` (line 70), `≡ specs.acme.bootstrap …` |
| m6 | `Reconcile(NotSigned)` accepted after `SignExecuted`: P10 trusts the `Uncertain` stage and drops its `NotInvoked` guard | `op.rt` `reconcile` | `op-reconcile`: `returns` (line 551), `≡ specs.op.reconcile …` |
| m7 | A CSR whose DER is not the finalize payload's accepted: R10 compares only the lengths | `acme.rt` `finalize_csr` | `acme-finalize_csr`: `returns-then-not-names_eq` (line 614), then `returns-then-key_in`, `returns-then-not-all_authzs_valid`, `returns-then-max_outstanding-outstanding` and the accepting `returns` (line 658) |
| m8 | Ownership checked after status disclosure: R10 answers `orderNotReady` to a non-owner | `acme.rt` `finalize` | `acme-finalize`: `returns-then-not-order_is_ready` (line 669) |
| m9 | Expiry not applied first: `transition` runs the row on the unexpired state and expires afterwards | `acme.rt` `transition` | `acme-transition`: `returns` (line 838), `≡ specs.acme.step …` |

Each refused goal is false, not merely beyond the tactic. The witnesses are: m1, a `processing`
order with valid authorizations (the twin refuses 403 orderNotReady; the code creates a second
op). m2, a record of another op with the same TBS and signature. m3, the twin's P6 adds the
certificate to the store and makes the order `valid`; the plant does neither. m4, `emitted` is 1
where the twin's is 0. m5, `next_serial.intermediate` is 1 where the twin's is 2. m6, an
`Uncertain` op without `NotInvoked` in the history (the twin answers stale Mismatch). m7, two
equal-length, different DERs. m8, a non-owner finalizing a non-ready order (`unauthorized` vs
`orderNotReady`). m9, `RespondChallenge` at `now` equal to the expiry of a pending authorization:
the twin expires it and answers 200 without effects; the plant emits `ValidateChallenge`. (A
finalize at the order's expiry instant is not a witness: R10's `now < authz.expires` refuses it
either way.)

Finding: none. Every mandatory A plant is refused by the refinement proof, at the function that
contains it. The laws need no rerun for these, because they are theorems about the twin, and the
implementation is proved equal to it.

## F. CAT integration (workstream F)

### F.1 F-M2 planted bugs: nonces, `authenticate` and the JOSE instance (`tests/mutations.py` f1–f9)

Run 20:54–21:00 UTC on 20 December 2026, at `1633144`, in the disposable worktree
`rattle-cat-fplants`. Each plant was built alone, and
the worktree was reset with `git checkout -- .` between plants. The worktree was then expunged and
removed. f1–f7 are the plants of PLAN-F §4 for F-M2. f8 and f9 come from Astra F-R2 S6.

The crates: `cat_nonce` is `app/nonce`, `cat_auth` is `app/auth`, and `cat_jose_fixture` is
`app/jose_fixture`, which the build proves against the `Jose` trait's clauses (`app/jose_api`).

Every plant is refused by proof. None reached a verdict.

| Id | Bug | Where | First refused goal | Intended property |
|---|---|---|---|---|
| f1 | A nonce consumable twice: `consume` returns Consumed but leaves the nonce outstanding | `cat_nonce`, `NonceStore::consume` | First refused: the answer `impl-NonceStore-consume-returns-clause-shrinks` (proofs/Lib.antt:33). Then `invariant_of-self` (the store is no longer disjoint), `returns-clause-consumed` and `returns-clause-gone` | Consumed iff outstanding before; afterwards not outstanding (`gone`); `consumed-once` |
| f2 | A nonce left valid after a request that fails its signature: the nonce is consumed only after `verify_jws` succeeds | `cat_auth`, `authenticate` | `returns-in-Err-clause-row5_unknown`, `-consumed` and `-gone`, on the `verify_jws` refusal path | Nonce on receipt: invalidated before any later check, whatever the outcome (RFC 8555 §6.5) |
| f3 | Accepting without its ok entry: the request's entry index is the log's length, past its end | `cat_auth`, `authenticate` | `returns-clause-ok` | `Ok` implies an ok `(Verify, Jws, key, signing_input body, sig body)` entry at `r.jws.entry` in this log (I1 O2) |
| f4 | An entry for another message: `verify_jws` gets the first half of the body | `cat_auth`, `authenticate` | `returns-clause-ok` | The entry's message is `signing_input` of the body received |
| f5 | An entry for another key: the instance looks up the key under the header's `url`, not its `kid` | `cat_jose_fixture`, `Jose::verify_jws` | First refused: the step `kk` (`key_of header … ≡ Some pk`, `kid` arm, proofs/Lib.antt:57), which answers the trait's `ok` clause | The entry's key is `key_of j.header keys` (frozen "C's result") |
| f6 | An entry for another purpose: the signature is checked as a `CsrSelf` self-signature of P | `cat_jose_fixture`, `Jose::verify_jws` | `returns-then-not-verify_csr_sig`, the trait's `id`, `ok`, `appended` and `kept` clauses. The answers for the `verify_jws` path no longer exist. | The entry is a `Jws` Verify entry (I1's purpose table) |
| f7 | An entry from before the call: the request points at the log's first entry | `cat_auth`, `authenticate` | `returns-clause-ok`, through its `length log.old.entries ≤ r.jws.entry` conjunct | The entry was appended during this call |
| f8 | A substituted signature: the instance verifies an all-zero signature, not the body's | `cat_jose_fixture`, `Jose::verify_jws` | First refused: the step `sg` (`from_bytes.result ≡ S`, proofs/Lib.antt:59), which answers the trait's `ok` clause | The entry's signature is `sig body` |
| f9 | An entry from another operation's log: `authenticate` verifies in a second log that the caller passes | `cat_auth`, `authenticate` | `returns-clause-ok`, because the entry is not in `log.new`. `log_id` and `log_kept` still hold. | The decision rests on the dispatch's own log, the one whose length was recorded at the call (I1 "Per-operation logs") |

**Finding: none.** Each plant is refused at the function that contains it, by the clause that
states the property.

For f1, f5 and f8, the first error is the hand-written step that answers that clause:
- f1 fails at the `shrinks` answer, and the tactic then leaves `consumed`, `gone` and the invariant open.
- f5 fails at the `kk` step of the fixture's `ok` answer.
- f8 fails at the `sg` step of the fixture's `ok` answer.

In the fixture plants, the property is the trait's, so any instance with the same fault would be
refused the same way, C's included. The plants that this run does not cover are these:
- "a refused request reaching `transition`" and "`Replay-Nonce` missing", which are F-M3's
  dispatcher plants;
- the `SignAuthorization` and `CryptoLog` plants, which are F-M1's and I1's.

#### F.1, second round: the dispatcher plants (`tests/mutations.py` f10–f16, f12b, f14b)

These ran from 21:02 to 21:10 UTC, at `d4e802f`, in the disposable worktree
`rattle-cat-fplants2`. The worktree has since been expunged and removed. Each
plant was built alone, as `//app/dispatch:cat_dispatch`, and before any
plant ran, the same build at `d4e802f` passed unchanged. The patches match the text of
`app/dispatch/src/lib.rt` at that commit.

| Id | Bug | Where | First refused goal | Intended property |
|---|---|---|---|---|
| f10 | A refused request reaches `transition`: on an `authenticate` refusal, the dispatcher still steps A (an `OtherOperation` request) and then answers the refusal | `dispatch` | `returns-in-Err-clause-refused` | (a) a refusal leaves the core and the call counter unchanged (F-R2 B6) |
| f11 | `Replay-Nonce` is missing on an error response: `finish` adds it only below status 400 | `finish` | `returns-clause-one` (`nonce_count ≡ 1`) | (b) exactly one `Replay-Nonce` on every response but the directory's |
| f12 | A `SignAuthorization` is copied (`auth.clone()`) and executed twice | `execute` | Compiler: "`SignAuthorization` has no method `clone`" | Linearity: each token is consumed at most once (H2) |
| f12b | The signer is called twice with the same token | `execute` | Compiler: "this value may have been moved" (`auth`) | The same |
| f13 | The finalize input carries the payload's DER with one byte appended, so the CSR given to A is not the authenticated payload's | `dispatch` | `finalize_input-i-requires-clause-payload` (`v.0 ≡ der`) | (c) verified-input provenance (F-R2 B7) |
| f14 | The dispatcher builds `PolicyResult(op, Approve)` itself and bypasses `policy_input` | `resolve` | **None: the build passes** (see the finding below) | (d) the configured policy is the only source of a `PolicyResult` |
| f14b | The same, inside the one builder `policy_input` | `policy_input` | `returns` | (d), at the builder |
| f15 | P1b's serial is not taken: B's counter does not advance when A allocates without a `Sign` | `step` | `invariant_of-result-2`, the `Pair` serial invariant (`signer.4.1 ≡ acme.next_serial.intermediate.value`). The hand answer for `step` also no longer elaborates. | (e) B's counter is A's (F-R2 B5) |
| f16 | `cert_der` reads the issued list at the certificate id, not at the record that the certificate was committed from | `cert_der` | The hand answer `cert_der-returns` no longer elaborates (proofs/Lib.antt:178). With that answer removed, the tactic leaves `returns` open, and that clause is false when a failed record precedes the committed one. | (f) rendered certificate bytes come only from the DER store's committed certificate (I-5) |

**Finding (f14): clause (d) is local to `policy_input`.** `dispatch` and `resolve` state nothing
that ties the `PolicyResult` they step to `cfg.policy`. A dispatcher that steps any decision
therefore proves, f14 among them, and under `DenyAll` it would approve. The fix belongs to the
dispatcher's owner. Some options:

- a `dispatch` clause stating that every `PolicyResult` stepped is `decide cfg.policy`, for
  instance through `step`'s input relation;
- the H8 consequence at the dispatcher level: under `DenyAll`, `sign_effects_emitted` is
  unchanged by every dispatch.

Until one of those exists, f14 stays open.

**Closed at `a29e916` (both options).** `step` and `step_plain` now `requires` that every stepped
`PolicyResult o d` has `d ≡ decide core.pair.cfg.policy`; `step` is the only caller of
`transition`, so every path through `dispatch` and `resolve` must prove it, and only
`policy_input`'s result can. `step` also `ensures deny`: under `DenyAll` no step emits a `Sign`
(lemma `step-no-sign`: only P1 on an approving `PolicyResult` emits one; that the policy stays the
launch's across the run is an unproved premise, THEOREM I-D/T5-deny).

**Scope (narrowed after the final review, CR-9 item 6).** What is proved is exactly: the
`requires` on `step`/`step_plain` (every stepped `PolicyResult` equals `decide` of the `Pair`'s
own `cfg.policy`) and `step`'s local `deny` clause. That the `Pair`'s policy is the one the launch
selected, and stays so across `bootstrap`, `step_plain`, `resolve` and `dispatch`, is part of the
dispatcher's run invariant, which is **Open** (with the authentication outcome, the trace of
transition calls, clock samples, the issued-nonce relation and response construction). Re-run in the disposable worktree
`rattle-cat-fplants3` at `a29e916` (expunged and removed), one plant at a time:

| # | Bug | Where | First refused declaration | Intended property |
|---|---|---|---|---|
| baseline | — | — | builds | — |
| f14 | `resolve` builds `PolicyResult(op, Approve)` itself | `resolve` | `step-core-requires-clause-policy` | (d) on every path |
| f14c | the same bypass stepped inside `dispatch` (new) | `dispatch` | `step_plain-…-requires-clause-policy` | (d) on every path |
| f14b | the same inside `policy_input` | `policy_input` | `returns` | (d) at the builder |

Everything else is refused at the function that contains it: by proof for f10, f11, f13, f14b, f15
and f16, and by the compiler for f12 and f12b.

#### F.1, third round: the evidence record of A's transitions (f17)

The record is `cat_dispatch` `step`'s clause `trail` (specs/Trail.antt `transitions_of`); `Ca::acme_transitions`, `acme_orders` and `acme_issuers` are proved equal to `specs.transitions_of`-built records, `specs.orders_obs` and `specs.issuers_obs` of A's state. Run 22:01–22:03 UTC at `9f7f310` in the disposable worktree `rattle-cat-trailcheck`, since expunged and removed.

| Id | Bug | Where | First refused goal | Intended property |
|---|---|---|---|---|
| f17 | A transition omitted from the record: `step` appends a call's entries only when its input decides no cause, so a denial, a challenge failure or a reconcile leaves no entry | `step` | `returns-clause-trail` | Each `transition` call appends exactly `transitions_of` its own state before, input and state after (I5's emitter contract) |

Runtime check in the same worktree (`memrun` with a temporary `trail` command, C's JOSE): `success` gives exactly `TRANSITION_SEQUENCES["success"]` plus the three setup steps (account `none→valid`, authz and challenge `none→pending` `new_order`); `deny` ends `order processing→invalid policy_deny` with no reservation; `after_signing` ends `reservation signing→uncertain sign_uncertain`; `after_reservation` gives `reservation signing→failed sign_failed`, `order processing→invalid sign_failed`; `AlwaysInvalid` gives challenge `processing→invalid challenge_invalid`, authz and order `pending→invalid authz_invalid`.

#### F.1, fourth round: the signer's history, `Invoked` before the signing call (f18, f19)

CR-9 finding 5 (I4: `Invoked(op)` no later than the signing call). `cat_signer` `execute` appends `Invoked(op)` to the signer's private history and then makes its one `issue_by_intermediate` call through `invoke_once`, whose `requires invoked` is that the history's last entry is `Invoked(op)`; clause `sim` makes the signer's history gain exactly what A's history gains in the same step. Run 23:03 UTC at `0b80edb` (`app/signer` as at `62c6587`) in the disposable worktree `rattle-cat-fverify` (S2's, by agreement), `bazel run //app/signer:cat_signer.dev`; the patches are `tests/mutations.py` f18 and f19, reverted after each run.

| Id | Bug | Where | First refused goal | Intended property |
|---|---|---|---|---|
| f18 | `Invoked` appended AFTER the signing call: `invoke_once` (B's `issue_by_intermediate`) runs first, the history push follows | `Signer::execute` | `invoke_once-called-requires-clause-invoked` (the history's last entry is `Invoked(op)` at the call) | I4: the signer records `Invoked(op)` no later than its one signing call |
| f19 | `Invoked` never appended: the signer calls without recording the invocation | `Signer::execute` | `invoke_once-requires-clause-invoked`; then `returns-clause-sim`, `returns-clause-produced`, `returns-clause-failed`, `returns-clause-unsigned` | I4, and the simulation of A's `SignerRun`: the signer's history gains exactly A's `Invoked(op)` |

#### F.1, fifth round: credit from proved success, not stored flags (CR-10)

The re-review's C3: `Ca::crossed` only projected stored flags, and `ordered` related them to each
other, not to the operations. `Ca` now keeps the dispatch's own log (`log: Option<CryptoLog>`,
`None` from the start of every dispatch until the log is stored on each path past `authenticate`),
and `dispatch` proves the positive implications against its entries (`app/dispatch/proofs/Lib.antt`,
lemmas `kept-grown`, `result-cases`, `lt-cases` in `specs/Lemmas.antt`):

- `authenticated`: `crossed.authenticated ≡ true → (l : _) × (ca.new.log ≡ Some l) × (l.id ≡ ids.old.next) × ((i : ℕ) × (pk : List ℕ) × (get_elem? l.entries i ≡ Some (jm.verify_ok pk (J-Jose.signing_input req.now.body) (J-Jose.sig req.now.body))))`.
  The log is the fresh one from `sig::new_log` (nothing draws an id before it); the entry is
  `authenticate`'s `ok` term, and B's `verify_csr` keeps it in each of its cases (refused and full:
  entries unchanged; room: appended).
- `csr_verified`: `crossed.csr_verified ≡ true → (l : _) × (ca.new.log ≡ Some l) × ((i : ℕ) × (k m s : List ℕ) × (get_elem? l.entries i ≡ Some (sg.entry ht.Verify ht.CsrSelf k m s true)))`,
  from `verify_csr`'s `ok` (`k` is the `VerifiedCsr`'s key, `m`, `s` the CRI and signature it read).
  Not proved here: that the CSR is the authenticated payload's DER (clause (c)'s `finalize_input`
  states that for A's input, not for this credit).
- Signer credit: the driver (`app/ca`) credits `ca:signer` with `ca:issue_leaf` from
  `crossed.leaves > 0` only. `runs` proves `leaves` is the growth of `count_ok` over A's records, and
  A's signer row appends exactly one `run_record` per execution, whose `ok` is true exactly for
  `Produced` (acme/twin `specs/Op.antt` `run_record`, `signer_step`). This link is by the twin's
  definition and is cited, not restated as a `dispatch` clause. `signer_runs` (`Invoked`, which also
  covers failed and unsigned executions) credits nothing.

Plants, each built alone and reverted, both refused by proof:

| Bug | First refused goal | Intended property |
|---|---|---|
| CSR credit stored true on every authenticated path (`csr_verified: true`) | `dispatch-returns-clause-csr_verified` (a non-finalize arm) | CSR credit only with B's ok CsrSelf entry |
| A fresh, empty log stored instead of the dispatch's (`ca.log = Some(sig::new_log(ids))`) | `dispatch-returns-clause-authenticated`, `…-csr_verified` | the credited entries are in this dispatch's own log |

`//app/dispatch:cat_dispatch` and `//app/memrun:memrun` build; `tests/memrun.py`: `PASS (c): 23
scenarios, 523 checks`.

#### F.1, sixth round: the dispatcher's run invariant, clauses 1 to 4 (roadmap item 8)

The roadmap's item 8 (the programme's roadmap of 21 December 2026, not published), on branch `roadmap`, 21 December 2026.
Every statement below is a contract or a lemma of `//app/dispatch:cat_dispatch`, which the `ca` and
`memrun` drivers link; the build ends with no axiom, no `prove!` and no raised limit.

| Clause | Statement | Where |
|---|---|---|
| 1. Refusal isolation | `Ca::calls` is the dispatch's trace of `transition` calls: `step` appends exactly `(specs.call_code input, t)` for a call at clock time `t`, and nothing when it makes no call (`calls`, `balance`); `resolve` keeps the balance (`traced`). `dispatch` ensures `traced` (one entry per call: `length calls ≡ crossed.transitions`), `isolated` (`crossed.authenticated ≡ false` → empty trace, core and call counter unchanged: every result of a dispatch that `authenticate` did not accept, an answered or `Dropped` refusal included), `refusal` (`Ca::refusal ≡ Some r` → nothing crossed), `refusal_answered` (a `Response(_, Refused r)` has `refusal ≡ Some r`), `accepted` | `src/lib.rt` `step`, `step_plain`, `resolve`, `dispatch`; `specs/Trail.antt` `call_code` |
| 2. The launch-selected policy | `launch` maps the `ca` driver's case to its policy (`success`, `deny`, `lost_reply`, and nothing else); `Ca::bootstrap` ensures `launched` (the CA's `launched` and its core's configured policy are the argument); `Ca`'s invariant `launch` (the core's configuration has the launched policy); `dispatch` ensures `launched` and `configured` (the core is kept, with its whole configuration); `step_plain`, `sorted`, `settle`, `execute` and `resolve` ensure `config`; `step`'s `requires policy` ties every stepped `PolicyResult` to it | `src/lib.rt`; `specs/Dispatch.antt` `CASE_*` |
| The history | `Core`'s invariant `reach` (`specs/Run.antt` `Reach`): A's state is `run cfg s0 es` for the bootstrap state `s0` of some keys and a finite event list `es`, with `Decides cfg.policy es` (every `PolicyResult` event decides by the configured policy). Lemmas `reach-boot`, `reach-step` (a `transition` call, from `step_at`'s `requires policy`), `reach-signer` (a signer input), `run-snoc`, `decides-snoc`; `sort` ensures `reach`; `Ca::state` ensures `history` | `specs/Run.antt`; `proofs/Lib.antt` (the `Core` invariant answers at the bootstrap, `step_at`, `settle`, `execute`'s four arms, and `sort-returns-clause-reach`) |
| 3. I-5 | `dispatch` ensures `authed` (what `authenticate` accepted: C's decoded header for the body, `r.url ≡ base ++ req.target`, the header's URL, the principal that the key table gave), `certificate` (a served certificate k: authenticated for `TCert k` by account a, the order of certificate k is a's, C's committed DER d for it with `specs.I6`, and the response is a `200` with body `encode_cert d ++ encode_cert intermediate_der`) and `certificate_only` (any other answer to an authenticated certificate request is not a `200`); `certificate`, `pem_chain`, `non_200` and `finish`'s `sent` carry them | `src/lib.rt`; `proofs/Lib.antt` `dispatch-returns-clause-certificate` |
| Toward I-7 and T5 (3) | `Keys::of` ensures `rows` (each row's key is A's key for the row's account; loop invariant `impl-Keys-of`); `specs/Keys.antt` `find_kid-in`, `kid-key`; `dispatch` ensures `account_key` (an account principal's request verified, C's ok Jws entry in this dispatch's log, under exactly A's key for that account at the dispatch's start); `cat_auth`'s `from_jws` ensures `exact` (the refusal mapping, ACME.md rows 6–11) | `src/lib.rt`, `proofs/Lib.antt`, `app/auth/src/lib.rt` |
| 4. I-6 | `specs.I6 cfg s i k d` (the certificate k of a valid order whose certificate is k: the order's one operation, its five counters at 1, its one ok production record with the committed TBS and signature, its stored request approved with the payload's DER, the order's names and a key outside `known_keys`, the reservation built from it, d B's `encode_cert` of the preparation the signer checked, and the history holding the accepted finalize and then its approving `PolicyResult`), proved by `i6-run` and `i6` from `Reach` and A's laws `H1`, `H5`, `H7` and `H7-history` (acme/laws, now a dependency of `cat_dispatch`); `committed_der` ensures it, after its runtime checks (order valid, its certificate k, its operation's order); `Ca::committed` exposes it | `specs/Issue.antt`; `proofs/Lib.antt` `committed_der-returns` |

**Not proved here** (recorded as Open in `docs/CLAIMS.md` and `docs/HANDOFF.md`): the clock samples
beyond the trace; the issued-nonce relation; the rendering of every reply but the certificate's;
the route from the request target (`cat_wire::route`) and the key table's construction
(`Keys::of`); the run-level association of each `Request` input in A's history with the dispatch
that authenticated it (per dispatch: (c), (h), `isolated`; across the run: `Core` is private and
`dispatch` is the only caller of `transition`); the `ca` driver's loop (Rust dialect).

**Planted bugs** (`tests/mutations.py`; each planted alone with the script in the stream's own
worktree, `bazel run //app/dispatch:cat_dispatch.dev`, then `git checkout -- app acme`; no other
build reads that worktree). f10 and f14c are the earlier plants, re-anchored for the trace argument.

| Id | Bug | First refused (goal or answer) | Property |
|---|---|---|---|
| f10 | A refused request steps A before its refusal is answered | `dispatch`: `returns-in-Err-clause-refused`, `-counted`, `-runs`, `-traced`, `-isolated` | (a) and clause 1 |
| f14c | An approving `PolicyResult` stepped inside `dispatch` | `step_plain-core-2-requires-clause-policy`; the tactic also leaves `returns-clause-authed` open on that path | (d), clause 2 |
| f20 | A `Dropped` refusal (no response nonce) steps A; the answered refusal is unchanged, so (a) `refused` does not see it | `returns-in-Err-clause-counted`, `-runs`, `-traced`, `-isolated` | clause 1 (`isolated`, `traced`), with the counters |
| f21 | The trace not reset at the start of a dispatch | `returns-in-Directory-clause-traced`, `-isolated`, and the same pair on every other early path (17 goals) | clause 1 |
| f22 | `Ca::bootstrap` configures `ApproveAll` whatever the launch selected | `impl-Ca-bootstrap`: `invariant_of-ca` (`launch`), `returns-clause-launched` | clause 2 |
| f23 | `launch` maps `deny` to the approving policy | `launch`: `returns-clause-deny` | clause 2 |
| f24 | `step_at` without its policy precondition | the `Core` invariant's answer `step_at-invariant_of-result-3`: `known.requires` no longer exists, so the history's `Decides` has no premise (`reach-step`) | the history (R-POLICY over A's history) |
| f25 | `committed_der` without the order-status check | `committed_der-returns`: `known.in-Valid` no longer exists (I-6 takes `is_valid` as a premise of H5) | clause 4 |
| f26 | `committed_der` without the operation's-order check | `committed_der-returns`: `known.fields_of-p` no longer exists | clause 4 |
| f27 | `certificate` without the owner check | `certificate`: `returns` | clause 3 |
| f28 | The chain with the intermediate first | `pem_chain`: `returns` | clause 3 |
| f29 | Another answer to a certificate request sent without `non_200` | `dispatch`: `returns-clause-certificate_only` | clause 3 |
| f30 | The key table: a row names account i but carries the first account's key | the loop's hand answer `impl-Keys-of-loop-i-preserved` (the facts it reads no longer exist; the row's key is not account i's) | the key table's construction, `account_key` |
| f31 | `from_jws` answers a bad signature as malformed (`//app/auth:cat_auth.dev`) | `from_jws`: `returns-clause-exact` | the refusal mapping |

f25 and f26 are refused because the runtime checks are the proof's premises: no law here says that
every stored certificate's order is `valid`, or that an order's operation names that order, so
without the checks the goal is not provable (it is true of every reachable state, but unproved).
f24 is refused at the hand answer, as f16 was: the precondition is the only source of `Decides`.

#### F.1, seventh round: I-7's refusal side, the route, P's account key, the acknowledgements (item 8, second pass)

The second pass on the roadmap's item 8, branch `roadmap`, 21 December 2026, commits `99ae491` to
`c827166`. Every statement is a contract or a lemma checked by the build of its crate; the builds
end with no axiom, no `prove!` and no raised limit.

| Item | Statement | Where |
|---|---|---|
| I-7's refusal side: C's refusals through F's trait | F's `Jose` trait gains the ghosts `rejects` (the request's refusal, if any, as a function of the body, the expected URL, the key table's accounts and its `jwk` route) and `jws_body` (the signed body as a function of key, nonce, URL, key form, payload and signature). `verify_jws` ensures `refusals` (`rejects ≡ Some e` → `Err e`, log unchanged), `full` (no refusal, log at `LOG_LIMIT` → `LogFull`, log unchanged) and `verdict` (no refusal and room → C's decoding of the body, the header's key from the table, exactly one appended `Verify` entry with verdict v; v false → `BadSignature`; v true → no error); `sign_jws` ensures `body`. `cat_jose_c` proves them from C's `verify_jws` (`refused`, `full`, `bad`, `ok`) and `sign_jws` (`signed`) at the pin, with `rejects` C's `verdict` under `frefusal` and `jws_body` C's `serialize` of its `protected` header; the fixture instance proves them for its own envelope (`specs/Envelope.antt` `rejects`, `fprotected`). `authenticate` ensures `rows6_10`, `log_full` and `rows11_12`: every refusal is `from_jws` of `rejects`, `LogFull`, or `BadSignature` from the logged verdict, so a function of the request, the tables and the logged verdict | `app/jose_api`, `app/jose_c`, `app/jose_fixture`, `app/auth` |
| The route's canonical target | `paths::path_of` renders each routed target's canonical path (`result ≡ specs.path_of t cursor`, `specs/Paths.antt`); `dispatch` answers `404` before authentication when the request target is not the canonical path of its route. `dispatch` ensures `canonical` (an authenticated `(t, a)`: the request target is `path_of t c` for some cursor c), `authed` (C's decoded header, the signed URL `base ++ target`) and `authed_principal` (the principal is `resolve` of the header's key through the key table) | `app/dispatch/src/paths.rt`, `src/lib.rt`, `proofs/Lib.antt` |
| The key table's `kid` | `Keys::of`'s `rows`: each row's `kid` is `base ++ path_of (TAccount i) None` for its account i, beside its key (A's key for i) | `app/dispatch` `Keys::of`, `proofs/Invariants.antt` |
| P's half of the account key (composition finding 10) | The client's `sign` ensures `body`: every signed body is the instance's `jws_body` under `self.account_key`, naming it by `jwk` for newAccount and by `kid` = `self.account_url` otherwise (`specs.key_form`). `next` and `on_lost` keep the key and the URL (`account`); `on_reply` and `react` keep the key (`account_key`) and change the URL only to the `Location` of a reply in phase `Register`, moving to `Ordering` (`registered`). So the key P signs newAccount with is the key of every later request, the finalize included, which names the account by the URL the newAccount reply gave | `app/client/src/lib.rt` |
| Clause 7, A's half (H1's acknowledgement equality) | `H1-acks` (`acme/laws/specs/Acks.antt`): in every state reached from bootstrap, an operation at `Signing` has `acks = 0`, and any other operation has `acks = sign_actions` (its `Invoked` entries) and no outstanding token; inductive with `Inv1`, row by row (`ack-self-*`) and for the signer (`acks-run`, `acks-drop`: only an operation at `Signing` holds a token). `Ca::state` ensures `acks` (through `Run.antt` `reach-acks`) | `acme/laws`, `app/dispatch` |
| A's exact sign-event accounting | `H1-sign-events-exact`: over any input sequence from bootstrap, the number of steps that emit a `Sign` equals the sum of the emitted counters (`esum-eq-step`: each step raises the sum by exactly the `Sign` it emits; `emit-*` row by row) | `acme/laws/specs/Acks.antt` |

**Not proved here** (Open in `docs/CLAIMS.md` and `docs/HANDOFF.md`):

- **Clause 7 at the dispatch boundary.** That no operation is at `Signing` between dispatches
  (so `acks = sign_actions` for every operation there) needs the resolution's control flow in
  contracts: `sort` (a step's effects without `Sign` leave A's state and give no authorization;
  P1's `[Sign t]` gives exactly t), `settle`, `step_plain` (a step that cannot emit `Sign` keeps a
  settled state; `SignNotExecuted o` after `NotInvoked o`, or `SignExecuted o` after `Invoked o`,
  settles a state in which only o is at `Signing`), `execute` (its arms as `SignerRun` and
  `SignerDrop` of the token P1 added), `resolve` and `dispatch`, with the counter's saturation as
  the one exception (`transitions` at 2^64 − 1 refuses the closing step). It is tested in every
  memrun trace.
- **The run-level association (I-6's finalize to a named dispatch).** `Reach` is existential over
  A's event list and holds no record of which dispatch produced an event; the authenticated
  request's evidence (C's log) is per dispatch and is not kept. A theorem needs the core to carry,
  with each history event, the authentication that produced it (an invariant over a stored event
  list, not the existential `Reach`), or the driver's loop in proved code. It still rests on
  `dispatch` being the only caller of `transition`, by encapsulation.
- **P's half beyond P.** That A's key for the account named by the newAccount reply's `Location`
  is the `jwk` of P's newAccount request is the CA's side (A's NewAccount row and the rendered
  `Location`), and that the reply P received is the CA's reply to that request is R-APP.
- The clock samples beyond the trace; the issued-nonce relation; the rendering of every reply but
  the certificate's.

**Planted bugs** (each planted alone on a clean tree, the crate's `.dev` trial or, for A's twin, a
build of `//acme/laws:cat_acme_laws`; then the planted files restored):

| Id | Bug | First refused | Property |
|---|---|---|---|
| f32 | The adapter answers C's `WrongUrl` as malformed | `cat_jose_c` `refusal`: `returns` (`result ≡ specs.frefusal r`) | C's refusals through F's trait |
| f33 | The fixture instance checks the URL before the key form | `cat_jose_fixture` `verify_jws`: `returns-then-not-eq_bytes` | the trait's exact refusals |
| f34 | The canonical-target check dropped | `dispatch`: `returns-then-no_token-clause-canonical`, and the hand answers that read the check's facts | the route |
| f35 | A row's `kid` is the account's orders URL | the loop answer `impl-Keys-of-loop-i-preserved` (`grind`: the row's kid is not `base ++ path_of (TAccount i) None`) | the `kid` |
| f36 | The client names its key by `jwk` on every request | `cat_client` `sign`: `returns-clause-body` | P's half |
| f37 | The client also takes the account URL from a challenge reply's `Location` | `cat_client` `react`: `returns-clause-registered` | P's half |
| f38 | A's P5 accepts `SignNotExecuted` whenever the signer has not invoked, also while the token is outstanding | `Acks.antt` `ack-self-not-executed` only (H1, the KATs and every other law still hold) | clause 7, A's half |
| f39 | A's P2 counts an emission it never emits, for every operation but the first | `Acks.antt` `emit-policy`, and the older laws that read `emitted` (`Deny`, `Stable`, `History`, `Request`, `Grow`) | the exact accounting |

f38 is refused by `H1-acks` alone. f39's first versions (P1b, then P1a, counting an emission) were
refused by A's KATs before the laws were read, so f39 counts for operations the KATs do not reach.

#### F.1, eighth round: the HTTPS adapter on E's loop lemmas and D's M6 exports (HANDOFF items 8, 9)

Branch `roadmap`, 21 December 2026, commits `b8fa945` to the docs commit after `e9cb3d4`, built
against rattle-http1's roadmap worktree (035478d: `Loop.antt`, `Respond.antt`, `Drained.antt`,
`Sendable.antt`, the proved `phase()` accessors) and rattle-tls `roadmap-m6` (d565eac: the failure
origin, the application byte counts, the `consumed` contract) by `local_path_override` (a
development state, since re-pinned by `git_override` at the same commits; `MODULE.bazel`). Every statement is a contract or lemma of `cat_https`, checked
by the build of `//app/https:cat_https` and of the drivers that link it; no axiom, `admit`,
`prove!` or raised limit was added. `ServerWrite::send` is `#[partial]` as `server_send` and
`ClientRead::send` are, because D2's `Server::step` is.

| Item | Statement | Where |
|---|---|---|
| The read loops on E's invariants | `SAgree` is E's `server_reads` and `CAgree` E's `client_reads` (`Loop.antt`), each with the adapter's `ADMIT_MAX` bound, and `CAgree` with `Submitted` (the request E queued is E's `encode_request` of a request of its method); `feed` keeps them by `server-reads-input` / `client-reads-input`, `ClientRead::send` by `client-reads-ack`. `server-read-feed` and `client-read-feed_mixed`, the copies of E's `server-reads-feed` and `client-reads-feed_mixed`, are deleted | `specs/Model.antt`, `proofs/Lib.antt` |
| The server's write loop | `ServerRead::respond(r)` (E `Dispatched m` only, a runtime check of the proved `phase()`) gives a `ServerWrite` whose invariant `SWrites` is E's `server_writes auth date m r h t` at t = \|sent\|, with `sent ≡ take t (respond_queue m r date)` and the admitted stream completing a request of method m (`writes-respond`: `server-reads-dispatched`, `server-writes-respond`); each accepted offer of k bytes keeps it with `sent` grown by exactly the first k bytes E queued (`writes-ack`: `responding-out`, `server-writes-ack`, `sent-grow`) | `specs/Feed.antt`; `ServerRead::respond`, `ServerWrite::send` |
| Server observation (`ca:http_server`, `enroll:http_server_origin`) | `ServerWrite::responded` ensures `responded`: true only if E is `Closed`, `sent ≡ respond_queue m r date` (`writes-closed`: `server-writes-closed`, `sent-all`), `sent ≡ serialize_response m r` (E's `encode_response` accepted r: `respond-ok`; every `response_sendable` r passes, `response_sendable-queue`), and `Completes auth admitted m` | `ServerWrite::responded`; `proofs/Lib.antt` |
| Client observation (`enroll:http_client`) | `ClientRead::answer` ensures `answer`: `Some q` only if `acked ≡ length req`, E is `Done`, `parse_response m admitted ≡ RespComplete q n` (E's proved parser `http1_wire::parse_response`; E's `client-reads-done`), and `Submitted`. `ClientRead::send` ensures `done`: a `Done` client's offer is `Idle` (`reads-done-out`), so `acked` no longer moves after delivery: the delivery came after the whole request was accepted (`client-reads-drained`). `ClientRead::submit` checks E's encoder first and ensures `req ≡ serialize_request r` | `ClientRead::answer`, `send`, `submit` |
| Health observation (`enroll:health`) | `ClientRead::health` ensures `health`: that answer, `q.status ≡ 200` and `q.body ≡ specs.HEALTH_BODY` (E's `same`, `same-eq`); `health_body()` is the origin's body | `ClientRead::health`, `health_body` |
| The failure origin (HANDOFF item 9) | `failure_view` ensures `result ≡ (specs.decider f.origin, specs.category f.origin validated)` over D2's `Failure` (M6 `Client::failure` / `Server::failure`; `step`'s `failed` ensures make it the connection's one `Fail`): record refusal → (this, `record`); stage-2 refusal → (this, `handshake_message`); message refusal → (this, `unknown`), or `certificate` with the client's validation refusal (M6 `VLink`); local → (this, `unknown`); the peer's alert → (peer, `unknown`); the transport's EOF → (`unknown`, `unknown`) | `specs/Model.antt` `decider`, `category`; `failure_view` |

`conn.rs` (Rust dialect) only transcribes these results: `http_responded` is `ServerWrite::responded`
when E closes; the client's response is `ClientRead::answer`; `health` and `failure_view` call the
core. The drivers write the items and records from them.

**Not proved here:** the connection ordering in `conn.rs` (HANDOFF item 6), so that the bytes the
adapter feeds E are the connection's AppData and the bytes it offers TLS are E's output rests on
`conn.rs` (tested; R-APP); the run-level request–response association; a message refusal's stage
(D2 exports the phase only); the socket items.

**Planted bugs** (each planted alone with `tests/mutations.py` on a clean tree in the stream's
own worktree, `bazel run //app/https:cat_https.dev`, then the file restored; f43–f46 were also
rerun with their hand answers removed, and their goals stayed open):

| Id | Bug | First refused | Property |
|---|---|---|---|
| f40 | The write loop records the offered bytes as sent before TLS accepted them | `ServerWrite::send`: `returns-then-consumed-eq0-clause-blocked`, `invariant_of-self-2` (and the hand answer's facts) | the write invariant |
| f41 | `respond` answers whatever E's phase | `ServerRead::respond`: `returns-clause-answered` (the hand answer's `match-phase` is gone) | the write invariant's start |
| f42 | The server's read loop gives E only the new chunk | `ServerRead::feed`: `returns-clause-fed` (the hand answer's `joined-inp` is gone) | the read invariant |
| f43 | `responded` without E's encoder check | `ServerWrite::responded`: `returns-clause-responded` | never the 500 |
| f44 | `responded` without the `Closed` check | the same | the whole queue sent |
| f45 | `answer` without the acknowledgement check | `ClientRead::answer`: `returns-clause-answer` | the whole request |
| f46 | `health` checks the status only | `ClientRead::health`: `returns-clause-health` | the health body |
| f47 | `ClientRead::send` is `Broken` when E has nothing queued | `ClientRead::send`: `returns-then-n-eq0-clause-done` | `acked` frozen after delivery |
| f48 | `submit` keeps a request witness with two extra bytes | `ClientRead::submit`: `invariant_of-result`, `returns-clause-submitted` | `Submitted` |
| f49 | `failure_view` names this endpoint for the peer's alert | `failure_view`: `returns` | the failure origin |
| f50 | `failure_view` calls every message refusal a certificate refusal | `failure_view`: `returns` | the failure origin |

#### F.1, ninth round: TLS byte accounting and the client step

The root pins the merged library revisions in [REPRODUCING.md](REPRODUCING.md#library-pins).
In particular, rattle-tls at `d92678e` builds here against the hybrid at `c8c8d2d` and
rattle-mlkem at `fbf0383`. Its `Pm` for the client includes the transcript decomposition
`CFacts2` at the named validation time. The existing `ClientRun` invariant carries that
predicate through `run-step` and `pm-grow`.

- The last three fields of the `ClientTls` model expose D2's connection, receive count
  and send count. Both counts start at zero. `ClientTls::step` keeps a completion and
  returns the remaining actions. The loop invariant now relates both `apps` (the number of
  AppData actions) and `appdata` (their concatenated payloads) to the processed prefix.
  The latter equality uses D2's `appdata-app` in each arm. The step exports D2's
  `Consumes`, `EvAdmits`, `VTime`, fresh read epoch and count equations. On network input
  `EvAdmits` relates consumed records to plaintexts for a running, connected, completed
  engine.
- The client step also exports `dead` (a stopped engine delivers no application bytes,
  consumes zero and stays stopped) and `monotone` (a completed engine remains complete).
  Together with `admitted` these give the step premises in D2's `AdmRun`. The driver
  still needs a proof of the complete event list, including sends.
- `Link.received-run` composes the receive equation over lists of returned actions paired
  with post-step counts. If the starting count matches a prefix, the final count is the
  length of that prefix followed by all delivered payloads, modulo 2^64. This is a lemma
  about runs satisfying the equation. It does not assert that the driver constructed such
  a history or fed all delivered bytes to HTTP.
- `ServerWrite::send`, `server_send`, `ClientRead::send` and `ClientTls::send` preserve
  agreement between the sent witness length and D2's accepted-byte counter modulo 2^64
  (`counted`). On `Accepted k st`, if TLS is still running, `sealed` relates the exact
  first k bytes of the old HTTP queue to the TLS write epoch and output queue. Counter
  equality alone could never establish the byte values.
- The in-memory exchanges in `app/https/check` compare both roles' TLS counts with
  `Conn::appdata_bytes()` and `Conn::sent().len()` before retirement, including the two
  truncation cases. These checks cover the tested ordering in `conn.rs`. Association
  across every call on a real connection remains open (R-APP).

Each mutation was applied alone with `python3 -I tests/mutations.py ID` and checked
with the trial generated by `bazel run //app/https:cat_https.dev`. Restore the changed
file between trials.

| ID | Deliberate change | Where the trial refused it |
|---|---|---|
| f51 | Return empty AppData payloads while keeping the actions | `impl-ClientTls-step-acts-preserved`, including the `appdata` equality in the AppData arm |
| f52 | Offer a hidden byte before sending a response | `impl-ServerWrite-send` at `returns-then-consumed-eq0-clause-counted`, `returns-clause-counted` and `returns-clause-sealed` |
| f53 | Drop the previous prefix when collecting deliveries | `Link.received-run` at the recursive call |
| f54 | Report one byte consumed on every client step, even after stopping | `impl-ClientTls-step` at `returns-clause-dead`, `returns-clause-consumed`, `returns-clause-sent` and `returns-clause-admitted` |

#### F.1, tenth round: TLS plaintext and HTTP streams

`server_input` and `ClientTls::input` call TLS on network bytes and pass the
resulting actions to `Reader::receive`. The client first retains its completion
as in the ninth round. Projecting the actions out of the result recovers the
same list. `Admission.Batch` describes each receipt and the intervening reader
states. An input receipt requires handshake facts and records the actual HTTP
step on `pending ++ payload`, the extended admitted stream and the next pending
suffix. Control actions carry no HTTP input. EOF, TLS failure or close, a
capacity or handshake error, and the end of HTTP reading all stop further
admission in that batch.

For a batch starting with admitted bytes x and ending with x′, `batch-stream`
gives `x ++ appdata(actions) = x′ ++ omitted`. A reader still accepting data
omits nothing. The two tail checks use a TLS peer sending a complete message
followed by `x` in the same record, then `yz` in a second record. The first
record reaches HTTP. Its unconsumed `x` is part of the admitted stream. The
omitted bytes are `yz`. The connection counts all three in `ignored()` on
both dispatch and delivery. A client now includes a pipelined suffix there,
as the server already did. The client send prefix grows by `sent-grow` only
on acknowledgement and a send produces no new application input.

`Link.Routed` threads the admitted bytes through a list of TLS steps. A step
can deliver no plaintext, or supply a checked batch. When admission stops, the
unused tail includes all later deliveries. `opened-stream` uses D2's `admits-run`
to show that the records consumed during that interval open to the admitted
stream and this exact tail. `opened-request` and `opened-response` extend an
already complete parse to that whole plaintext by stability.

`Exchange.opened-exchange` uses rattle-http1's `stream-exchange`. It takes
two running, connected, completed TLS intervals with `AdmRun` and `Routed`,
the HTTP read and write invariants, successful encodings, server dispatch
and client completion. It assumes the full D2 deliveries in each direction
are a prefix of the peer's acknowledged bytes. Both missing suffixes, both
pending buffers and both omitted tails must then be empty. The records open
to the corresponding serializations. Every cutting dispatches the submitted
request once and delivers the response with HTTP's method-specific body
view for every matching acknowledgement schedule. The fallback 500 is outside
this theorem. A live reader has room for any input of at most 16,384 bytes
by `server-room` and `client-room`.

**Still open.** The client interval starts at submission. The Rust driver
must supply the actual histories, handle any earlier data, maintain reader
identity and the connection's facts across calls, and replay receipts and
EOF correctly. `Routed` relates bytes across batches. It does not impose
identity of the reader or facts between batches. Deriving peer prefix
delivery and matching the application's chosen response to this dispatch
remain separate obligations. No status or assumption in the evidence changes.

All nine mutations below were refused individually with the trial runner
from `bazel run //app/https:cat_https.dev`. Use `python3 -I tests/mutations.py ID`,
then `bazel run //app/https:cat_https.dev -- --only impl-Reader- --only impl-ClientRead-send`.
Restore the changed file between trials.

| ID | Deliberate change | Where the trial refused it |
|---|---|---|
| f55 | Stop admitting after every successful input | `Reader::accept` return, `Effect` |
| f56 | Remain live after EOF | `Reader::accept` return, `Effect` |
| f57 | Replace the returned TLS action with NeedInput | `Reader::receive` batch preservation |
| f58 | Discard a skipped chunk from the accounting | `effect-piece` for `Tail` |
| f59 | Omit deliveries in later steps after a stop | `routed-stream` stopped case |
| f60 | Shorten the request prefix by a byte | `ClientRead::send` prefix clause |
| f61 | Open the response on the server's request interval | `opened-exchange` response conclusion |
| f62 | Add a byte to the opened request | `opened-exchange` request conclusion |
| f63 | Append fabricated AppData during a send | `ClientRead::send` frame clause |

#### F.1, eleventh round: connection history

A TLS owner now has an erased history invariant from construction.
The proof allocates no runtime traffic log.

1. **One owner per live engine.** `ClientTls` and `ServerTls` retain the
   first completion. `filter_actions` removes just the completion actions
   and preserves all other actions in order. The server survives retirement
   as the exact returned configuration and the retained facts. In the Rust
   driver, `Tls::Retired` holds the latter. The server's error response goes
   through the same owner as its successful response.
2. **One sequence of calls.** In [Session.antt](../app/https/specs/Session.antt),
   `Call` requires the same TLS event, consumed length, raw actions and end
   state for the flight, validation, history, record and accounting clauses.
   `advance` computes the held facts and both byte counters. `Reach` starts
   with the constructor's initial role phase, queue relation, plaintext read
   epoch, empty reassembler, zero counts and no completion. `Returned` lets
   a caller extend an existing prefix. `Offer` includes the case where a
   helper makes no TLS call. A blocked TLS offer has zero consumption.
   On acceptance, `Acknowledged` identifies the very HTTP queue prefix,
   consumption and the raw actions of the corresponding `AppSend`.
3. **The completion cut.** [Path.antt](../app/https/specs/Path.antt) derives
   total received and accepted byte counts modulo 2^64, preservation of
   configuration and log identity, and the first completion from that trace.
   The prefix through the completing step delivered no AppData. Both owners'
   `run` contracts and the server's `retire` contract expose
   [Connection.History](../app/https/specs/Connection.antt). When the
   completing snapshot is running with writes open, monotonicity recovers
   the required conditions on every earlier step. D2's `flight-history`
   identifies the incoming messages and the locally generated records
   (acknowledged prefixes plus the queue **at completion**) with the same
   secrets, transcript and log. It retains this witness through the suffix.
   The first read epoch is fresh. `admits-run` then identifies the suffix's
   consumed records with all its delivered application bytes, even if a
   later step fails or closes.
4. **Network input.** Each of the four checked `NetIn` methods offers the
   whole retained buffer, steps its TLS owner and consumes precisely the
   accepted prefix. [Buffer.restep](../app/https/specs/Buffer.antt) gives
   the remaining bytes across two calls. For a history of buffer operations
   satisfying `Buffered`, `network-input` identifies the accepted chunks
   with the ordered consumed wire bytes followed by the buffered or
   discarded suffix. It requires no more accepted pushes after clear.
5. **Application traffic.** [Flow.interval](../app/https/specs/Flow.antt)
   derives the earlier `Interval` from the engine steps, a connected,
   completed, running start and an initially empty reader. Its `Reading`
   premise threads the whole reader and uses the owner's facts and the
   actual batch relation at each input. A client acknowledgment between
   batches must be the corresponding HTTP step for that request.
   `Flow.offers` extracts the sealed offers and their ordered bytes over
   a span ending with TLS running. `Continuity` requires the write epoch
   to stay fixed between accepted offers.
6. **Two peers.** [Peer.peer-exchange](../app/https/specs/Peer.antt) uses
   the record round trip for matched write and read epochs. A complete
   record has a five-byte header whose declared length fixes the next
   boundary. An ordered ciphertext prefix ending there yields a plaintext
   prefix. The wire may include one final protected `close_notify` in the
   same input. `close-opens` proves that this record advances the epoch and
   contributes zero HTTP bytes. `WireEnd` requires the close to be sealed
   under the write epoch immediately following the application offers.
   The HTTP acknowledgements on each sender identify the plaintext
   offered. With successful encodings and the required reader and writer
   states, the receiver opens the full peer serialization with no missing,
   pending or omitted bytes. The conclusion includes one dispatch and one
   delivery under the matching HTTP partitions and acknowledgment schedules.

**Scope.** The trace in an owner is an existential witness over checked
step contracts. It does not assert an exact functional model for every
TLS event. The Rust `Conn` loop still chooses the calls and reader, schedules
re-entry, handles EOF and transcribes observations. The network and peer
theorems require the same call histories, correctly framed records without
a partial handshake, matched active epochs, local acknowledgements and
ciphertext delivery. These are separate premises on actual runs. The client
HTTP interval begins at submission. The `pre-submit` test covers a whole
response delivered by TLS before submission. A partial record straddling
submit is a separate case. Application response selection and progress
remain outside these claims.

All eleven changes below failed at the expected proof, each in a
disposable copy. Apply `python3 -I tests/mutations.py ID` to a clean copy
and use the trial command below. Restore the file before the next change.
The complete build checks all callees on the intact source.

```sh
bazel run //app/https:cat_https.dev -- --no-callees \
  --only filter_actions --only impl-ClientTls-send \
  --only impl-NetIn-server_input --only impl-ServerTls-retire
```

| ID | Deliberate change | First affected proof |
|---|---|---|
| f64 | Lose the server completion at retirement | `retire` kept clause |
| f65 | Consume zero on a server input | `NetIn::server_input` applied clause |
| f66 | Reverse the accepted network chunks | `Buffer` push case |
| f67 | Reverse the ciphertext queue increments | `offers-open` |
| f68 | Substitute NeedInput for Close | `filter_actions` loop invariant |
| f69 | Take the completion from an empty action list | `Connection.history` |
| f70 | Substitute the final queue for the completion queue | `Connection.evidence` |
| f71 | Drop all earlier sends from the counter | `Path.totals` |
| f72 | Omit deliveries after HTTP stops reading | `Flow.routing` |
| f73 | Substitute the HTTP suffix for the acknowledged prefix | `ClientTls::send` acknowledged clause |
| f74 | Prepend the closing alert instead of appending it | `Peer.with-close` |
