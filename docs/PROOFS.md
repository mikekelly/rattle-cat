# Proof records

## A. The ACME twin and its laws (worker T)

Crates: `acme/twin` (`cat_acme_twin`, the specification) and `acme/laws` (`cat_acme_laws`, the
theorems). Verdict: `~/code/rattle-http/tools/slice-lock 8-15 -- bash -c 'bazel build
//acme/twin:cat_acme_twin //acme/laws:cat_acme_laws 9>&-'` exits 0. No axiom, no `unproved`, no
`proved = False`, no raised step limit, no `prove!`. Every law over runs has the premise
`bootstrap cfg root inter leaf ider ≡ Some s0` and holds for every configuration and every finite
list `es` of `(input, now)` events, the signer's inputs among them. H1's `sign_actions` is A-CR1's
(count of `Invoked(op)`): **H1 is conditional on A-CR1's approval** (Astra B4).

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

Campaign of 20 December 2026, 17:46–17:48 UTC, worktree `/home/ubuntu/code/rattle-cat-mut3` at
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

### A.3 Planted bugs in the implementation (`tests/mutations.py` m1–m9, run in a disposable worktree)

Crate `acme/model` (`cat_acme`): `transition` is proved equal to the twin's `step`, and every
function under it carries the contract of the twin definition it mirrors, so a plant is refused by
the contract of the function it touches. Campaign of 20 December 2026, 17:25–17:27 UTC, worktree
`/home/ubuntu/code/rattle-cat-mut2` at `cc60c75` (baseline `bazel build //acme/model:cat_acme`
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
