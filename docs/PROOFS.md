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
| H1 | `H1` (per operation), `H1-counters` (every OperationId), `H1-order` (per order: every op of order j is its op; the order's counters satisfy the chain), `op-unique` |
| H2 | `H2-unique`, `H2-sign-fresh`, `H2-reservation` (the emitting step creates the reservation: Intermediate, the token's serial and TBS, the stored request's CSR), `H2-tokens` |
| H3 | `Steps.H3-stale-no-op`, `Steps.H3-only-outstanding`, `Steps.H3-challenge`, `Steps.H3-stage` (positive: a non-stale op input names its op at its row's stage) |
| H4 | `H4-uncertain`, `H4-uncertain-record` (exactly one ok record with the reservation's TBS, signatures 0, commits 0, order processing), `H4-resolution` (only FoundSignature with that record resolves, and commits), `H4-no-sign`, `H4-once`, `H4-no-not-signed`, `H4-P10-stale` |
| H5 | `H5`, `H5-exact` (the record is unique), `H5-reply` |
| H6 | `H6` (two-state: places kept, op facts kept, valid stays valid with its cert), `H6-monotone`, `chain-stable`, `ider-fixed` |
| H7 | `H7` (state form), `H7-history` (the accepted finalize at position k with its pre-state facts, the accepted Approve at k' > k that emitted the Sign), `Accept.accepted-finalize` |
| H8 | `H8-no-sign` (DenyAll, no premise on inputs), `H8-denial`, `H8-denial-history` and `H8-deny-history` (both directions over es) |
| H9 | `Steps.H9-owner-only`, `Steps.H9-before-status`, `Accept.H9-errors`, `Accept.H9-new-account`, `Accept.H9-deferred`, `H9-deferred-owner` |
| H10 | `Steps.H10-not-ready`, `Steps.H10-bad-csr` (ownership-qualified, no effects) |
| H11 | `H11`, `H11-append-only` |
| Overflow rows | `Accept.overflow-new-order`, `Accept.overflow-respond`; twin `overflow_*` known answers |
| H12 | `H12`, `Accept.H12-refused` |
| RETRY | `Retry.RETRY` (A inputs), `Retry.expire-twice`, `Retry.expire-idem`, `Retry.signer-untimed` |

Known answers: `acme/twin/specs/Kats.antt`, `OpKats.antt`, `acme/laws/specs/Traces.antt`.

### A.2 Planted bugs (`tests/mutations.py`, run in a disposable worktree)

See the table below; "caught by" lists the declarations the build refused (known answers of the
twin first, then the laws with the twin's known-answer modules removed).

Campaign of 20 December 2026, 17:18–17:19 UTC, worktree `/home/ubuntu/code/rattle-cat-mut` at
`0d07d08` (removed, output base expunged). Every plant was caught: by the twin's known answers
(first column) and, with those removed, by the laws (second column; the declarations listed are
the ones the checker refused first, so the theorems built on them fail with them).

| # | Bug | Where | Known answers refusing it | Laws refusing it |
|---|---|---|---|---|
| 1 | A second Sign for an order (finalize accepted in any status, a second op on the same order) | `Acme.finalize` | `overlap_processing`, `overlap_processing_state`, `overlap_valid` | `Link.invl-finalize` (the order↔op link under which `op-unique`, `H1-order`, `H5` are proved), `Steps.H10-not-ready`, `Steps.H10-bad-csr`, `Accept.accepted-finalize`, `Denial.invd2-request`, `Stable.vkeep-request` |
| 2 | Completion with another op's record, binding bypassed | `Op.commit_if` | `uncertain_wrong_sig`, `p6_wrong_sig` | `Inv1.op-self-completed`, `Inv1.op-self-reconcile` (H1: signatures ≤ successes), `Link.os-valid` (H5), `resolve-step` (H4-resolution), traces `other_op_record`, `other_signature` |
| 3 | Finalize reply before the commit | `Op.sign_completed` | `success_valid`, `success_counters`, `lost_reply_*`, `success_chain`, … | `Link.reply-valid` (H5-reply), `Link.os-valid`, `Uncertain.q9-self`, traces `corrected_*`, `capacity_released` |
| 4 | Deny still emits a Sign | `Op.deny` | `deny_counters` | `Deny.op-self8` (H8-no-sign), `Request.q7-self` (H7), `History.approved-by` (H7-history) |
| 5 | Bootstrap/ACME serial collision | `Acme.bootstrap_state` | `p1a_*`, `p1_sign`, `success_chain` | `Serials.invs-bootstrap` (H2-unique, H2-sign-fresh) |
| 6 | NotSigned accepted after execution | `Op.reconcile` | `uncertain_not_signed_stale` | `H4-P10-stale`, `resolve-step` (H4-resolution) |
| 7 | CSR DER ≠ payload accepted | `Acme.finalize_csr` | `refuse_der_mismatch`, `bad_csr_stays_ready` | `Accept.accepted-finalize`, `Request.q7-new` (H7) |
| 8 | orderNotReady to a non-owner (status before ownership) | `Acme.finalize` | `refuse_other_finalize` | `Steps.H9-before-status`, traces `finalize_*_other` |
| 9 | A reserved name accepted by newOrder | `Acme.new_order` | **none** (the twin's known answers use a reserved name that is not the allowed one, so the allowed-name check still refuses it) | `Accept.H12-refused`, `Names.rq-new-order`, `Names.rq-new-authz` (H12) |

Finding: plant 9 shows that the twin's known answers alone miss a reserved name when the
configuration's allowed and reserved names coincide; the laws, quantified over every
configuration, catch it.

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
