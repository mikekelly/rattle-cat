# Reviews and acknowledgements (rattle-cat: workstreams A and F)

## Acknowledgements of frozen-document changes

| Change | Acknowledged | What it means here |
|---|---|---|
| **W0-D2-1** (rattle-http `bf56157`) | 20 Dec, A/F lead | Folded into schema v2, an F obligation (PLAN.md §F): deviation identifiers D-T1–D-T9, D-A1–D-A5, D-X1–D-X2, D-H1–D-H3, D-P1 (20; `maxItems` 32); a connection-alert enumeration covering every alert of rattle-tls `docs/PLAN-D2.md` §4 plus "failure with no alert sent"; failed connections record the deciding endpoint and the refusal category; separate observations for failures and for closure (`HandshakeFacts` covers successes only); no transcript hash, secret or signature randomness in I5. `LOG_LIMIT` = 256 per operation is what `rattle_http_shared` already implements. I3 TLS client (3)'s "admitted application_data plaintexts" is D2's and F's adapter's wording from now on. Schema v1 is unchanged until v2 goes through the change procedure. |

## A-R1: Astra 6.3 (high), plan review of `docs/PLAN.md` revision 1

**What was reviewed.** `rattle-cat@9efd9e9` (`docs/PLAN.md` revision 1, with A's complete
transition table), against rattle-http `docs/` revision 3 with W0-D2-1, DECISIONS.md, and
`rattle-http/shared` after the I1 gate.

**The run.** `/home/ubuntu/code/rattle/logs/astra-cat-plan/` (`question.md`, `events.jsonl`,
`verdict.md`), with CONVENTIONS.md's read-only `codex exec` command, started 15:50 UTC. Astra made no
changes and ran no builds.

**Verdict: "Revise first."** "The design is sound enough to retain, including the separation of the
signer from the transition function, the immutable policy request, and the five-counter history.
The transition table and several proposed theorems need correction before they become the
specification against which the implementation is proved." F1 (the I1 gate) stands.

**Note on order of work.** The twin (worker T) and the Rattle model (worker R) started while the
review ran, against revision 1, so that the session's time box could be met. Every blocking finding
was applied to the twin before R proved against it (`Op.antt` rev 2, `781aef2`), and every law was
re-proved after the twin's revision 2. Nothing proved against revision 1 is claimed.

| # | Finding | Disposition |
|---|---|---|
| B1 | P8 accepted `Uncertain` after a definite signing failure (reachable: R10, P1, `SignerRun Error`, P4, P8 → stuck at 1/1/0/0/0) | **Fixed.** P8 requires the op's ok production record with `tbs = reservation.tbs`; P7 the recorded definite failure. B1's sequence is now `Stale` at P8, and `SignFailed` makes the order `invalid` at 1/1/0/0/0 (trace). H4 now proves that an `Uncertain` op has exactly one matching ok record and no signature or commit (`H4-uncertain-record`). |
| B2 | Resource and effect contracts incomplete | **Fixed in the plan** (PLAN.md §R): F-only rows (directory, newNonce, 405), each resource's members and conditional fields, links, media types, `Location`, problems, the chain, an example. In the twin: NewOrder stores F's challenge token, `ValidateChallenge` carries token and account key, `EvaluatePolicy` carries the `PolicyRequest`, `chain` renders [leaf, intermediate]. Byte-exact rendering is F's Wave 3 plan. |
| B3 | Laws weaker than I4; H10 false as written | **Fixed.** All strengthened as recommended and proved (PLAN.md §A.5 revision 2): per-order H1 and `op-unique`; H2 creates the reservation; H3 both directions; H4 as in B1; H5 exact record and finalize reply; H6 monotone and immutable; H7 and H8 over the input sequence (the accepted finalize and approval, the accepted denial, both directions); H9 status-bearing errors, newAccount by key, deferred replies; H10 ownership-qualified (Astra's counterexample: a non-owner gets `403 unauthorized`, an unknown order `404`); H11 append-only CSR keys; H12 with the refusal step theorem. |
| B4 | A-CR1 | **Kept as a proposal** (WORKSTREAMS.md); Astra recommends approval. The claims table marks H1's `successes ≤ actions` as holding under A-CR1's reading until approved; `acks ≤ actions` holds over every prefix. |
| B5 | Signer and certificate refinement relations | **Stated** (PLAN.md §A.10) as named Open obligations: the signer simulation (six points), issuer context, preparation and assembly failure (B's completeness lemma or an explicit A row), verified-input provenance, configured policy. |
| S1 | Partition | **Fixed.** P0 exactly when no row matches; P1a before P1b; `PrepFailed`; outstanding = four stages; R11 residual; overflow rows in the twin (after the ownership and name guards, so H9 and H12 keep their strength); `badCSR` 400 on every branch, `der_mismatch` as A's own kind. |
| S2 | Retry and expiry | **Fixed.** RETRY kept for timed A inputs; signer inputs untimed (`signer-untimed`); a pending authz's expiry also invalidates its challenge; deadline trace. The composition theorem is F's, Open. Valid-authz expiry filed as **A-CR2**. |
| S3 | Wire choices | **Kept** as Astra advised; the orders list filters `invalid` orders and pages at 16; ACME.md's and PROFILE D-A2's "omission" filed as **A-CR3**. |
| S4 | Two mandatory plants were inert | **Fixed** (PLAN.md §A.8 revision 2; results in `docs/PROOFS.md` §A.2): the second `Sign` through a second op driven through approval; a completion with another op's record and the binding bypassed; plus the non-owner `orderNotReady` plant. |
| S5 | Trace coverage | **Fixed**: the injection-point × operation matrix (`docs/SPEC-REVIEW.md` §A.5) and the added traces, as known answers of the twin and through the proved driver. |
| S6 | F priorities | **Accepted** (PLAN.md §F, revision 2); B4's launcher side done (`1ca8dce`). |
| S7 | Mutations in the main checkout violate CONVENTIONS | **Accepted.** The shared crate's output base was expunged (17:10 UTC); plants run in the disposable worktree `/home/ubuntu/code/rattle-cat-mut`, expunged and removed afterwards. |
| M1 | Claims plan | **Fixed.** The laws crate is linked into the proved driver `acmecli`; README claims table with Open rows. |
| M2 | Config domain | The laws hold for **every** `cfg` (stronger than a well-formed-config premise); small-limit configurations appear only in traces. |
| M3 | Wording | **Fixed.** |
