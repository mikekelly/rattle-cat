# Reviews and acknowledgements (rattle-cat: workstreams A and F)

## Acknowledgements of frozen-document changes

| Change | Acknowledged | What it means here |
|---|---|---|
| **CR-14** | 23 Dec, F | The five per-dispatch `Crossed` fields exclude the driver's separate `ca:dispatch` observation. A recorded authentication refusal is isolated even if the response is dropped. A drop alone does not establish a refusal. No dispatcher or evidence contract changed. |
| **CR-13** | 23 Dec, F | The four local HTTPS success observations have checked contracts. Only the socket items remain `tested_adapter`. Failure attribution uses D2's origin within the existing v3 values. The [schema notes](../evidence/SCHEMA-V3.md) describe both changes. The composition labels and hypotheses stay fixed. |
| **CR-12** (rattle-http `6b7bcae`, branch `roadmap`) | 21 Dec, F | THEOREM.md's H-SHA256 now states what rattle-sha2 proves: `sha2::sha256` computes the twin's SHA-256 (`fips180/specs/Sha256.antt`) for every input of at most 2^61 − 1 bytes, a precondition each caller proves, and `sha2` is total; the twin's agreement with FIPS 180-4 is Reviewed, not proved. No change here: F already calls the proved one-shot `sha2::sha256` (`app/wire`, pin `917a2f2`), and the SHA-256 fingerprints stay **Proved, given H-SHA256** (`docs/CLAIMS.md`), with H-SHA256's source now the bounded one-shot contract and the reviewed twin agreement. The row's statement, the claims matrix and the emitted claims are unchanged. |
| **CR-2** (rattle-http `670c0cb`) | 20 Dec, A/F lead | A-CR2 approved as deviation D-A6 (valid authorizations and processing or valid orders do not expire within a run; their `expires` is informational); A-CR3 approved (the orders list is implemented). 26 deviation identifiers for schema v2. |
| **CR-3** (rattle-http `f44d6d7`) | 20 Dec, A/F lead | F-CR5 approved: H-WRAP-SIGN uses F's wording; H-WRAP-KEYGEN names `generate_*_from`. The shared-crate change protocol: any change to `shared/` is announced in WORKSTREAMS.md and to the orchestrator first, and lands only between builds. |
| **CR-1** (rattle-http `6b82fbb`) | 20 Dec, A/F lead | A-CR1 approved: `sign_actions` counts `Invoked(op)`, accepted `SignExecuted` are `executed_acks` (the twin's `acks`); the laws already state exactly this, so A-R2 B1 is resolved. F-CR1 (H-TAKEONCE), F-CR2, F-CR3 recorded; F-CR4 fixed in `slice-lock` (the `9>&-` habit stays harmless). B's I2 changes consumed by A's twin and F's plan: fallible `prepare_*` (B-CR1, the twin's `tbs_window` domain), `CsrError::LogFull` as `500` (B-CR4, twin rev 3), B-CR8's meanings, infallible `assemble` and `issue_by_*` with `IssueRefusal{Binding, Signing}` (B-CR5/B-CR6: F's signer uses `issue_by_intermediate`). E's `error_response e head date`: F passes an IMF-fixdate to `Server::open`. Schema v2: 25 deviation identifiers (`maxItems` 32 fits). A-CR2 and A-CR3 awaited a ruling then; both were approved in CR-2 (`670c0cb`). |
| **W0-D2-1** (rattle-http `bf56157`) | 20 Dec, A/F lead | Folded into schema v2, an F obligation (PLAN.md §F): deviation identifiers D-T1–D-T9, D-A1–D-A5, D-X1–D-X2, D-H1–D-H3, D-P1 (20; `maxItems` 32); a connection-alert enumeration covering every alert of rattle-tls `docs/PLAN-D2.md` §4 plus "failure with no alert sent"; failed connections record the deciding endpoint and the refusal category; separate observations for failures and for closure (`HandshakeFacts` covers successes only); no transcript hash, secret or signature randomness in I5. `LOG_LIMIT` = 256 per operation is what `rattle_http_shared` already implements. I3 TLS client (3)'s "admitted application_data plaintexts" is D2's and F's adapter's wording from now on. Schema v1 is unchanged until v2 goes through the change procedure. |

## Focused review of the roadmap evidence, 23 December 2026

Astra 6.3 read the dispatcher and adapter contracts at rattle-cat `7bac3af` and compared
them with the merged library revisions in [the pin table](REPRODUCING.md#library-pins).
This review covered the scope of the claims. It used the sources and recorded results
without building the code or issuing a new conformance verdict.

- The four HTTPS observations follow from the success clauses of `ServerWrite::responded`,
  `ClientRead::answer` and `ClientRead::health`. The admitted stream completes a request
  of the given method. Identifying that request with a particular peer's exchange and
  transcribing the observations are separate obligations. Both socket items remain tested.
- I-5's `certificate_only` takes the authenticated certificate classification as a premise.
  The raw target and a 200 status alone do not supply it. The `certificate` clause gives
  the owner and exact chain once the certificate was served.
- I-6 gives a model history of issuance. Correspondence with the concrete authenticated
  dispatches remains open. I-7 now has refusal mapping, canonical authenticated targets
  and the key lookup contract. These local results leave the full I-5 to I-7 implications
  at `tested_only`.
- Policy preservation holds within a `Ca`. Reuse of that instance throughout the driver
  loop rests on inspection. Retain R-POLICY for T5-deny and I-D.
- At rattle-tls `d92678e`, the client's `Pm` includes `CFacts2` at `validated_at`.
  The TLS handshake's received records and outbound flights still need a correspondence
  proof. Retain R-TLS-HIST and R-APP.

The [claims table](CLAIMS.md) now distinguishes these component results from the unchanged
emitted matrix. The review did not cover subsequent changes to the adapter.

## Item 10 · Independent provider review, 23 December 2026

Astra 6.3 reviewed the committed source, contracts, proof terms and recorded evidence on three local `main` branches. Each matched the corresponding `rattle-cat/MODULE.bazel` override. All three changes meet the reviewed functional claims. The shared I2 description predates a new PKI precondition.

### PKI · B-R4

`rattle-pki@c397699e8e8e5fb0b684b622d5660b69b40fd33e`

**Finding 1 resolved.** Given `same_issuer` (numeric issuer equality), `issue_by_root` admits roles 0 and 1 and `issue_by_intermediate` admits role 2. Both compare the recorded issuer key with the signing key’s public bytes before invoking the wrapper. A key or role mismatch gives `Binding` exactly, even at capacity, and leaves the log unchanged. Both success and signing failure require a match. On a match, `LogFull` preserves the log, other failures append one failed entry, and success records the signature over the prepared TBS at the old length. See `x509/src/issue.rt:187–208`, `pki/src/lib.rt:186–281` and `pki/proofs/Lib.antt:44–76`. Both mismatch mutations at `922d24d` leave `mismatch` and `signing_bound` open. The old root contract accepted the control (`docs/PROOFS.md:156–157,334–336`).

**Documentation discrepancy.** The CR-9 snapshot in rattle-http `docs/INTERFACES.md:272–276,301–304` predates the stronger assembly contract. Current `assemble` also requires the recorded issuer key to equal the supplied public key (`bound`) and preserves it in the result (`keyed`). This is a caller obligation. Role checking stays with `issue_by_*`. See `pki/src/lib.rt:85–103` and `docs/CLAIMS.md:93,114`.

Other B-R4 findings have supporting records for preparation order, shape-based refusal classification, wrapper assumptions, six accessor checks, mutation diagnostics and relative paths. See `docs/REVIEWS.md:133–138`, `docs/CLAIMS.md:32–55,105–114,124`, `tests/validate.py:262–289`, `tests/issue.py:79–86`, `tests/decode.py:88–91`, `docs/PROOFS.md:29–61` and `tools/b:10–18`.

### JOSE · Successful JWS read-back

`rattle-jose@9c8db978c969e6a30785cb92b8c6140b9b7dd19c`

**Conforms for both JWK and kid.** On `Ok b`, one appended Sign/Jws entry and the serialized body share the same 3,309-byte signature. The verifier’s model reads back those raw bytes and the exact message `P || "." || Q`, where P and Q are the base64url header and payload. The proof derives byte bounds from the typed inputs and signature array, then applies both cases of `read-back`. The separate round-trip lemmas also recover header and payload. Verification acceptance still depends on the verifier and its inputs. See `sign/src/lib.rt:61–114`, `sign/proofs/Answers.antt:14–49`, `sign/lemmas/RoundTrip.antt:211–257` and `jws/specs/Jws.antt:272–295`. The three contract mutations are reported as refused in `docs/PROOFS.md:233–249`. The 30 executable round trips are recorded at `218adf9` (`tests/interop.py:169–207`, `docs/HANDOFF.md:3–12`).

### Shared I1 · KeyGen refactor

`rattle-http@db9a61c1eaf11a0dce33649e9496be0790ca571a`, subtree `shared/`

**H-WRAP-KEYGEN holds by source review for all four roles.** With room, each `generate_*_from` calls `generate_key_pair` once, stores the same seed and output public bytes in the role key, and logs a copy of that output with empty message and signature and `ok = true`. Account and TLS leaf use ML-DSA-65 with Jws and TlsServerCv respectively. Root and intermediate both use ML-DSA-87 with CertIssue. At capacity both APIs return `None` before generation. The entropy-taking API checks capacity before drawing and a failed draw leaves the log unchanged. See `shared/rattle_http_shared/src/sig.rt:153–167,465–657` and `keys.rt:140–188` in the same directory.

Only the seeded API’s contract excludes `None` below capacity. The seed relationship and call count follow from reading the bodies. The model exposes only public bytes. This assessment covers the refactor identified in `docs/THEOREM.md:245–247,254`. The six-suite run at `fbe939b` is recorded in `docs/WORKSTREAMS.md:615–618`. `shared/tests/purposes.py` exercises successful generation through all four wrappers. `shared/tests/capacity.py` exercises signing and verification at capacity, leaving KeyGen at capacity and failed draws outside those tests.

**Limits.** This review ran no builds, proof checker, tests or CI. Historical results use earlier dependency pins. Partial contracts cover returning calls. No conclusion here establishes primitive correctness, entropy quality, termination or application composition.

### Item 10 — D2 history and application data, 23 December 2026

Astra 6.3 conducted a focused source and proof review. No builds, CI reruns or standards audit.

- CAT `e400506be6a30f7008cc1b20f04a98acb5a3e314` pins TLS `d92678ebffc75171feda600599b1ddb3b0c05630`.
- TLS roadmap `54279850c72e94258abe7ea7dd01ac2d3475ceb2` was reviewed separately.

At the pin, both returning steps export `history`, `once` and `order` (`tls/engine/src/lib.rt`). The run lemmas support at most one completion and no early AppData. `Pm` gives one transcript decomposition per completion, including client validation at `validated_at`. **Qualification** — `complete_server` requires the server role, but `SFacts2` omits `f.role` (`tls/engine/specs/Lib.antt`, lines 622–635). Consumers cannot derive that field from server history alone. The pinned `docs/CLAIMS.md` D2 introduction and M6 count row predate the stronger HIST rows.

From a running, completed, Connected engine, `lemmas/Hist.antt`’s `admits-run` equates concatenated deliveries with admitted plaintexts in order. `Reads` existentially chooses record boundaries and partial-handshake flags. CAT’s `app/https/src/lib.rt` preserves AppData count and concatenated payload through completion filtering. At `e400506`, its public `ClientTls::step` carries `EvAdmits` but omits the stopped-engine guarantee (`dead`) used by `AdmRun`. Accepted HTTP prefixes satisfy `Sealed` if TLS remains running. `specs/Link.antt` composes conditional counts modulo 2⁶⁴. Driver ordering and HTTP admission across calls remain open. CAT `docs/PROOFS.md` records f51–f53 refusals.

The local TLS branch adds `lemmas/Wire.antt`’s `wire-run` for consumed handshake prefixes through completion while running with writes open. It leaves segment identity with completion witnesses, handshake flight queue correspondence and an exact functional step twin open (`docs/REVIEWS.md` §22, `docs/plants/WIRE.md`).

**Follow-up in CAT.** `ClientTls::step` now carries `dead` and the monotone completion
premise from D2. See [the ninth round](PROOFS.md) and mutation f54. This addresses
the missing step premises. A proof of the event sequence in the driver is still open.

## A-R1: Astra 6.3 (high), plan review of `docs/PLAN.md` revision 1

**What was reviewed.** `rattle-cat@9efd9e9` (`docs/PLAN.md` revision 1, with A's complete
transition table), against rattle-http `docs/` revision 3 with W0-D2-1, DECISIONS.md, and
`rattle-http/shared` after the I1 gate.

**The run.** `astra-cat-plan` (its question, event log and verdict are kept by the maintainer and
not published), with CONVENTIONS.md's read-only `codex exec` command, started 15:50 UTC. Astra made no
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
| S7 | Mutations in the main checkout violate CONVENTIONS | **Accepted.** The shared crate's output base was expunged (17:10 UTC); plants run in the disposable worktree `rattle-cat-mut`, expunged and removed afterwards. |
| M1 | Claims plan | **Fixed.** The laws crate is linked into the proved driver `acmecli`; README claims table with Open rows. |
| M2 | Config domain | The laws hold for **every** `cfg` (stronger than a well-formed-config premise); small-limit configurations appear only in traces. |
| M3 | Wording | **Fixed.** |

## A-R2: Astra 6.3 (high), focused re-review of revision 2 and the artefacts built against it

**What was reviewed.** `rattle-cat@cc60c75`: PLAN.md revision 2, this file's A-R1 disposition,
the twin, the laws, the Rattle model, the driver, the traces and the plants. **The run:**
`astra-cat-plan-r2`, read-only, 17:21–17:27 UTC. No builds or tests
were run by Astra.

**Verdict: "A0 not released."** Credited: the corrected P8 guard, the ownership-qualified H10,
operation uniqueness, the historical finalize and denial witnesses, and the whole-state refinement
("no precondition, reachability premise or lifecycle projection"); no reachable duplicate
issuance found; no driver path that bypasses the proved transition for timed inputs; the
disposable-copy procedure meets the convention. Astra also judged that A-R1's disposition above
overstated several items as "fixed": the table below supersedes it where they differ.

| A-R2 | Finding | Disposition |
|---|---|---|
| B1 | A-CR1 still unapproved | **Resolved by CR-1** (rattle-http `6b82fbb`): I4 now counts `Invoked(op)`. |
| B2 | Resource contracts inconsistent with PROFILE (`/directory`), incomplete (examples, payloads, cursor, problems, `WWW-Authenticate`), A-CR2/A-CR3 not filed | **Fixed in PLAN.md §R** (revision 3) and **filed** (`rattle-http@ba8d1a0`); the byte-exact rendering is F's Wave 3 plan. |
| B3 | No theorem tying an emitted `Sign` to the approval, request, reservation, counter and token; effect-level `DenyAll`; H7 from an actual `Sign`; global sums | **Assigned** to worker T (laws revision 3); status in the final report and `docs/PROOFS.md`. |
| B4 | Preparation completeness assumed; assembly failure vs `H4-resolution`; issuer binding; verified-input log relation | **Fixed in the twin and plan**: B-CR1's domain in `tbs_window` (`f748bec`), B-CR5's infallible assembly (no failure row; H4 unchanged), B-CR6's issuer binding, the log relation (PLAN.md §A.10). Provider proofs Open. |
| B5 | Plant 4 changes only a counter; no implementation plants | **Implementation plants m1–m9 done** (`cb6da1c`, all refused by the refinement proof); a real `Sign`-effect denial plant assigned to worker T. |
| B6 | `lost_reply` sends a finalize after the loss; driver coverage below the known answers; the launcher's recovery check is a subsequence | **Assigned**: R splits the traces and adds the missing driver sequences; F's launcher check made exact (B4 worker). |
| S1 | Law-by-law gaps (deferred replies vacuous for errors, supplied entry, H4 over a suffix, H6 history prefix, H3 disabled signer, overflow response, closed config) | **Assigned** to worker T. |
| S2 | `transition` refines timed A inputs; signer refinement is separate | **Fixed** (wording, PLAN.md §A.6/revision 3). |
| S3 | A held authorization could be consumed against another state's token for the same op | **Fixed in the twin** (`f748bec`: signer inputs carry the whole token, enabled only for that exact outstanding token); R re-proves the signer functions. |
| S4 | Driver: disabled-signer branch unspecified, diagnostic reads, cleanup | **Assigned** to R (a specified helper; documentation). |
| S5 | Plants 1, 4, 9 witnesses; PROOFS.md wording | **Assigned** to T. |
| S6 | Manifest mismatch still launches; evidence projection | **Assigned** (launcher refuses before launch); projection in PLAN.md revision 3. |
| M1 | README claims table missing | **Fixed** (README "Workstream A"). |
| M2, M3 | Revision-1 vocabulary; error kinds and configuration | **Fixed** (PLAN.md revision 3). |

**A-R2 follow-up (17:50 UTC).** Worker T's revision 3 of the laws and plants landed (`b3f6d01`,
`de33f62`, `6446b5b`, `20bbd3a`, `6eda2cb`): B3 (`H2-emission`, `H8-no-sign-effect`, `H7-from-sign`,
`H1-global`), S1 (`H9-deferred-all`, `supplied-completion`/`-reconcile`, `H4-suffix`, `history-prefix`,
`fields-step`, `disabled-run`/`-drop`, `unbound-completion`/`-reconcile`, exact overflow replies,
`H12-production`), B5/S5 (plants 10–12: a denial that emits `Sign` with and without the counter,
caught by the effect-level theorem; the actual reserved name under the normal configuration; plant
1's same-order witness), and PROOFS.md's corrected attributions. Worker R re-proved the model
against Op.antt rev 3 and added the driver coverage (`09a6403`, `67f2f8f`). CR-2 (rattle-http
`670c0cb`) approved A-CR2 (deviation D-A6) and A-CR3.

## A-R3: Astra 6.3 (high), second focused re-review of revision 3

**What was reviewed.** `rattle-cat@7ee3dee` against A-R2 and `rattle-http@670c0cb`. **The run:**
`astra-cat-plan-r3`, read-only, 17:51–17:55 UTC.

**Verdict: "A0 not released"**, with blockers "considerably narrower than in revision 2". Credited:
A-R2's B1 (counters), B3 (signing effects and issuance facts), S1 (law gaps), S2 (refinement
domain) and S4 (driver paths) resolved; "no reachable duplicate issuance, successful finalize
before commit, or denial-generated signing effect in the unmodified twin"; the twin, laws and Rattle
implementation to be retained.

| A-R3 | Finding | Disposition (revision 4) |
|---|---|---|
| B1 | §A.4 disagreed with twin rev 3 (R10 `CsrLogFull`, P1b domain, signer rows, the denied dispatch path, R11, P10's error) | **Fixed** (`61af617`). |
| B2 | Implementation plants m4 (counter only) and m2 (unreachable witness) | m4b (a real `Sign` effect from a deny) and m2b (a reachable cross-operation record) and a re-run campaign: worker R; result in PROOFS.md §A.3. |
| B3 | Injection matrix incomplete; no `get-orders` or live wrong-attempt trace; loss of other POSTs | Matrix: worker T (SPEC-REVIEW); traces: worker R. |
| B4 | Deadline rendering for valid authorizations; placeholder examples; cursor range vs ownership; leaf preparation completeness overstated | **Fixed in PLAN.md** (§R, §A.10, `61af617`); the representable-boundary fixture and the abstract-only label: worker T. |
| S1 | Creation-index equalities, per-order/global emitted-event count | Worker T, if time. |
| S2 | Run identity of authorizations; production isolation | Recorded as part of F's signer simulation (PLAN.md §A.10, item 1 and 6), Open. |
| S3 | Implementation campaign on the final model | Worker R (with B2). |
| S4 | The lost finalize event under-checked | **Fixed** (`779e937`). |
| S5 | Projection: P9 `uncertain→committed`, challenge `pending→invalid`, ordered sequences | **Fixed in PLAN.md**; the launcher's ordered check: B4 worker. |
| M1–M3 | Records out of date; README claims and reproduction; stale references | **Fixed** in PLAN.md and README (`dceede8`); model references: worker R; SPEC-REVIEW wording: worker T. |

## A-R4: Astra 6.3 (high), third focused re-review of revision 4

**What was reviewed.** `rattle-cat@a84091f` against A-R3 and `rattle-http@f44d6d7`. **The run:**
`astra-cat-plan-r4`, read-only, 18:09–18:15 UTC. The lead's own
rebuild at `a84091f`: build exit 0, `acmecli` `d4782e02…6de7`, 33 traces / 455 checks, 74 harness
tests, 23 plant patches, no proof escapes.

**Verdict: "A0 not released"**, on one material condition. Credited: A-R3 B2 (implementation
plants m2b, m4b) and S4 resolved; the transition table "substantially met"; no reachable duplicate
issuance, successful finalize before commit, or denial-generated signing effect; twin, laws, model
and driver to be retained. Astra would release A0 after **a short corrective revision of three
items**, and explicitly does not require another rewrite of H1–H12, the event-count equality,
provider proofs, the production signer, or schema v2 before A0:

1. **B1, the injection matrix's authentication columns** (`docs/SPEC-REVIEW.md`): `before_authenticate`
   must leave the nonce **usable** (only `after_nonce_invalidate` consumes it, then `badNonce` and a
   retry with the fresh nonce); and the delivery-loss cells for R3–R7 and R9 need matching
   witnesses (owner-read retries or a common read-preservation lemma).
2. **B2 and S1, specification synchronization** (`docs/PLAN.md` §R, §A.3 vocabulary): `415` as
   `malformed` problem+json with a fixed detail and a fresh nonce (PROFILE requires problem
   documents); `termsOfServiceAgreed` of either Boolean value; a concrete directory example; the
   superseded placeholder example removed; `CsrLogFull`, the preparation vocabulary and
   `issuer_not_after` in the state sketch; R4's visible list (the driver's diagnostic shows invalid
   orders too).
3. **M1–M3, records**: remaining current wording that presents approved requests as pending; the
   README's claims for the eleven-plant implementation campaign, H9's scope and signer isolation;
   obsolete helper descriptions.

Should-fix items (not release conditions): the launcher's ordered-sequence check now refuses
legitimate orphan orders (S6); cross-state signer association remains a production obligation
(S4); event accounting is bounds, not equality (S3).

**Disposition.** Per the orchestrator's instruction for this session, no further round was
started: these three items are the work that releases A0.

## A-R5: Astra 6.3 (high), narrow re-review of A-R4's release conditions and the orphan-order fix

**What was reviewed.** `rattle-cat@00efd36` against `rattle-http@565de72`, scoped to A-R4's three
release conditions and its S6. **The run:** `astra-cat-plan-r5`,
read-only, 18:19–18:21 UTC. The lead's rebuild at `4814782` (the code reviewed): build exit 0,
`acmecli` `4268b4d276adb7fc1ad4c7c5ba2cbb9ebd99e93c4d75b6c1fb07e51bfc6d3df0`, 34 traces / 497
checks, 82 harness tests, 23 plant patches, no proof escapes.

**Verdict: "A0 released with conditions."** Authentication obligations and read-loss coverage pass;
the specification synchronization and the claims pass with minor corrections; the orphan-order cases
pass with one gap. "Proceed with A0 subject to those three focused corrections." Applied, without a
further Astra round (the orchestrator's instruction):

| Condition | Applied |
|---|---|
| 1. Wording: R4 returns `OrderListR a` (F filters and paginates); `tbs_window cfg now`; "the five `badCSR`-producing `CsrError` kinds" | `0b5125c` |
| 2. Residual claims: signer association is exact operation and abstract TBS only, F keeps state and issuer association; `esum-step` raises the sum by at least one (exact correspondence Open); deferred replies name the op's order only if they name a resource | `0b5125c` |
| 3. Launcher: the orders with a policy decision equal the orders with a `finalize` transition; orphan records have zero counters and no certificate; regressions | `fda4642` (84 harness tests) |

**A0 is released** on that verdict, with these conditions applied at `fda4642`.

## F-R2: Astra 6.3 (high), plan review of `docs/PLAN-F.md` revision 1 (workstream F, Waves 3–4)

**What was reviewed.** `rattle-cat@3e72afb` against rattle-http `cd78255`, A's released revision 5,
and the providers. **The run:** `astra-cat-f-plan`, read-only.
**Verdict: "revise first."** "The decomposition is sensible … starting the signer, authentication
and evidence work independently is the right decision"; eight blocking findings: D2's server key
reuse (B1), bootstrap pinning (B2), the C trait's strength (B3), the signer simulation and DER store
relation (B4), the serial invariant including P1b (B5), raw entropy, nonce-less errors and refusal
isolation (B6), the dispatcher's binding to A's private state (B7), D2's proof exports (B8); six
should-fix and three minor. **Disposition:** `docs/PLAN-F.md` revision 2 (`3620ce2`), finding by
finding; change requests F-CR6..F-CR9 filed (rattle-http `3b37c09`). F-M1, F-M2 and F-M4 ran during
the review and answer B3, B4 (in part), B6 (in part) and S2. Not re-reviewed: revision 2 goes to the
F conformance review at F-M7.

## astra-final-2026-12-20: Astra 6.3 (high), final programme composition conformance review

**What was reviewed:** the composition at the phase-1 gate's pins (rattle-cat `d4e4335`).
**The run:** `astra-final-composition`, which is read-only.
**Verdict: "Does not conform."** The reviewer found the three gate runs to be credible integration
successes. The 17 findings concern how strong the claims are, the evidence contract, and departures
from the frozen profile. The orchestrator ruled on them in rattle-http's WORKSTREAMS.md (CR-9).

**Disposition:** `docs/HANDOFF.md`, "Final review dispositions", finding by finding, with the commits.

- **Fixed:** 3, 4, 5, 7 (the record), 9, 11–17.
- **Narrowed:** 1, 2 and 6 (the run invariant and the I-5/I-6 refinements are Open), and 8 (the send
  row).
- **Open (owner F):** the account-key association (10).

The gate was re-run after the round, at `080745a`: all three cases passed, and the outputs are
archived. Not re-reviewed.

## astra-final-rereview: Astra 6.3 (high), re-review of the CR-9 round

**What was reviewed:** the CR-9 round, at rattle-cat `8a3450f`. **The run:**
`astra-final-rereview`, which is read-only.

**Verdict: "Does not conform."** 8 of the 10 blockers are resolved, and the archived gate and all 28
claims are confirmed. Three items remain:

- C3, success-only observations;
- C6, narrowing;
- evidence versioning.

**Disposition (CR-10):** `docs/HANDOFF.md`, "Re-review dispositions".

- **C3:** (a) is proved against this dispatch's log entries, and (b) credits the signer from
  `Produced` only. (c), the HTTPS and socket items, is narrowed to observed by tested adapter code.
- **C6:** narrowed.
- **Evidence:** the schema is v3, and the profile revision is read from the profile.
- **Should-fix:** enroll's timeout sets `timed_out`. The failure side is `unknown` unless the engine
  reports it. The injected-loss `close_notify` behaviour is described for PROFILE.

The gate passed again at `546f6d6`; its archive is `2026-12-21T000036Z`.

## astra-final-check: Astra 6.3 (high), check of the CR-10 round

**What was reviewed:** the CR-10 round, at rattle-cat `db9e3e3` with rattle-http `73887f8`. **The
run:** `astra-final-check`, read-only.

**Verdict: "Does not conform."** The substance of C3, C6 and versioning was confirmed; three
consistency items remained: the shared documents still called every success observation proved,
R-POLICY was missing from this repository's deny claims, and the schema fixed the profile revision
at 6.

**Disposition (CR-11):** R-POLICY added to T5-deny and I-D in the claims table, the claims matrix,
`ca`'s emitted claims and the schema; the `quiet` claim narrowed to the paths it is proved for;
schema v3 amended before first release with a bounded profile revision checked exactly against the
PROFILE that the run read. The authoritative gate then ran at the published pins (`c8eff20`,
archive `2026-12-21T002929Z`) and was reproduced from a fresh GitHub clone.
