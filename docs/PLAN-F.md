# Plan for F, Waves 3–4: CAT integration and evidence

Lead: the A/F deliverable lead. Slice **16-23** (through `slice-lock`). Written 20 December 2026,
revision 1, for Astra's plan review. Time box for this session: 02:30 UTC, 21 December.
Frozen inputs: rattle-http `docs/` at the current head (revision 3 with W0-D2-1 and CR-1..CR-4),
WORKSTREAMS.md's F brief ("Waves 3–4 scope", "Phase-1 exit gate", "F obligations before the
integration gate can count"), THEOREM.md (T5, T5-deny, T5-lost, I-1..I-9, I-R, I-D, I-L), I5, and
A's released table (`docs/PLAN.md` revision 5, the twin normative). Where this plan and a frozen
document differ, the frozen document wins and the difference is a change request.

## 0. Milestones, in the order they can start

| # | Milestone | Needs | Exit evidence |
|---|---|---|---|
| F-M0 | This plan, reviewed by Astra | — | review recorded in `docs/REVIEWS.md` |
| F-M1 | **Bootstrap and the signer** (`cat_signer`): root, intermediate and `cat.test` leaf through B; the signer owning `RootKey`/`IntermediateKey` by move; the production signer step refining the twin's `SignerRun`/`SignerDrop` | B (`d582498`), A, shared (`fbe939b`) | proved build; `openssl verify` of the bootstrap chain (OpenSSL 3.5.5) |
| F-M2 | **`NonceStore` and `authenticate`**, proved against the *frozen* C interface (§2.2), with "no protected action after refusal" | A, shared | proved build; mandatory F nonce plants caught |
| F-M3 | **Dispatcher, rendering and stage 3 in memory**: E's server and client engines exchange bytes in memory; requests go through `authenticate`, A's `transition` (whole twin `step`), B's `verify_csr`/`prepare_leaf`, the signer; replies rendered per PLAN §R | E (`1216dc8`), F-M1, F-M2; until C lands, a test JOSE instance behind the frozen interface | `success`, `deny`, `lost_reply` traces end to end in memory, with A's counters; refusals (wrong account, repeated request, mismatched CSR names, wrong issuer) |
| F-M4 | **Evidence schema v2** and the harness obligations B5, B6, S4, S5 (through the change procedure) | — | v2 schema, validator, cases; regression tests; v1 refuses v2 |
| F-M5 | **C integrated**: `verify_jws`/`decode`/`sign_jws`, base64url, strict PEM, SHA-256 fingerprints | C (box 00:30) | the stage-3 run with real JWS; fingerprints in observations |
| F-M6 | **Stage 5 over D2's TLS**: the HTTPS adapter, sockets on 127.0.0.1, the `ca` and `enroll` drivers, the health client, fault injection, the launcher run | D2 (box 00:30), F-M1..F-M5 | `run.py --provider command --require-integration` passes `success`, `deny`, `lost_reply` |

F-M1, F-M2 and F-M4 start at once (independent). F-M3 starts when F-M1/F-M2 have frozen their
signatures. The HTTPS adapter (part of F-M6) is written against rattle-tls's current engine
(`bce83b1`, D-note spellings) in parallel, and re-pinned when D2 lands. **Realistic outcome by
02:30:** F-M0–F-M4 done, F-M5 done if C lands by about 00:30, F-M6 started; the exit gate is
reported as reached or with its first missing item.

## 1. Module and crates (rattle-cat, Bazel module `rattle_cat`)

**Dependencies.** `local_path_override` for `rattle_http_shared` (`../rattle-http/shared`),
`rattle_pki`, `rattle_http1`, and later `rattle_jose`, the `rattle-sha2` `sha256` worktree and
`rattle_tls`; the root restates every transitive `git_override` of the pin set (CONVENTIONS.md
"Bazel modules"). Each sibling is built **at a commit** with a clean tree; the build manifest (B4)
binds each sibling's revision. The shared crate is consumed as published (CR-3): F announces any
change to `shared/` first.

| Package | Crate | Contents | Status target |
|---|---|---|---|
| `app/nonce` | `cat_nonce` | `NonceStore` | Proved |
| `app/jose_api` | `cat_jose_api` | the frozen C interface as a trait with contracts (§2.2); C's crate implements it at F-M5 | Proved (as a contract) |
| `app/auth` | `cat_auth` | `authenticate` (ACME.md request errors 1–12), generic over the trait | Proved |
| `app/wire` | `cat_wire` | routes, typed payload decode (via C's bounded JSON at F-M5), rendering per PLAN §R (JSON writer, problems, headers) | Proved where it renders A's facts (§2.5); Tested for byte format |
| `app/signer` | `cat_signer` | bootstrap; the production signer | Proved |
| `app/dispatch` | `cat_dispatch` | the dispatcher: one logical response per dispatch, one finalization path for `Replay-Nonce`, the within-dispatch finalize and challenge sequences, the injection points | Proved |
| `app/client` | `cat_client` | the ACME client of `enroll` (newNonce, newAccount, newOrder, challenge, polls, finalize, download, the recovery sequence) | Proved (request sequencing, I-4's P-side) |
| `app/https` | `cat_https` | the HTTPS adapter (D2 ↔ E, both directions) and the health client | Proved (I3 adapter equations); socket I/O A-TRANS |
| `app/ca`, `app/enroll` | binaries `ca`, `enroll` | the drivers of the launcher protocol (README "Driver protocol") and their observation emitters | verdict targets |
| `app/memrun` | binary `memrun` | stage 3: both processes' logic in one executable, bytes passed in memory | verdict target, Tested |

## 2. Contracts and relations

### 2.1 `NonceStore` (`cat_nonce`)

- `issue(&mut self, e) -> Option<Nonce>`: 16 bytes from the shared crate's `Entropy` (`OsEntropy`
  live, `FixtureEntropy` in fixtures). A drawn value already outstanding or in the recent-invalidated
  record is refused and redrawn a bounded number of times, then `None` (fail closed: the dispatcher
  answers `500` without a nonce only if issue fails, recorded). At most 1,024 outstanding, oldest
  evicted; the recent-invalidated record holds 4,096.
- `consume(&mut self, n) -> Consumed | Unknown`: **proved**: `Consumed` iff `n` was outstanding;
  afterwards `n` is not outstanding and is in the invalidated record; no sequence of `consume` calls
  returns `Consumed` twice for one value unless `issue` returned it again in between (and `issue`
  never returns a value in the record). Freshness beyond the record is the probabilistic premise
  under A-ENT (ACME.md).
- The model is a pair of lists; the invariant (outstanding ∩ invalidated = ∅, bounds) is a ghost
  field.

### 2.2 The C interface before C lands (`cat_jose_api`)

C's frozen contract (INTERFACES.md "C's result") is stated as a trait `Jose` with ghost members
and clauses: `decode_protected(body) -> Option<ProtectedHeader>` (the bounded parse that yields the
nonce, ACME.md row 4) and `verify_jws(log, body, expected_url, keys) -> Result<JwsVerified,
JwsError>` with exactly the frozen `ensures` (decoded header and payload, `url ≡ expected_url`,
`alg ≡ ML-DSA-65`, an ok `(Verify, Jws, key_of header, signing_input body, sig body)` entry at
`j.entry`), and `sign_jws` for the client. F's crates are proved **for every** implementation of the
trait. At F-M5, C's crate provides the instance; the refinement obligation is that C's `verify_jws`
contract implies the trait's clauses (by construction, the trait copies the frozen text). Until then
a **test instance** (`cat_jose_fixture`, never linked into `ca` or `enroll`, Tested only) is used by
`memrun`; it signs and verifies through the shared crate's `sign_jws`/`verify_jws` wrappers over a
simplified envelope, so the I1 log entries are genuine.

### 2.3 `authenticate` (`cat_auth`)

`authenticate(http: &Request, route: Route, store: &mut NonceStore, log: &mut CryptoLog, keys: &impl
KeyLookup, j: &impl Jose) -> Result<AuthenticatedRequest, Refusal>`, in ACME.md's error order
(rows 1–12; row 13 is A's). **Proved:**

- **Nonce on receipt.** If `decode_protected` returns a header, `consume(header.nonce)` has been
  called before any later check (RFC 8555 §6.5); a refused request with a parseable header leaves
  its nonce invalidated. A missing, unknown or used nonce gives `badNonce`.
- **Ok means authenticated.** `Ok r` implies the ghost `bound` of I4: `r.url ≡ advertised URL of
  the route`, `r.payload ≡ decode op jws.payload`, `r.principal` resolved from `kid`/`jwk`, and an ok
  Jws entry for exactly that key, signing input and signature in **this dispatch's log, appended
  during this call** (index ≥ the length at the call's start) — the I1 consumer pattern that the
  demonstrator's `accept_next` proves.
- **Refusal is total and inert.** Every `Err` carries the row's problem; the lifecycle state is not
  an argument, so a refusal cannot change it (A-state immutability is by signature).
- **AUTH-BEFORE and AUTH-AFTER** (A's SPEC-REVIEW §A.5) are proved at this level: a request dropped
  before `authenticate` leaves the store unchanged; one dropped after `consume` leaves the lifecycle
  unchanged and its old nonce `Unknown`, so the retry gets `badNonce` with a fresh nonce, then
  succeeds with it (the composition with A's `RETRY`).

### 2.4 The dispatcher (`cat_dispatch`)

`dispatch(ca: &mut Ca, req: &Request, now: u64) -> Response` where `Ca` owns the NonceStore, A's
`State`, the `Config` (the closed phase-1 configuration), the signer, the issuer context and the
run's injection setting. **Proved:**

- **No protected action after refusal:** if `authenticate` refuses, `ca.acme.new ≡ ca.acme.old` and
  the signer is untouched (mandatory F plant: a refused request reaching `transition`).
- **One finalization path:** every response, success or error, gets exactly one fresh
  `Replay-Nonce` from one code path (`finish`), except `GET /directory` (ACME.md "Nonces").
- **Transition only on authenticated input,** with the `AuthenticatedRequest`'s runtime fields
  mapped to the twin's request: principal, operation, payload; for finalize, B's
  `verify_csr(log, der, order_name, prohibited)` result, with `prohibited = known_keys(state)`
  rendered as bytes.
- **Verified-input provenance (A's open claim):** the `Csr` passed to `transition` is the runtime
  fields of an `Ok VerifiedCsr` whose ok `(Verify, CsrSelf, …)` entry is in this dispatch's log,
  appended during this dispatch; the request's ok Jws entry likewise.
- **Configured policy (A's open claim):** `PolicyResult` is produced only by `cfg.policy` applied
  to the stored request (one function), never from HTTP.
- **Within one dispatch** (ACME.md): `EvaluatePolicy` → policy → `PolicyResult`; on `Sign(auth)`:
  B's `prepare_leaf(csr, issuer, serial, now, profile)` with the reservation's serial → the signer
  (§2.5) → `SignExecuted` → `SignCompleted`; the finalize reply is the resolving row's. Challenge
  validation is the configured simulated policy (`AlwaysValid` for `success` and `lost_reply`,
  `AlwaysInvalid` for `challenge_validation`).
- **Injection points** (ACME.md table) are fault inputs between transitions, selected by the run's
  configuration: `before_authenticate`, `after_nonce_invalidate`, `before_reservation`,
  `after_reservation`, `after_signing`, `response_delivery`, `challenge_validation`.
- **Rendering** reads only the dispatch-end state and the reply reference (PLAN §R); certificate
  bytes come only from A's store (I-5).

### 2.5 The signer (`cat_signer`), A's open signer-simulation claim

- `Signer { root: RootKey, inter: IntermediateKey, issuers: IssuerIds, … }`, created only by
  `bootstrap`, never `Clone`; the keys are moved in and never leave (I-5, I-R confinement: the only
  calls with `RootKey` are bootstrap's two `issue_by_root`).
- `bootstrap(ids, e, now, run) -> Option<(Signer, Bootstrap)>`: B's `prepare_root`,
  `prepare_intermediate`, `prepare_bootstrap_leaf`, `issue_by_root` ×2, `issue_by_intermediate` ×1;
  serials Root 1, 2 and Intermediate 1, as A's `bootstrap` state; the `cat.test` `TlsLeafKey` moved
  into the `Bootstrap` record for the server; keys pairwise distinct checked (H11 stage 1).
- `execute(&mut self, s: &mut acme::State, auth: SignAuthorization, prepared: PreparedCertificate,
  e) -> Outcome`: opens a **fresh** `CryptoLog` (`new_log`), draws `Rnd32` (on failure: the
  unexecuted path, A's `signer_drop`), calls B's `issue_by_intermediate` **once** with the
  intermediate key, then applies A's state update for `SignerRun(auth, Produced sig | Error)`.
  **Proved relation:** `Produced sig` exactly when the log's entry 0 is the ok `(Sign, CertIssue,
  intermediate public, prepared.tbs, sig)` entry, and `prepared.tbs` is B's encoding of
  `auth`'s abstract TBS (issuer context fixed by bootstrap; B's `encode_tbs` injectivity and leaf
  completeness are B's named obligations). A fresh one-call log is never `LogFull`.
- A's model currently exposes the state update only through the stand-in `standin.rt`; A refactors
  it into a production-usable `record_signer_run/drop` that F's signer calls, keeping the stand-in
  for `acmecli` only (an A-internal refactor, same contracts).
- **Cross-state association (A's open claim):** `Ca` owns exactly one `State` and one `Signer`;
  authorizations never leave the dispatcher; proved by construction (the token is linear and only
  `dispatch` holds it).
- **Serial agreement:** B's per-issuer serial counter and A's `next_serial` must agree; checked at
  run time before signing (mismatch → `SignerDrop`, fail closed), and proved equal from bootstrap if
  the counters' contracts allow.

### 2.6 The client (`cat_client`) and the health client

P's ACME client follows ACME.md "Client's next step", always uses the latest nonce, checks its CSR
key differs from its account key (§11.1), builds the CSR with B's `build_csr`, and after a lost
finalize reply issues **exactly** the recovery sequence (HEAD newNonce, POST-as-GET of the order
while `processing`, then of the certificate) and never another finalize (T5-lost, I-L). `Downloaded`,
`Installed` and `Recovered` are distinct states (THEOREM.md); the origin starts only from
`Installed(D)`, which requires `Downloaded(D, K, O_P)` (`check_enrolled` on the downloaded chain).
The health driver's predicate is I3's.

### 2.7 The HTTPS adapter (`cat_https`)

Both directions as I3 states, with E's adapter invariant (E's HANDOFF "next smallest useful claim":
the sequence of `input` calls equals the twin's `feed`), D2's spellings (D-note: `consumed` whole
records; step again at once after `HandshakeComplete`; `NetWrite(n)` / `NetWriteCompleted(k)`), E's
send predicates (`Connection: close`; one Date; `Allow` on 405; HEAD gets the GET representation),
`http1_fields::end_to_end` before reading application fields, and draining the request before
relying on delivery. Sockets bind `127.0.0.1` only.

## 3. Evidence, launcher and the carried obligations

| Obligation | Plan |
|---|---|
| **Schema v2 (S4, W0-D2-1, CR-2)** | `evidence/schema-v2.json` through the change procedure (proposed in WORKSTREAMS.md first): the 26 deviation identifiers (`maxItems` 32); the alert enumeration of rattle-tls PLAN-D2 §4 plus `no_alert_sent`; failed connections with deciding endpoint and refusal category; failure and closure observations apart from `HandshakeFacts`; the hypothesis registry (H-WRAP-*, H-TAKEONCE, H-MLDSA-*, I-R, …); scenario claim requirements with `open` only for fixtures; no transcript hash, secret or signature randomness. The v1 validator refuses v2 and v2 refuses v1. |
| **B5 observation attribution** | server-produced facts and client-observed delivery facts in separate records, correlated by connection, operation and resource; `enroll` reports both sides of the origin; fragment ownership per category |
| **B6 resource references** | every HTTP record carries the resource id it touched; the recovery poll and download are tied to the finalized order; "exactly one order" in `lost_reply` is relaxed to "the polled and downloaded order is the finalized one" |
| **S5 external checks** | `openssl version` = 3.5.5; `-CAfile` the run's root only; negotiated suite, group, signature schemes and ALPN checked explicitly; the external chain's DER fingerprints compared with the observations; the mixed-chain recipe checked in |
| **B4** | done (manifest, refusal before launch); the missing-manifest decision: **refuse** (no unattested trials under `--provider command`; trials only under a separate `--trial` flag that can never integrate) |
| **S6** | done (Wave 0) |

## 4. Proof targets, tests and planted bugs

- **Mandatory F plants** (CONVENTIONS.md), in a disposable worktree: a nonce consumable twice; a
  nonce left valid after a request that fails its signature; a refused request reaching
  `transition`; `Replay-Nonce` missing on an error; a `SignAuthorization` executed twice (by the
  linear type: a compiler error); a fixture run reported as integration (harness test); a
  `CryptoLog` entry forged outside the shared crate (done, I1). Plus the crypto-consumer plants for
  F's own decisions: `authenticate` accepting without its ok Jws entry, with an entry for another
  message, key or purpose, or from before the dispatch.
- **Tests:** stage 3 traces through `memrun` (Python, stdlib); the drivers through the launcher; the
  harness self-tests; OpenSSL checks of bootstrap and issued chains.
- **Claims table:** new rows in README "Workstream F", statuses exactly CONVENTIONS', each crypto row
  with O1/O2/O3.

## 5. Risks

| Risk | Mitigation |
|---|---|
| C and D2 land late (boxes 00:30) | F-M1–F-M4 need neither; the adapter is written against D2's current engine; the C trait lets F's proofs close before C |
| One output base for many crates, heavy first build (B, E, shared, ML-DSA proofs) | one main checkout; workers own disjoint packages; builds serialize through slice 16-23; plants only in one disposable worktree at a time (second base) |
| Editing under another worker's build | packages are owned; a dependency's owner commits before dependants rebuild; no edits to `acme/` by F workers except the A refactor of §2.5 |
| Serial counters of A and B diverging | runtime check before signing, fail closed; proof if B's counter contract allows |
| Socket I/O is outside every verdict | A-TRANS; the drivers' observation emitters are proved functions of checked results (I5 emitter contract) |

## 6. Delegation

Senior workers (Opus 5.5, high), reporting to the lead: **S1** signer and bootstrap (F-M1) and the
A-model refactor it needs; **S2** `NonceStore`, the C trait and `authenticate` (F-M2); **S3** the
dispatcher, rendering and `memrun` (F-M3, after S1/S2 freeze signatures); **S4** schema v2 and the
harness obligations (F-M4, Python only); **S5** the HTTPS adapter, client and drivers (F-M6). The
lead owns this plan, the claims, the change requests, integration of C and D2, and the reviews.

## Revision 2: Astra's plan review F-R2 ("revise first") and what changed

Review: `/home/ubuntu/code/rattle/logs/astra-cat-f-plan/` on `3e72afb`. F-M1, F-M2 and F-M4 had
started during the review (their scope is fixed by frozen documents); their results already answer
several findings and are cited. Where this table and §§0–6 differ, this table wins.

| F-R2 | Finding | Change (owner) |
|---|---|---|
| B1 | D2's `ServerConfig::new` consumes the `TlsLeafKey` and `Server::new` consumes the configuration, so a CA (and the origin) cannot serve a second connection | **F-CR7 to D2** (filed in WORKSTREAMS.md): `Server::new(cfg: &ServerConfig, log, e)` borrowing an immutable configuration (preferred), or `Server::retire(self) -> ServerConfig` on every terminal path; each connection still gets fresh entropy and a fresh log. Two-consecutive-connection tests (including a failed first one) are a prerequisite of F-M6. Until ruled, stage 5 is blocked at the second connection. |
| B2 | Bootstrap pinning on every CA connection, and the enrollment states, missing from the client contract | §2.6 now requires: (1) `ca` writes the exact `root.der` and `bootstrap-leaf.der` before `ca.ready`; (2) `enroll` builds the anchor with B's `anchor_from_root`, decodes the bootstrap leaf's key and keeps its exact DER; (3) **every** CA exchange checks the hostname, the run anchor and `check_enrolled(peer, bootstrap_der, bootstrap_public)` on that connection; (4) `Downloaded(D, K, O)` needs the 200 POST-as-GET from O's certificate URL, strict PEM (C), exactly two certificates, `validate_server` for `example.test`, and exact DER and key equality; (5) `Installed` keeps that chain and K's seed, and the fresh health connection checks them again. Negatives: another bootstrap leaf under the same root; a valid downloaded chain with the wrong key (worker S6, the client). |
| B3 | The C trait must carry C's stronger planned contract | **Done in F-M2** (`62544ce`): the trait has C's `ProtectedNonce` preliminary parse, nonce codec, `verify_jws` with the frozen `ok` plus `appended` (entry ≥ old length) and `kept` (prefix), and `sign_jws` with its log equation. Filed: **F-CR8** (INTERFACES "C's result": adopt `appended`/`kept`, refusal clauses for rows 6–11, `ProtectedNonce`, a route-dependent `KeyLookup` returning the account index — aligned with C-CR1/C-CR2). At F-M5, an F-owned adapter over C's crate proves each concrete operation implies the trait's, failures and log framing included. The fixture instance is used only by `memrun` (Tested); the production instance stays Open until C lands. |
| B4 | Complete signer simulation and the concrete DER store relation | **F-M1 done** (`b46fe3b`): one fresh log per execution, one `issue_by_intermediate`, `Produced sig` iff entry 0 is the ok production entry, A's record index `k ≡ length records` (the abstract `EntryId`), `Binding`/`LogFull` unreachable for a correctly bound preparation on a fresh log, the TBS relation `prepared_for` checked and proved. `Invoked` and the record are applied atomically right after the one call (single-threaded dispatcher: the interval is unobservable; §A.10 item 5). **Added (S3):** the dispatcher keeps B's issued DER per committed `CertId` with the invariant `der ≡ encode_cert(prepared.tbs, 87, sig)` and A's `Cert(tbs, sig)` related by `prepared_for`; certificate bytes are rendered from that map only (I-5); P4/P6, P4/P7, P4/P8, P9 (the production record kept) and `acks = sign_actions` at every dispatch boundary are dispatcher theorems. (Superseded by CR-9 item 5: `Invoked` is recorded before the one call; the stand-in moves to a test-only target that production `ca` cannot depend on, checked at build time. The earlier sentence here claimed a build-graph confinement that did not exist.) |
| B5 | Serial agreement must be an invariant, P1b included | The dispatcher's invariant (S3): B's intermediate counter value ≡ A's `next_serial Intermediate`; at P1 take exactly one `SerialAlloc` and prepare the reservation; at P1b take and consume it on the refused preparation; P1a, denial, loss and stale inputs allocate nothing; drop, failure, uncertainty and reconciliation never re-allocate. Bootstrap equality is proved (F-M1). |
| B6 | Raw entropy; nonce-less 500; refusal isolation | **Done in F-M2**: `NonceSource` (getrandom live, SHAKE-256 fixtures) — no change to `shared/`; the FIFO bounds, `consumed-once` and `stays-out` proved. **Changed:** failure to draw response entropy aborts the dispatch with no ACME response (`Dropped`), never a nonce-less reply. **Refusal isolation:** `Ca` counts `transition` calls at run time; the dispatcher proves "refused ⇒ the count and A's state unchanged". Challenge tokens (32 bytes) also come from `NonceSource`. |
| B7 | The dispatcher's binding to A's private state | **A production views and constructor (S3, A-owned code):** account lookup, `known_keys` as bytes, the intermediate DER, op/record projections, and `production_config(policy, issuer_not_after)` ≡ `phase1(policy, example.test, cat.test, not_after)` (the fixture's hard-coded `issuer_not_after` stays fixture-only). The dispatcher keeps each op's `VerifiedCsr` by move beside A's abstract `Csr`, opens a fresh log per dispatch, proves the JWS and CSR entries against that log, maps B's `CsrRefusal::LogFull` to `CsrLogFull`, and samples the clock once **per timed transition** through a `Clock` parameter. |
| B8 | D2's public API lacks the history-level postconditions I-1/I-2 need | **F-CR9 to D2** (checklist: observable step/history equations, facts projections, log identity, admitted `AppData`, accepted sends, credential provenance, failure categories, closure observations). Until delivered, I-1 is claimed only from what D2 exports (CR-6: ShOk, EeOk, ValOk, CertEnd, CvOk, DoneOk; SignOk, ClientFinOk, ConfigOk; the write epoch; no AppData before HandshakeComplete) and the rest is **Open**. The adapter's own loop invariant (both directions, E's `feed`/`feed_mixed`, re-stepping after `HandshakeComplete`, partial writes, acknowledging E output only after TLS accepts it, EOF/close/failure, bounded buffers) is F's and proved. |
| S1 | Wire appendix; denial with `AlwaysValid`; `--inject` | Wire appendix (`docs/WIRE.md`, S3): canonical bytes per route, routing with query, error mapping, headers, `User-Agent`, nonce encoding, challenge token and key authorization, pagination tests at 16/17/256. `deny` uses `AlwaysValid` so it reaches `DenyAll`. `--inject POINT` with the affected operation and the expected counter vector per ACME.md. |
| S2 | Schema v2 as an executable contract | **F-M4 done** (`2bef90f`, `1c3930e`): 26 deviations, B5 split, B6 references, S4 claims, 140 harness tests, mutation-checked. F-CR6 filed; it also replaces the exit gate's "schema v1" wording and I5's version reference. Remaining (S4 worker): I-R kept apart from hypotheses; the 1 MiB cap; proved emitters belong to the drivers (S5). |
| S3 | Manifest refusal; slice default | S4 worker: no `manifest_missing` exception and no default slice for command runs; `--trial` cut; regression tests that no child starts for a missing or malformed manifest, a mismatch, or a missing `RATTLE_SLICE`; the launcher targets reconciled with `app/ca`/`app/enroll`. |
| S4 | OpenSSL specifics | Mostly done (F-M4); the anchor fingerprint is SHA-256 of B's `TrustAnchor::spki()` (not `ValidatedPeer::anchor`, a SHA-384 id). |
| S5 | Client earlier; enroll's event loop | The transport-independent client is moved into F-M3 (worker S6): request sequence, single finalize, order association, recovery, denial terminal state and installation guards, proved; reused unchanged over HTTPS. `enroll` runs the origin and the health client in one cooperative event loop (non-blocking sockets, one poll loop). F-M5 repeats the three traces and the four original negatives with real C. |
| S6 | Plant matrix | Added: a substituted signature and another operation's log; plants at the CSR, signer, enrollment and health decisions; every plant recorded with its goal, diagnostic or test, baseline included. A's exact sign-event equality stays Open. |
| M1 | Slice and revisions | Slice 16-23 was assigned to F by the orchestrator for this phase (E's slice after E's handover). Frozen documents at `cd78255`; shared code at `fbe939b`; one disposable worktree at a time (programme-wide four-base limit). |
| M2 | Final milestones | **F-M7**: the fixed-revision F conformance review, dispositions, handoff (`docs/HANDOFF.md`), and the slice-locked gate command `../rattle-http/tools/slice-lock 16-23 -- python3 -I acceptance/run.py --provider command --require-integration`. |
| M3 | Terminology | Generic results over the C trait are "Proved, given C's instance" (Open until F-M5); the wire row refers to §2.4. |

**Workers from here:** S3 the dispatcher, A's production views, serial and DER invariants, the wire
appendix and `memrun` (F-M3); S6 the transport-independent client (F-M3); S5 the HTTPS adapter and
the drivers' skeleton and event loops (F-M6, against rattle-tls `acb9b6e`, pending F-CR7); S2 the
F-M2 plants (disposable worktree); S4 the launcher follow-ups.
