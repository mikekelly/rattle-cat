# Claims

The full claims tables of rattle-cat: workstream A (the ACME model, `acme/`), workstream F (the
integration, `app/`), and the claims the `ca` driver emits in integration evidence. The
[README](../README.md) summarises them; this file is the record. Paths are relative to the
repository root. `THEOREM.md`, `ACME.md`, `INTERFACES.md`, `PROFILE.md` and `CONVENTIONS.md` are
the frozen design documents in [rattle-http](https://github.com/mikekelly/rattle-http)'s `docs/`.

The status words are those of rattle-http's `CONVENTIONS.md`: **Proved**, **Proved, given** named
hypotheses, **Reviewed**, **Tested only** and **Open**.

**Status, 21 December 2026: phase 1 integration (A and F), after the final fix rounds CR-9 and
CR-10** and the consistency round CR-11 ([HANDOFF.md](HANDOFF.md)).

## Workstream A: the ACME model (Wave 1)

**Reproduce.** `bazel build //acme/twin:cat_acme_twin //acme/laws:cat_acme_laws //acme/model:cat_acme
//cli:acmecli` (exit 0), then
`python3 -I tests/acme_traces.py` and `python3 -I tests/mutations.py --check`. Compiler SHA-256
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` (Rattle
`3237c1496bb7566637d2bacf51c67d8c984d4e56`). **Last lead-reproduced result** at rattle-cat `4814782`:
build exit 0, `acmecli` SHA-256 `4268b4d276adb7fc1ad4c7c5ba2cbb9ebd99e93c4d75b6c1fb07e51bfc6d3df0`,
34 traces and 497 checks, 82 harness tests, 23 plant patches matching once (twin 1–12;
implementation m1–m9, m2b, m4b), no proof escapes. The driver `bazel-bin/cli/acmecli` links the laws crate, so the
laws are in its verdict's closure. The traces use fixture keys and an explicit fixture clock; no
entropy is involved.

| Claim | Status | Where |
|---|---|---|
| The twin is the transition table of `docs/PLAN.md` §A.4, from RFC 8555 and ACME.md | **Reviewed** (worker T, `docs/SPEC-REVIEW.md` §A; Astra A-R1/A-R2 on revisions 1–2) | `acme/twin/specs/*.antt` |
| Known-answer traces of the twin (success, deny, lost reply, overlapping finalize, uncertain, expiry, every injection point applicable to A, refusals, overflow) | **Proved** (kernel evaluation) | `acme/twin/specs/Kats.antt`, `OpKats.antt`, `acme/laws/specs/Traces.antt` |
| H1: per op and per order, `commits ≤ signatures ≤ sign_successes ≤ sign_actions ≤ sign_effects_emitted ≤ 1`, `acks ≤ sign_actions`; two ops never share an order | **Proved**, with `sign_actions` counted from the signer's `Invoked` records, as INTERFACES I4 now defines it (A-CR1, approved in CR-1, rattle-http `6b82fbb`); `acks` are I4's `executed_acks` | `Laws.antt` `H1`, `H1-order`, `op-unique` |
| H2: unique `(issuer, serial)` across bootstrap and ACME; every emitted `Sign t` comes from the accepted configured approval of `t.op`, with the reservation built from its stored request, the allocated serial and that step's window, `emitted` 0 → 1 and exactly that token appended; tokens once | **Proved** | `H2-unique`, `H2-sign-fresh`, `H2-reservation`, `H2-emission`, `H2-tokens` |
| H3: stale, duplicate and reordered timed inputs leave the state **after expiry** unchanged (signer inputs: unchanged), both directions; disabled signer inputs and unbound records are no-ops | **Proved** | `Steps.antt`, `Rev3.disabled-run`/`-drop`, `Rev3.unbound-*` |
| H4: `Uncertain` never re-signs; exactly one matching ok record; resolved only by that `FoundSignature`; `NotSigned` never accepted after execution | **Proved** | `H4-*`, `resolve-step` |
| H5: a `valid` order (and a successful finalize reply) implies one commit of `Cert(reservation.tbs, sig)` with its exact ok record | **Proved** | `H5`, `H5-exact`, `H5-reply` |
| H6: committed facts immutable, counters monotone, `valid` stays `valid` | **Proved** | `H6`, `H6-monotone` |
| H7: an actual `Sign` effect comes from the accepted configured approval, and the input sequence holds the accepted finalize that created its op (owner, `ready`, payload DER, names, key, authorizations) | **Proved** | `H7-from-sign`, `H7-history`, `H7` |
| H8: under `DenyAll` no step ever emits a `Sign` effect and no op's counter moves; invalid-by-denial ⇔ an accepted `Deny` | **Proved** | `H8-no-sign`, `H8-no-sign-effect`, `H8-denial*`, `H8-deny-history` |
| H9: ownership is checked before any status; a reply that names a resource, or carries a status-bearing error about an existing resource, goes only to its owner (non-owners get `403 unauthorized`, unknown ids `404`); newAccount replies go by key; every deferred finalize reply (200, 403, 500) belongs to the op whose order is owned by the account whose accepted finalize created it, and, if it names a resource, names only that order | **Proved** | `Steps.H9-owner-only`, `Steps.H9-before-status`, `Accept.H9-errors`, `Accept.H9-new-account`, `H9-deferred-all` |
| H10: finalize by the owner on a non-ready order, and `badCSR`, leave the state **after expiry** unchanged, with no effect | **Proved** | `H10-not-ready`, `H10-bad-csr` |
| H11: staged key sets | **Proved** | `H11`, `H11-append-only` |
| H12: for every configuration, nothing names `cfg.reserved` and orders name exactly `[cfg.allowed]`; for the closed phase-1 configuration, the literal `example.test` and never `cat.test` | **Proved** (parameterized: `H12`, `Accept.H12-refused`; production: `H12-production`) | `Laws.antt`, `Accept.antt` |
| RETRY (A's side of `badNonce` retry) | **Proved** for timed A inputs | `Retry.antt` |
| `badNonce` retry composition (refusal isolation, single-use nonces, the same logical request) | **Open** (F's `authenticate` and `NonceStore`, Waves 3–4) | PLAN.md §A.5 |
| The Rattle `transition` equals the twin's `step` on every representable timed A input; the stand-in signer (`acme/model/src/standin.rt`) equals `step` on `SignerIn` for its exact token (operation and TBS); `SignAuthorization` is linear | **Proved** | `acme/model/src/acme.rt`, `op.rt`, `lib.rt` |
| The driver runs the acceptance traces through the proved transition and reproduces the twin's known answers | **Tested only** | `tests/acme_traces.py` on `bazel-bin/cli/acmecli` |
| Planted bugs: 12 in the twin (incl. a real denial `Sign` effect, effect-only, and the actual reserved name) and **eleven** in the implementation (m1–m9, m2b a reachable cross-operation completion, m4b a deny returning a real `Sign`; m2 and m4 kept as arbitrary-state and accounting-only plants) | **Tested only** (each refused by a named proof goal; none caught by neither; plant 9 is refused by the laws only, not by the twin's known answers) | `tests/mutations.py`, `docs/PROOFS.md` §A.2–A.3 |
| Signer simulation, issuer binding, verified-input provenance, configured policy, production configuration (PLAN.md §A.10) | **Open** (F) | PLAN.md §A.10 |
| Signer isolation and authorization association **across states**: the stand-in is never linked into `ca`, and an authorization can only be consumed against the state that issued it (the twin's exact-token guard binds op and TBS, not a run or state identity) | **Open** (F's production signer and its single owning dispatcher; Astra A-R3 S2, A-R4 S4) | PLAN.md §A.10 (signer simulation, items 1 and 6) |
| Exact event accounting: the number of `Sign` events in a run equals the sum of the `emitted` counters (proved: per op at most one, globally at most the number of ops, and each emitting step raises the sum by at least one) | **Open** (only the bounds are proved; Astra A-R4 S3) | `Laws.antt` `H1-sign-events`, `Sums.antt` |
| Wire rendering of §R and the exact T5-lost recovery at the HTTP level | Rendering **Tested only** (`app/wire`); the client's prefix safety and exact recovery once `Recovered` are **Proved** (F's client row) | PLAN.md §R, `app/client` |

**Crypto boundaries.** A's model has none of its own: `VerifiedCsr`, `JwsVerified` and the signer's
production record are A-local abstractions. Their O1/O2/O3 discharge (I1's wrappers, H-WRAP-VERIFY,
H-WRAP-SIGN, H-WRAP-KEYGEN, H-TAKEONCE, H-MLDSA-*) is claimed where F binds them (Waves 3–4), never here.

**What is not claimed.** Nothing about bytes on the wire, JWS, nonces, CSR or certificate encoding,
or signing (F's, below); no uniqueness across restarts;
no progress. A-CR1 and B-CR1–B-CR8, which the twin follows, were approved in CR-1, and A-CR2 (D-A6:
valid authorizations and processing or valid orders do not expire) and A-CR3 (the orders list) in CR-2.

## Workstream F: CAT integration (Waves 3–4)

Status after the final review's fix round (CR-9). Plan: `docs/PLAN-F.md` revision 2. Statuses exactly
CONVENTIONS.md's; "given C's instance" until F-M5's adapter is linked by a proved driver.

| Claim | Status | Where |
|---|---|---|
| `NonceStore`: a nonce is `Consumed` at most once unless re-issued; bounds; issue never re-issues a recorded value | **Proved** (freshness beyond the record: A-ENT) | `app/nonce` |
| `authenticate`: ACME.md rows 1–5, the nonce invalidated on receipt, `Ok` carries an ok Jws entry appended during this call in this dispatch's log, AUTH-BEFORE/AUTH-AFTER | **Proved, given C's instance** (rows 6–11's order from C's contract at F-M5) | `app/auth`, `app/jose_api` |
| F's adapter over C (`cat_jose_c`): C's `verify_jws`, `protected_nonce`, `sign_jws` (rattle-jose `fa628ed`; `jws/src` unchanged at the pin `aa11b0d`) imply every clause of F's `Jose` trait, failures and log framing included; `sign_jws` also re-reads the body with C's `check` (fail closed) | **Proved** (the `kid`→account-index mapping of `KeyLookup`: Tested only) | `app/jose_c` |
| SHA-256 fingerprints | **Proved, given H-SHA256** for one-shot `sha2::sha256` with length ≤ 2^61 − 1 (rattle-sha2-sha256 `cd39a31`; `sha2/src` unchanged at the pin `917a2f2`) | `app/wire` |
| Signer: a fresh one-call log per execution; `Produced sig` iff entry 0 is the ok production entry; the TBS relation; the root key only in bootstrap; serials agree at bootstrap | **Proved** (I-R confinement by encapsulation: Reviewed) | `app/signer` |
| Dispatcher, exactly as proved: (a) a `Response(_, Refused _)` result leaves the core and the transition counter unchanged; (b) every returned non-directory response has exactly one `Replay-Nonce` field (the field count, not the value's relation to the issued nonce); (c) the `Csr` passed to `transition` carries B's ok CsrSelf entry in this dispatch's fresh log and its DER equals the authenticated payload's; (e) B's intermediate serial counter equals A's after every step, P1b included; (f) the DER store relation and `cert_der`'s lookup relation (the committed record's `encode_cert(prepared.tbs, 87, sig)`); rendering the response is Tested only; (h) A's step ran at the time a `Clock::now` call returned (`stepped`; no sample count: `Clock::now` has no call-history contract); (i) the success observations the driver credits (`Ca::crossed`, CR-9 #3 and CR-10): exactly these results cross nothing (`quiet`, `quiet_fault`): `Response(_, Refused _)` (an `authenticate` refusal answered with its fresh nonce), `Response(_, Directory)`, `Response(_, NewNonce)` and `Faulted` (an injected drop); `quiet` says nothing of `Early`, `Dropped` (including an `authenticate` refusal whose nonce draw failed) or `Undelivered`; `authenticated` implies that this dispatch's fresh log (its id the dispatch's first draw) holds C's ok Jws verify entry for this request's signing input and signature; `csr_verified` implies that it holds B's ok CsrSelf verify entry (not tied to the payload's DER here: (c) does that for the CSR A receives); `leaves` is the number of ok production records appended, which arise only from a `Produced` execution (the twin's `run_record`), and is the only source of `ca:signer` and `ca:issue_leaf` | **Proved** | `app/dispatch`, `docs/PROOFS.md` §F.1 (CR-10) |
| The account-key association for T5 (3): that the account key of O_P, under which the finalize verified, is the key P generated | **Open** (owner F; final composition review finding 10) | THEOREM.md I-9 |
| Dispatcher run invariant: authentication outcome (incl. `Dropped` after a failed nonce draw), the trace of transition calls, clock samples, preservation of the launch-selected policy across `bootstrap`/`step_plain`/`resolve`/`dispatch` (THEOREM's R-POLICY, a premise of I-D and T5-deny), the issued-nonce relation, response construction; a postcondition tying a successful certificate response to the authenticated owner, the requested certificate id and the exact chain; the history refinement from the authenticated finalize through the stored CSR and the signer execution to the commit | **Open** (not required for phase 1; Astra final review findings 1 and 6) | `app/dispatch` |
| Dispatcher (d) the configured policy is the only source of every stepped `PolicyResult` (a `requires` of `step`/`step_plain`, the only callers of `transition`), and H8 at the dispatcher (under `DenyAll` no step emits a `Sign`) | **Proved** (`a29e916`; plants f14, f14c, f14b refused by proof) | `app/dispatch`, `docs/PROOFS.md` §F.1 |
| Dispatcher (g) `acks = sign_actions` at every dispatch boundary | **Tested only** (every memrun trace) | `tests/memrun.py` |
| Client: at most one finalize — so no second finalize after a lost reply; **prefix safety**: after a lost finalize the requests are a prefix of the recovery sequence (HEAD newNonce, POST-as-GET of the order, POST-as-GET of its certificate), and a second lost reply stops the client; **exact recovery only on `Recovered`**; `Downloaded`/`Installed` guards; stop on denial; every CA connection pinned to the bootstrap leaf | **Proved**, the certificate URL included: once `Recovered`, the last request went to the certificate URL of a valid order in a reply the client acted on in that run (`t5-recovered`, `2d5b1c8`) | `app/client` |
| HTTPS adapter: the read direction (E's state is the twin's `feed`/`feed_mixed` of the admitted stream); the write direction (offers are E's output prefix, acknowledged only after TLS consumed them); E is fed only with a `HandshakeFacts` (type-level); the `ClientTls` fold of D2's client steps: the client role and the log identity recorded at `new` (invariant `ClientOwner`), `Client::new`'s configuration and log ensures and each step's `extends`, with `client-history`, `client-at-most-once` and `client-no-early-appdata`; `ClientTls::send` carries `ClientRead::send`'s equation plus `extends` only (D2 exports no accepted-byte equation, F-CR9) | **Proved**, as stated in `app/https/specs/`; the connection ordering (`conn.rs`) **Tested only**; all TLS AppData is counted apart from the bytes admitted to E (Tested) | `app/https` |
| Stage 3 in memory (E + A + B + C + signer + dispatcher + client) | **Tested only**: with C's instance 23 scenarios / 523 checks (incl. C-CR4 cases and CR-9's crossed-item, refusal and trail-overflow scenarios); `memrun` `7ad6d037…` built at CR-10's gate revisions `546f6d6` and `db9e3e3` | `tests/memrun.py` |
| The exit gate (three fresh integration runs) | **Tested only** (the launcher's result, archived with evidence, manifest and build log) | `docs/HANDOFF.md` |

### Claims emitted in integration evidence (`ca`'s `claims` record)

The `ca` driver emits exactly these records (schema v3 `claims`), the same in every scenario; the
launcher validates **every** emitted claim against `acceptance/claims-matrix.json`, which equals this
table, and refuses `open` in command evidence. Each status is the weakest link of the implication's
chain in THEOREM.md, never stronger than the rows above, A's table or the providers' tables.
**R-TLS-HIST** (the concrete TLS history: this connection's transcript, keys and validation time)
and **R-APP** (the association of authenticated application bytes with requests and responses) are
the named implementation refinements of THEOREM.md's ledger (CR-9) that the paper steps assume; **R-POLICY** (the launch-selected policy preserved across the run; CR-10, owner F) also conditions T5-deny and I-D. Hypothesis lists are THEOREM.md's "Rests on" column (at rattle-http `73887f8`) restricted to ledger names; T5's are its stated premises.

| Id | Status | Review | Hypotheses | Weakest link |
|---|---|---|---|---|
| T5, T5-lost | reviewed | `astra-final-2026-12-20` | R-TLS-HIST, R-APP, A-ENT, A-CLK, A-RES, A-KEY, A-BOOT, A-RUN, H-WRAP-VERIFY, H-WRAP-SIGN, H-WRAP-KEYGEN, H-TAKEONCE, H-MLDSA-VERIFY, H-MLDSA-SIGN, H-MLDSA-KEYGEN, H-MLKEM, C-EUF-CMA-MLDSA65, C-EUF-CMA-MLDSA87, C-IND-CCA-MLKEM768, C-AEAD-AESGCM, C-PRF-HMAC-SHA384, C-CR-SHA2, C-TLS13-HANDSHAKE | the composition is a reviewed paper argument conditional on R-TLS-HIST and R-APP, over implications several of which are tested only |
| T5-deny | reviewed | `astra-final-2026-12-20` | R-TLS-HIST, R-APP, R-POLICY, A-ENT, A-CLK, A-RES, A-KEY, A-BOOT, A-RUN, H-WRAP-VERIFY, H-WRAP-SIGN, H-WRAP-KEYGEN, H-TAKEONCE, H-MLDSA-VERIFY, H-MLDSA-SIGN, H-MLDSA-KEYGEN, H-MLKEM, C-EUF-CMA-MLDSA65, C-EUF-CMA-MLDSA87, C-IND-CCA-MLKEM768, C-AEAD-AESGCM, C-PRF-HMAC-SHA384, C-CR-SHA2, C-TLS13-HANDSHAKE | the composition is a reviewed paper argument conditional on R-TLS-HIST, R-APP and R-POLICY (the launch-selected policy preserved across the run: the dispatcher proves (d) per step, not its preservation), over implications several of which are tested only |
| I-1 | tested_only | — | A-BOOT, H-WRAP-VERIFY, R-TLS-HIST | D2's client history is proved over abstract runs and F's fold is proved; the transcript/keys link (R-TLS-HIST), the connection ordering and part of F-CR9 are not |
| I-2 | tested_only | — | R-APP | E's theorems and F's adapter relations are proved; the AppData accounting and request association (R-APP) are not |
| I-3 | proved_given | — | H-WRAP-VERIFY | B's `validate_server` with exact log framing |
| I-4 | tested_only | — | A-BOOT, R-TLS-HIST, R-APP | F's client states are proved; the association of replies with requests over the transport (R-APP) is tested |
| I-5 | tested_only | — | — | A's H6/H9 and the dispatcher's DER-store relation are proved; no dispatcher postcondition ties a successful certificate response to the authenticated owner, the requested id and the exact chain (Open) |
| I-6 | tested_only | — | H-WRAP-SIGN | A's H1/H2/H5/H7/H11, the signer relation and the dispatcher's (c), (e), (f) are proved; the history refinement from the authenticated finalize to the commit is Open |
| I-7 | tested_only | — | H-WRAP-VERIFY | `authenticate`'s success clauses and C's adapter are proved; F's `Jose` trait exports no exact refusal classification (C's exact refusal equations are not propagated), the refusal mapping has no functional contract, the route and account-table construction (`KeyLookup`) are outside the proved relation, and the authenticated request keeps only URL equality when it reaches A |
| I-8, I-L | reviewed | `astra-final-2026-12-20` | A-BOOT, H-WRAP-VERIFY, H-MLDSA-VERIFY, C-EUF-CMA-MLDSA65, C-TLS13-HANDSHAKE, C-AEAD-AESGCM, A-KEY, R-TLS-HIST, R-APP | paper steps conditional on R-TLS-HIST and R-APP, over A's H8/H5/H6, the dispatcher's (d)/H8 and the client's prefix and denial clauses |
| I-D | reviewed | `astra-final-2026-12-20` | A-BOOT, H-WRAP-VERIFY, H-MLDSA-VERIFY, C-EUF-CMA-MLDSA65, C-TLS13-HANDSHAKE, C-AEAD-AESGCM, A-KEY, R-TLS-HIST, R-APP, R-POLICY | paper step conditional on R-TLS-HIST, R-APP and R-POLICY, over A's H8/H5/H6, the dispatcher's (d)/H8 per step and the client's denial clauses; that every step's policy is the one `ca` selected at launch (R-POLICY) is not proved |
| I-9 | reviewed | `astra-final-2026-12-20` | H-WRAP-VERIFY, H-WRAP-SIGN, H-MLDSA-VERIFY, C-EUF-CMA-MLDSA65, A-KEY, R-TLS-HIST | paper step: K signs CSRs and CertificateVerify inputs only (key typing), which are distinguishable messages; which connection's transcript the input binds is R-TLS-HIST (through I-1) |
| I-R | reviewed | `astra-final-2026-12-20` | H-WRAP-SIGN, H-WRAP-VERIFY, H-MLDSA-VERIFY, C-EUF-CMA-MLDSA87, A-KEY | the root is used by the two bootstrap calls only (by encapsulation) |
| H1–H12 | proved | — | — | A's laws, linked by `acmecli` |
| RETRY | tested_only | — | — | A's `Retry.RETRY` and F's AUTH-AFTER lemmas are proved; the composition over two signed requests is tested |

## Related records

- Proofs and planted bugs: [PROOFS.md](PROOFS.md).
- Reviews and their dispositions: [REVIEWS.md](REVIEWS.md) and [HANDOFF.md](HANDOFF.md).
- The open proof obligations, in order: [HANDOFF.md](HANDOFF.md#first-open-proof-obligations).
- The theorem, its implications and the assumption ledger (R-TLS-HIST, R-APP, R-POLICY and the
  hypotheses named above):
  [THEOREM.md](https://github.com/mikekelly/rattle-http/blob/main/docs/THEOREM.md).
