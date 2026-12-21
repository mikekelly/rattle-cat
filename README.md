# rattle-cat

CA Testing: the tracer bullet of the [rattle-http](../rattle-http) programme, written in
[Rattle](https://github.com/anthropics/rattle). The scenario has four steps:

1. An ephemeral private ACME CA for `cat.test` issues an ML-DSA certificate over a
   post-quantum TLS 1.3 profile.
2. A second HTTPS server, `example.test`, serves with that credential.
3. A fresh authenticated connection gets `GET /health`.
4. The run leaves evidence of which boundaries it actually crossed with checked code, and which
   it only observed through the tested HTTPS and socket adapter.

**Status, 21 December 2026: phase 1 integration (A and F), after the final fix rounds CR-9 and CR-10.**

- **A, the ACME model:** an AnTT twin of the lifecycle (`acme/twin`), its history laws H1–H12 and
  RETRY over every finite input sequence (`acme/laws`), and a Rattle `transition` proved equal to
  the twin's `step` (`acme/model`), driven by the proved driver `cli:acmecli`. A0 is released
  (Astra A-R5).
- **F, the integration:** the `ca` and `enroll` drivers, the dispatcher, authentication, the
  signer, the client and the HTTPS adapter (`app/`), evidence schema v3 and the launcher. The
  phase-1 gate (`acceptance/run.py --provider command --require-integration`) passed `success`,
  `deny` and `lost_reply` at the pins recorded in `docs/HANDOFF.md`; the final programme review
  (Astra, `astra-final-2026-12-20`) found the composition claims overstated; CR-9 narrowed them, and
  CR-10 (after Astra's re-review) proved the dispatcher's success observations, narrowed the HTTPS
  and socket items to observed by tested adapter code, and versioned the evidence as schema v3. The
  gate passed again after CR-10; `docs/HANDOFF.md` records the result.
- Plans: `docs/PLAN.md` (A) and `docs/PLAN-F.md` (F); reviews and dispositions in `docs/REVIEWS.md`.
- Not pushed.

The frozen design is in rattle-http's `docs/`. The theorem these cases test is
`docs/THEOREM.md`, and the observable ACME behaviour is in `docs/ACME.md`.

## Workstream A: the ACME model (Wave 1)

**Reproduce.** `../rattle-http/tools/slice-lock 8-15 -- bash -c 'bazel build //acme/twin:cat_acme_twin
//acme/laws:cat_acme_laws //acme/model:cat_acme //cli:acmecli 9>&-'` (exit 0), then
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

## Reproduce (publication)

The libraries come from GitHub by `git_override`, each pinned to a full commit in `MODULE.bazel`
(rattle-http's `shared/` as `rattle_http_shared`, rattle-pki, rattle-jose, rattle-tls,
rattle-http1, rattle-sha2). Building needs only one sibling checkout, the toolchain:
`../rattle/rattle`, Rattle at `3237c1496bb7566637d2bacf51c67d8c984d4e56` with its compiler built
(SHA-256 `f33002fb…47e0`). With it, `bazel build //app/ca:ca //app/enroll:enroll` fetches the pinned
libraries and reproduces the drivers; their SHA-256s are in `docs/HANDOFF.md`.

**Paths and wrappers.** Paths under `/home/ubuntu/code` in this repository's records name the
programme's build host and are not published. On that host every Bazel command goes through
`tools/b` (the build-host wrapper: rattle-http's `slice-lock` on slice 16-23, after checking the
compiler), and the Python steps that need the slice run under `../rattle-http/tools/slice-lock
16-23 -- …`, as "Commands" shows. Elsewhere, run `bazel` directly, and set `RATTLE_SLICE` to any
non-empty value for `acceptance/manifest.py` and `acceptance/run.py`, which refuse to run without
it.

**The gate's further inputs.** The launcher reads the profile's revision from
`../rattle-http/docs/PROFILE.md`, and only from a rattle-http checkout at exactly the commit pinned
for `rattle_http_shared`, with `docs/PROFILE.md` unmodified (`profile_not_at_the_pinned_commit`
otherwise). Its external checks need OpenSSL 3.5.5.

**On a fresh clone,** `bazel-bin/` does not exist until the first build, so the trusted-build
command below cannot yet redirect its log there. Build the two drivers once first (`tools/b build
//app/ca:ca //app/enroll:enroll`, or `bazel` directly elsewhere), then run the trusted build
as written; its second run reuses the cache and records a completed log. This was checked by
reproducing the gate from fresh GitHub clones on 21 December 2026 (three passes, the same
driver hashes as `docs/HANDOFF.md`).

## Commands

| Stage | Command (from this directory) | Expected result now | Remaining trust assumptions |
|---|---|---|---|
| Wave 0: trace shapes | `python3 -I acceptance/run.py` | `trace PASS; integration NOT SATISFIED` for `success`, `deny` and `lost_reply`. Two lines each: `required items crossed by checked code: 0/24`, `0/17` and `0/20` (the non-adapter items), and `required items observed by tested adapter code: 0/6`, `0/4` and `0/4` (`cases.ADAPTER_ITEMS`; CR-10 1(c)). Exit 0. | Everything: the fixtures are hand-specified traces with placeholder fingerprints |
| Wave 0: the integration gate on fixtures | `python3 -I acceptance/run.py --require-integration` | exit 1, because the provider is a fixture | — |
| Harness self-tests | `python3 -I tests/test_harness.py` | 172 tests OK (about 20 s; the S5 tests run OpenSSL against a local `openssl s_server` on 127.0.0.1). They include Astra's seven W0-R1 counterexamples and its W0-R2 examples (each with its schema-v3 counterpart), stand-in drivers run under the launcher that must never integrate, the build-manifest (B4) mismatches and the missing-manifest refusal, the exact lost-reply recovery under resource ids, the ordered transition sequences, orphan orders, response/delivery attribution (B5), connection records, claims (S4), and the OpenSSL checks against a live `openssl s_server` (S5). | The harness is test code, outside every theorem |
| Validate evidence | `python3 -I evidence/validate.py [--v1 \| --v3] FILE.json` | `valid (schema v3)`, or the first problem. Rejected values are never echoed. `--v3` (the launcher's path) refuses v1 evidence and `--v1` refuses v3. Schema v2 is retired and refused on every path (`--v2` exits 2); the archived CR-9 evidence was validated by the validator at rattle-cat `080745a`. | — |
| The mixed-chain recipe (S5) | `python3 -I acceptance/mixed_chain.py [--keep DIR]` | `mixed chain: pass`: OpenSSL 3.5.5 builds and verifies a chain of the profile's shape, and refuses another root and the wrong name | A-LAUNCH (OpenSSL is trusted test code) |
| Trusted build of the drivers, then their build manifest | `tools/b build //app/ca:ca //app/enroll:enroll > bazel-bin/cat-build.log 2>&1 && ../rattle-http/tools/slice-lock 16-23 -- python3 -I acceptance/manifest.py` (on the build host; see "Reproduce") | exit 0 and `manifest: wrote bazel-bin/cat-build-manifest.json`. Exit 1 lists why the build cannot be attested; exit 3 when a driver is not built. | A-LAUNCH: the manifest is as trustworthy as the build step that writes it |
| **Phase-1 gate** | `../rattle-http/tools/slice-lock 16-23 -- python3 -I acceptance/run.py --provider command --require-integration` | Three integration passes. Each prints `required items crossed by checked code: 24/24`, `17/17` and `20/20`, and `required items observed by tested adapter code: 6/6`, `4/4` and `4/4`: every required non-adapter item crossed by checked code and every required adapter item (`cases.ADAPTER_ITEMS`) observed by tested adapter code, never counted as checked (These six items' flags come from the tested Rust adapter (conn.rs, the net adapter, the driver), not from proved code with functional contracts tied to E's results (CR-10 ruling 1(c))). Each has every claim matching the claims matrix (none `open`), and every external check passed; the result is archived with the merged evidence, the manifest and the build log (`docs/HANDOFF.md`). Without slice-lock or a matching build manifest it refuses before launch, and no driver starts. Every invocation archives its result (below). | THEOREM.md's ledger: H-WRAP-*, H-TAKEONCE, H-MLDSA-*, H-MLKEM, A-ENT, A-CLK, A-TRANS, A-RES, A-KEY, A-BOOT, A-RUN, A-LAUNCH and Rattle's trusted base |

**Gate archive (Astra final #16).** Each `--provider command` invocation writes
`acceptance/archive/<started_utc>/` (ignored by git): every case's validated merged evidence
(`CASE.evidence.json`, or `CASE.evidence.INVALID.json`), the manifest the launcher checked, the
trusted build's log (`build_log` in `command.json`, `bazel-bin/cat-build.log`) and `report.json`.
`run.started_utc` is taken when the run starts, before any check or launch. When a driver exits non-zero (for instance `ca` aborting on a trail overflow, with no
fragment), the run fails and the problems quote the last line of its log
(`ROLE_log_last_line …`, printable ASCII, at most 160 characters). A build log without
Bazel's `INFO: Build completed successfully` line is `build_log_missing_or_incomplete`, and the
gate cannot pass.

**Mutation check of the harness (re-run for CR-9).** Each of `cases.py`'s checks was neutralised
alone (`f.require(True or …)`) in a scratch copy and the self-tests run with `-B`: none survives
(the `Guards` class holds a plant naming each check that the other tests cover only
redundantly). Targeted mutations of `run.py`, `validate.py` and `mixed_chain.py` are each
caught, except `-no-CApath -no-CAstore` alone, which is redundant by design with the launcher's
empty `SSL_CERT_FILE`/`SSL_CERT_DIR`.

Regenerate the fixtures with `python3 -I fixtures/make_fixtures.py`. The harness needs only
Python's standard library and, for the external checks, OpenSSL 3.5.5. Run it with `-I`.

## The three cases

The checks are in `acceptance/cases.py`, over schema-v3 evidence (`evidence/SCHEMA-V3.md`).
They correlate events rather than test for their existence.

**Every case.**

- **Connections** (W0-D2-1). `handshakes` hold the facts of completed handshakes only, in the
  exact profile: 0x0304, 0x1302, 0x11ec, 0x0905, 0x0906, `http/1.1`, and the server's own name as
  SNI. Each client record has the server's record of the same connection, agreeing, and a
  validated peer; a server record never claims one. Each (connection, observer) has exactly one
  terminal record, a `closures` or a `failures` record, and a handshake record exactly when
  that terminal record is `after_handshake`. A failure names the deciding endpoint and the
  `certificate` category only when the engine reported a certificate validation error at that
  endpoint; otherwise both are `unknown` (CR-10: the drivers no longer infer the side), with the
  alert from PLAN-D2 §4 or `no_alert_sent`. `decided_by` is `unknown` exactly when `category` is;
  a certificate refusal's alert is PLAN-D2 §4.5's mapping of its `validation_error`; where both
  observers' records know the side, they agree on the decider, and the receiver saw the
  decider's alert or none. A `close_notify` received was sent, where both ends are Rattle
  drivers. Every record carries the connection's `tuple` (loopback addresses and ports, never
  port 0), the same on both sides, and `conn_id` is `c` + its client port. A closure's `ending`
  agrees with its flags, in PROFILE rev 6's D-T9 terms (`orderly`: this side's close_notify sent;
  `truncated`: the peer ended without one; `injected_loss`: only the server's, on a dropped
  response); a `truncated`, `timeout` or `broken_adapter` closure anywhere fails the run.
- **External connections** (Astra final #12). A bijection, by server role and tuple: every
  successful `s_client` check names its connection (`observed.conn_id` and `observed.tuple`,
  OpenSSL's client port bound by the launcher and the port it dialled) and that connection has
  the server's handshake and terminal record; every connection with no Rattle client is named by
  exactly one check, to its server; its server-side records are kept, its client keeps none.
- **HTTP** (B5). Each exchange is a server-produced `http_responses` record and a
  client-observed `http_deliveries` record on the same connection, with the same operation,
  method, route, POST-as-GET and resource. A received delivery has the response's status and
  problem; a delivery with no response read has no status, and its response is `dropped` under
  an injection the CA reports. Each server's order of responses is the client's order. The
  operation fixes the method, route, POST-as-GET and resource kind. Every exchange is on its
  own authenticated connection to the right server, closed `orderly` on both sides; the only
  exception is a response dropped under `response_delivery` (the lost finalize): the CA's
  closure is `injected_loss`, the client's `orderly`.
- **Resources** (B6). Transition ids are of their resource (`a`, `o`, `z`, `h`, `r`); every
  order with a history has a record and vice versa; each order record names its account,
  authz, challenge, and once committed its reservation and certificate (`k`), none shared; every
  authz, challenge and reservation belongs to an order; every resource an exchange names exists.
- **Lifecycle.** Lifecycle transitions chain per resource through the allowed steps, and agree
  with each order's final status. Some steps have a fixed cause: a pending challenge's expiry
  (`pending → invalid`, `expiry`), the reconcile path (`uncertain → committed`, `reconcile`) and
  a direct commit (`signing → committed`, `commit`). Each case also fixes the issued order's
  transitions, in order and with their causes (`TRANSITION_SEQUENCES` in `cases.py`): order
  created, challenge acknowledged and validated, authz valid, order ready, finalize, then reserve,
  commit and order valid (`success`, `lost_reply`), or `processing → invalid` by `policy_deny`
  and no reservation (`deny`). The issued order is the one finalized, and a run finalizes at most
  one; every step of its sequence names its own order, authz, challenge and reservation. The
  account is created once, before any order. The issued order's authz and challenge are created
  once each, before the challenge is acknowledged.
- **Orphan orders.** A lost newOrder reply makes the client create another order (`docs/ACME.md`,
  "newOrder is not idempotent"). An orphan order, with the authz and challenge its record names,
  may only be created (`none → pending`, `new_order`) and expire (`pending → invalid`, `expiry`),
  anywhere after the account. Exactly the finalized order carries a policy decision (`policy`
  other than `none`; a finalized order whose decision was lost, `policy_lost` in its
  transitions, has `none`), and an orphan's record has all five counters at 0, no reservation and
  no certificate. Every case accepts orphans.
- **Credentials.** The scenario's exact set of credentials, with serials unique per issuer.
  Every connection to the CA is authenticated by the bootstrap leaf.
- **Observations.** The scenario's exact observation points, once each, all for one DER and the
  generated key. That key is not the account key.
- **Declarations** (S4). The deviations are exactly PROFILE.md's 27 identifiers (D-J1 from CR-7). The claims
  include the scenario's theorem and the implications it is assembled from (`success`: T5,
  I-1–I-9, I-R; `deny`: T5-deny, I-D, I-5, I-8; `lost_reply`: T5-lost, I-L, I-4, I-5, I-6, I-8),
  each once. In command evidence none of them is `open`, and the theorem is not `proved` but
  lists at least its premises (A-ENT, A-CLK, A-RES, A-KEY, A-BOOT, A-RUN, H-WRAP-*, H-TAKEONCE,
  H-MLDSA-*, H-MLKEM). Every emitted claim equals its row of `acceptance/claims-matrix.json`
  (the table "Claims emitted in integration evidence"): no extra, missing or stronger claim
  (Astra final #13).
- **External observations** (S5). Each passed `s_client` record negotiated the profile's
  version, suite, group, CertificateVerify scheme and ALPN, verified its target name, against an
  anchor whose DER and SPKI are the run's root's (the SPKI fingerprint is the SHA-256 of
  rattle-pki's `TrustAnchor::spki()`, as in the clients' validated-peer records); its served chain is the scenario's leaf (the bootstrap leaf
  for `cat.test`, the enrolled leaf, as the health client validated it, for `example.test`) and
  the intermediate, with the profile's algorithms. A passed `verify_chain` record holds the
  downloaded leaf (the `acme_download` observation) and the intermediate, under the run's root.
- **Provenance.** The evidence's `run.provider` is the provider that produced it. A `reviewed`
  claim names its review (`claims[].review`), and no other claim does.

**Each case.**

| Case | What a run must also show |
|---|---|
| `success` (T5) | One valid order with all five counters at 1 under `approve`. One delivered successful finalize of that order, then the download of its certificate, then `GET /health`. The health connection reaches the origin, is authenticated by the issued leaf, and returns 200 with the known body; `enroll` reported the origin's server side of it. |
| `deny` (T5-deny) | Every finalized order is `deny`, `invalid`, without a certificate, with all five counters at 0. The CA produced no 200 from `/acme/cert/{id}`, delivered or not. The finalized order's finalize refused with `403 unauthorized`. No ACME signing by the intermediate. No origin record of any kind and no health exchange. |
| `lost_reply` (T5-lost) | `response_delivery` injected on finalize. One valid order at 1/1/1/1/1, created by exactly one delivered POST newOrder (201) naming it, before the finalize. Exactly one finalize: a plain POST of the finalized order (not POST-as-GET) whose CA-produced reply was 200 with no problem, dropped under the injection, and never read by the client. After it, exactly these requests and nothing else, each 200 and delivered: HEAD newNonce, one POST-as-GET of the finalized order, one POST-as-GET of that order's certificate (B6; this replaces v1's "exactly one order in the run", so orphans are allowed and a poll of one is refused). The order is polled once, because under `response_delivery` the reply is produced after commit and the order is already `valid`. The recovered DER is identical to the committed DER. The endpoint is the download, not health. |

## Which boundary items a run crossed

The launcher decides this from **how it obtained the evidence**, never from what the evidence
says about itself.

- **The fixture provider.** Every item counts as `fixture`. Claims of `checked` or
  `tested_adapter` are reported and ignored.
- **The command provider.** It is the launcher (`acceptance/run.py`).
  - **Drivers.** It starts the `ca` and `enroll` drivers itself, from their Bazel verdict outputs.
    In Rattle the `.verdict` output is the compiled executable. It requires both to exit 0 and
    to echo a fresh run token.
  - **Evidence.** It merges their observation files into evidence, and fills `run.revisions`,
    `run.pins`, `run.rattle`, `run.executables` and `run.profile` itself, from git,
    `MODULE.bazel`, the compiler and `../rattle-http/docs/PROFILE.md` (the profile's own
    "**revision N**" statement; if it cannot be read or parsed the run is refused before launch
    with `profile_revision_unreadable`, never filled from a literal). The schema bounds the
    revision (1–999); the cases check its exact value against that reading
    (`profile_revision_not_profiles`, CR-11).
  - **External checks** (S5). It runs the OpenSSL checks itself and records what OpenSSL
    reported, never just its exit status. First `openssl version`: tool and library must both be
    3.5.5, or no other check runs. Then the mixed-chain recipe (`acceptance/mixed_chain.py`).
    `-CAfile` is the run's root only (exactly one certificate, from `root.der`), with
    `-no-CApath -no-CAstore` and `SSL_CERT_FILE`/`SSL_CERT_DIR` pointed at nothing. `s_client`
    offers only the profile's suite, group and signature schemes and `http/1.1`, with strict
    verification and a hostname check; it passes only if the output shows TLS 1.3,
    `TLS_AES_256_GCM_SHA384`, `X25519MLKEM768`, `mldsa65` as the peer signature type, ALPN
    `http/1.1`, `Verification: OK` for the name, and a two-certificate chain whose DER
    fingerprints and algorithms it records. `openssl verify` of the downloaded chain records the
    same. The cases compare these with the credentials and observations.
- **What counts as checked.** An item counts only if the process that owns it reported it, and
  that process's executable is attested by the build manifest (below), checked before launch.
  Otherwise the item is `unattested` or `not_crossed`. The adapter items (`cases.ADAPTER_ITEMS`:
  `ca:socket`, `enroll:socket`, `ca:http_server`, `enroll:http_client`,
  `enroll:http_server_origin`, `enroll:health`) are then `tested_adapter`, "observed by tested
  adapter code", and never `checked`. These six items' flags come from the tested Rust adapter (conn.rs, the net adapter, the driver), not from proved code with functional contracts tied to E's results (CR-10 ruling 1(c)). Integration needs each required
  non-adapter item `checked` and each required adapter item `tested_adapter`; the summary prints
  the two counts on separate lines.
- **Who reported what** (B5). Before merging, the launcher checks each record's owner (Driver
  protocol, below). A misattributed record is not merged and the run cannot integrate
  (`fragment_ownership ROLE CATEGORY`). Fragments are closed and bounded first: every record
  is checked against its schema-v3 definition and its category's bound, the items and flags
  against theirs, and duplicates are refused (`fragment_invalid`, `fragment_duplicate`); a
  fragment over 1 MiB is not read (`ROLE_observations_over_1_MiB`).
- **The pathname heuristic is gone.** Until B4 an executable counted when its real path merely
  looked like a Bazel output (`/bazel-out/` and the like), so a copy under such a path attested.
  Now the executable must lie inside this workspace's own output tree (the real path of
  `bazel-bin`) and match the manifest. The problem string `*_executable_not_a_bazel_output` is
  kept for that containment check.
- **Provenance and slices.** The compiler digest must equal the pinned Rattle compiler's. The
  launcher must run under `slice-lock`, whose `RATTLE_SLICE` it inherits.
- **What stays trusted.** The launcher, the Bazel output, Python and OpenSSL are trusted test
  code (THEOREM.md A-LAUNCH).

THEOREM.md lists each scenario's required items and external checks.

## Build manifest (B4)

The trusted build step writes it with `acceptance/manifest.py`, right after `bazel build` of the
verdict targets and under `slice-lock` (the command is in "Commands"; the generator refuses to
run without `RATTLE_SLICE`). It goes next to the outputs, at `bazel-bin/cat-build-manifest.json`
(`manifest` in `command.json`), so a `bazel clean` removes it with them. It is JSON with sorted
keys and no timestamps, so two builds of the same inputs write the same bytes.

| Section | What it binds |
|---|---|
| `format` | `rattle-cat-build-manifest-v1` |
| `output_root` | The real path of `bazel-bin`: this workspace's output tree |
| `drivers` | Per role (`ca`, `enroll`): the `target` label, the `verdict` path relative to the output root, its `sha256`, the `published_sha256` of the copy Bazel publishes beside it (`NAME` for `NAME.verdict`), and `axioms_listed` (whether `NAME.verdict.axioms` exists) |
| `revisions` | Per repo in `command.json`'s `repos`, after publication rattle-cat alone: `commit` and `clean` (`git status --porcelain`, untracked files count). The libraries are bound by their pins and fetched sources in `module`, not by any sibling checkout |
| `rattle` | The toolchain checkout's `commit`, `clean` (tracked files only: it holds untracked logs and downloads) and `compiler_sha256` of `rattle/rattle/build/rattle` (all zeros when unreadable) |
| `module` | `module_bazel_sha256`, `lock_sha256` of `MODULE.bazel.lock` (or null), every `bazel_dep` (`name`, and `version` if any) and every `*_override` call in the root `MODULE.bazel` with its string arguments. A `git_override` also has `source_sha256`, the digest of the source Bazel fetched for it (`<output_base>/external/MODULE+`: each file's path, executable bit and SHA-256 and each symlink's target, `.git` excluded); a `local_path_override` has the `repo` it resolves to |
| `proof` | The `targets` built, the `packages` scanned with each BUILD file's SHA-256, the `unscanned_modules` and the `violations` |

**The proof-configuration scan** is the build's attestation that no verdict was weakened. From
each driver target it follows `deps` and `test_deps` through the workspace and the programme's
libraries (`command.json`'s `scanned_modules`), read from the sources Bazel fetched at their pins;
a scanned module that was not fetched is `package_missing`. It skips `@rattle` (Rattle's trusted
base, bound by commit and compiler digest) and lists any other module as unscanned (the published
crypto modules, as before publication). Each scanned BUILD file, with its comments
removed, must have none of the following anywhere, even in another target of the package:
`proved = ` anything but `True`; a non-empty `unproved` or `unproved_tests`; non-empty `axioms`;
`cc_deps` or `rust_deps` (foreign code makes a verdict conditional); a `load` of anything but
`@rattle//bazel:rules.bzl`. A driver must be a `rattle_binary`. Deps that are not a plain list
of string labels, a missing package and a missing target are violations too: the scan fails
closed rather than guess.

**Confinement (CR-9, Astra final #5).** With `"confinement": true` in `command.json`, the
generator first runs `tests/confinement.py` (`bazel query`: no stand-in or `//cli` target in the
drivers' closures; the signer recorder used only by A's model and F's signer). A failure, or a
check that cannot run, writes no manifest and removes an earlier one, so the launcher refuses
before launch.

**The launcher's check.** Before it launches anything, `run.py --provider command` recomputes
every section itself (`manifest.collect`) and compares. A driver is attested only when every
check below passes.

- **The launcher executes only what it attests.** Any problem below, a missing manifest
  included, refuses the run before a driver process starts (`error: refused before launch: …`),
  and every item is `not_crossed`. The same holds without `RATTLE_SLICE`
  (`not_run_under_slice_lock`; there is no default slice). Phase 1 has no unattested trial
  mode (the B4 decision; Astra F-R2 S3): the self-tests drive stand-in drivers through a
  test-only function (`run._launch` with nothing attested), never through the command line.

| Problem string | Meaning |
|---|---|
| `manifest_missing`, `manifest_unreadable` | No manifest, or not JSON in this format |
| `manifest_mismatch SECTION` | A section differs from what the launcher recomputes (`output_root`, `revisions`, `rattle`, `module`, `proof`, `drivers`, `unknown_section`) |
| `ROLE_manifest_digest_mismatch`, `ROLE_manifest_mismatch` | That driver's executable (or its published copy) has other bytes than the manifest says, or another entry differs |
| `ROLE_executable_not_a_bazel_output` | Its real path is outside the output tree, for instance a copy elsewhere or a link to one |
| `ROLE_executable_is_not_its_targets_verdict` | Its path is not `PKG/NAME.verdict` for its `target` |
| `ROLE_published_executable_differs_from_verdict`, `ROLE_verdict_lists_axioms`, `ROLE_executable_unreadable` | As named |
| `manifest_dirty_or_unknown_revisions` | rattle-cat is dirty or not a git checkout |
| `manifest_compiler_digest_zero`, `manifest_compiler_digest_not_pinned` | The compiler is unreadable, or not `f33002fb…47e0` |
| `manifest_rattle_checkout_dirty_or_unknown` | The toolchain checkout has modified tracked files |
| `manifest_module_bazel_missing`, `manifest_toolchain_override_not_the_pinned_rattle` | No `MODULE.bazel`, or the toolchain is not the local override `../rattle/rattle` |
| `manifest_dependency_not_pinned MODULE` | Any other module is not a `git_override` with a full 40-hex `commit` of an `https://…git` remote (a `local_path_override`, a branch or tag, a short commit, other override kinds), or is a `bazel_dep` with neither an override nor a registry `version` |
| `manifest_fetched_source_missing MODULE` | A pinned module's fetched source is not in the output base |
| `manifest_proof_violation KIND PACKAGE` | The scan found `proved_false`, `unproved`, `axioms`, `foreign_code`, `load_outside_rattle_rules`, `unresolved_deps`, `package_missing`, `target_not_found` or `driver_not_rattle_binary` |
| `ROLE_executable_changed_during_run` | Its bytes changed between the check and the end of the run |

The earlier checks stay as they were: `dirty_or_unknown_revisions`, `no_pins_found` and
`compiler_digest_not_the_pinned_rattle_compiler` over the evidence the launcher fills in.

## Driver protocol (for F)

Both drivers take `--run-dir D --token T --case C --bind 127.0.0.1`. `enroll` also takes
`--ca-port P1`. D is private to the run (mode 0700).

**`ca`.**

1. Write `D/root.der` and `D/bootstrap-leaf.der` (A-BOOT). `enroll` pins every CA connection to
   that leaf.
2. Listen on `127.0.0.1:P1` and write `D/ca.ready` = `{"port": P1}`.
3. Serve until `D/stop` exists. The case selects the policy and any injection: `deny` uses a
   denying policy, and `lost_reply` injects `response_delivery` on finalize.
4. Write `D/ca.observations.json` and exit 0.

**`enroll`.**

1. Read `D/root.der` and run the ACME client.
2. Write `D/enrolled-chain.pem` when it downloads one.
3. For `success`: start the origin on `127.0.0.1:P2`, write `D/origin.ready` = `{"port": P2}`,
   wait for `D/external.done`, then run the health client.
4. Write `D/enroll.observations.json` and exit 0.

**The observation files.** Each is a JSON object with `role`, `token`, `items` (`role:operation`
strings from THEOREM.md) and `fixture` (`entropy` and `clock` flags). The rest are schema-v3
evidence sections, each record from the one process that can observe it (B5):

- `ca` provides the server side of its own connections (`handshakes`, `failures`, `closures`
  with `observer: server`, `server_role: ca`), the `http_responses` it produced (with
  `disposition` and the `injection` that dropped one), `credentials`, `acme` and the
  `ca_commit` observation;
- `enroll` provides the client side of every connection, **both sides of the origin
  connection** (its server-side connection records and the `/health` response), every
  `http_deliveries` record (what the client read, or `no_response`), `enrollment`, `health`,
  `outcome` and the other observations;
- `claims` may come from either driver, each claim from one only.

Each driver's emitter contract is in INTERFACES.md I5. `external_checks` and `boundaries` are
the launcher's own; a driver cannot provide them.

Each driver's emitter contract is in INTERFACES.md I5.

## Evidence schema v3

`evidence/schema-v3.json` implements INTERFACES.md I5 as changed by F-CR6
(the change request approved in CR-8: B5, B6, S4, S5, W0-D2-1 item 3, the 27 deviation
identifiers), CR-9 and CR-10 (`evidence/SCHEMA-V3.md`, whose top section lists exactly what
changed from v2). CR-9 added required fields under version 2; rattle-http CONVENTIONS.md requires
a version bump for that, so v3 replaces v2, which is retired. `evidence/schema-v1.json` stays only so that old records can be read;
`fixtures/v1-success.json` is its last trace, kept for the version-refusal tests.

- **Records.** `run` (with the profile's revision, 6, and its 27 deviations), `boundaries`
  (`crossed_by`: `fixture`, `checked`, `tested_adapter`, `unattested` or `not_crossed`),
  `handshakes`, `failures`, `closures`, `credentials`, `fingerprint_observations`,
  `enrollment`, `acme` (transitions, orders naming their resources, issuers, injections),
  `http_responses`, `http_deliveries`, `health`, `claims` (ids and the hypothesis registry of
  THEOREM.md's ledger) and `external_checks` (with what OpenSSL observed).
- **An allowlist.** Every object is closed, every string has an exact pattern or enum and is at
  most 64 characters, and every number is bounded. There is no free-text field.
- **What cannot be represented.** Private keys, seeds, `rnd` and signature randomness, JWS
  material, nonces, challenge tokens, key authorizations, traffic and shared secrets,
  transcript hashes and HTTP bodies. The health body appears only as its SHA-256.
- **The validator.** It uses the standard library only, implements exactly the keywords that
  the schemas use, and refuses unknown keywords, duplicate JSON keys, and key names that suggest
  secret material. It dispatches on `schema_version`; the v3 path (the launcher's) refuses v1
  and the v1 path refuses v3; v2 is refused on every path. Its diagnostics name a path and a reason, never the rejected
  value.
- **What it cannot check.** Whether a fingerprint field really holds the SHA-256 of the public
  object it names. That is the emitter's contract (F). Cross-record facts are the cases' job.

## Layout

| Path | Contents | Owner |
|---|---|---|
| `acceptance/` | `cases.py` (the three cases, required items, claims and external checks), `run.py` (fixture provider and launcher), `manifest.py` (B4), `mixed_chain.py` (the S5 recipe), `command.json` (the launcher's configuration) | F |
| `evidence/` | `schema-v3.json`, `SCHEMA-V3.md` (its change requests), `validate.py`; `schema-v1.json` for old records | F |
| `fixtures/` | generated schema-v3 traces and their generator; `v1-success.json`, the last v1 trace | F |
| `tests/` | harness self-tests | F |
| `tools/b` | the build-host Bazel wrapper (slice-lock on 16-23, compiler check) | F |
| `acme/` (Wave 1) | the ACME model twin and the checked transition function | A |
| `app/` (Waves 3–4) | binding, nonces, dispatcher, signer, HTTPS adapter, and the `ca` and `enroll` drivers | F |

## Licence

MIT ([LICENSE](LICENSE)).
