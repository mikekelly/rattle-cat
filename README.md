# rattle-cat

CA Testing: the tracer bullet of the [rattle-http](../rattle-http) programme, written in
[Rattle](https://github.com/anthropics/rattle). The scenario has four steps:

1. An ephemeral private ACME CA for `cat.test` issues an ML-DSA certificate over a
   post-quantum TLS 1.3 profile.
2. A second HTTPS server, `example.test`, serves with that credential.
3. A fresh authenticated connection gets `GET /health`.
4. The run leaves evidence of which boundaries it actually crossed with checked code.

**Status, 20 December 2026: Wave 1 (A's model; F's harness).**

- **A, the ACME model:** an AnTT twin of the lifecycle (`acme/twin`), its history laws H1–H12 and
  RETRY over every finite input sequence (`acme/laws`), and a Rattle `transition` proved equal to
  the twin's `step` (`acme/model`), driven by the proved driver `cli:acmecli`. Claims below.
- **F:** the acceptance cases, evidence schema v1 and its validator, and the launcher with the
  build manifest (B4). No `ca` or `enroll` driver exists yet, so **no fixture can satisfy an
  integration case.**
- The plan is `docs/PLAN.md` (revision 3); Astra's reviews and their dispositions are in
  `docs/REVIEWS.md`. **A0 (the transition table) is released** (Astra A-R5, "released with
  conditions"; the three conditions were applied in `0b5125c` and `fda4642`).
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
| Wire rendering of §R and the exact T5-lost recovery at the HTTP level | **Open** (F, Wave 3) | PLAN.md §R |

**Crypto boundaries.** A's model has none of its own: `VerifiedCsr`, `JwsVerified` and the signer's
production record are A-local abstractions. Their O1/O2/O3 discharge (I1's wrappers, H-WRAP-VERIFY,
H-WRAP-SIGN, H-WRAP-KEYGEN, H-TAKEONCE, H-MLDSA-*) is claimed where F binds them (Waves 3–4), never here.

**What is not claimed.** Nothing about bytes on the wire, JWS, nonces, CSR or certificate encoding,
or signing; no process-level theorem (F's drivers do not exist yet); no uniqueness across restarts;
no progress. A-CR1 and B-CR1–B-CR8, which the twin follows, were approved in CR-1, and A-CR2 (D-A6:
valid authorizations and processing or valid orders do not expire) and A-CR3 (the orders list) in CR-2.

## Commands

| Stage | Command (from this directory) | Expected result now | Remaining trust assumptions |
|---|---|---|---|
| Wave 0: trace shapes | `python3 -I acceptance/run.py` | `trace PASS; integration NOT SATISFIED` for `success`, `deny` and `lost_reply`. `required items crossed by checked code: 0/30`, `0/21` and `0/24`. Exit 0. | Everything: the fixtures are hand-specified traces with placeholder fingerprints |
| Wave 0: the integration gate on fixtures | `python3 -I acceptance/run.py --require-integration` | exit 1, because the provider is a fixture | — |
| Harness self-tests | `python3 -I tests/test_harness.py` | 84 tests OK. They include Astra's seven W0-R1 counterexamples and its W0-R2 examples, stand-in drivers run under the launcher that must never integrate, the build-manifest (B4) mismatches, the exact lost-reply recovery and its triggering event, the ordered transition sequences, and orphan orders. | The harness is test code, outside every theorem |
| Validate evidence | `python3 -I evidence/validate.py FILE.json` | `valid (schema v1)`, or the first problem. Rejected values are never echoed. | — |
| Trusted build of the drivers, then their build manifest (once the drivers exist) | `../rattle-http/tools/slice-lock 8-15 -- sh -c 'bazel build //app:ca //app:enroll && python3 -I acceptance/manifest.py'` | exit 0 and `manifest: wrote bazel-bin/cat-build-manifest.json`. Exit 1 lists why the build cannot be attested; exit 3 when a driver is not built. | A-LAUNCH: the manifest is as trustworthy as the build step that writes it |
| **Phase-1 gate** (once F lands the drivers and the W0-3 obligations) | `../rattle-http/tools/slice-lock 8-15 -- python3 -I acceptance/run.py --provider command --require-integration` | Three integration passes. Each has every item its scenario requires, crossed by checked code, and every external check passed. Today: `not built`, exit 3. | THEOREM.md's ledger: H-WRAP-*, H-MLDSA-*, H-MLKEM, A-ENT, A-CLK, A-TRANS, A-RES, A-KEY, A-BOOT, A-RUN, A-LAUNCH and Rattle's trusted base |

Regenerate the fixtures with `python3 -I fixtures/make_fixtures.py`. The harness needs only
Python's standard library and, for the external checks, OpenSSL 3.5.5. Run it with `-I`.

## The three cases

The checks are in `acceptance/cases.py`. They correlate events rather than test for their
existence.

**Every case.**

- **Connections.** Each connection has a client record and a server record that agree. Both are
  in the exact profile: 0x0304, 0x1302, 0x11ec, 0x0905, 0x0906, `http/1.1`. Every completed
  client connection validated the identity of its SNI.
- **HTTP.** Every HTTP exchange is on its own authenticated connection to the right server, with
  unique, ordered sequence numbers.
- **Lifecycle.** Lifecycle transitions chain per resource through the allowed steps, and agree
  with each order's final status. Some steps have a fixed cause: a pending challenge's expiry
  (`pending → invalid`, `expiry`), the reconcile path (`uncertain → committed`, `reconcile`) and
  a direct commit (`signing → committed`, `commit`). Each case also fixes the issued order's
  transitions, in order and with their causes (`TRANSITION_SEQUENCES` in `cases.py`): order
  created, challenge acknowledged and validated, authz valid, order ready, finalize, then reserve,
  commit and order valid (`success`, `lost_reply`), or `processing → invalid` by `policy_deny`
  and no reservation (`deny`). The issued order is the one finalized, and a run finalizes at most
  one. The account is created once, before any order. The issued order's authz and challenge are
  created once each, before the challenge is acknowledged.
- **Orphan orders.** A lost newOrder reply makes the client create another order (`docs/ACME.md`,
  "newOrder is not idempotent"). An orphan order, with its authz and challenge, may only be
  created (`none → pending`, `new_order`) and expire (`pending → invalid`, `expiry`), anywhere
  after the account. A run has as many orphan authzs and challenges as orphan orders. Exactly
  the finalized order carries a policy decision (`policy` other than `none`), and an orphan's
  record has all five counters at 0 and no certificate. `success`
  and `deny` accept orphans. `lost_reply` keeps exactly one order: schema v1 names no resource on
  an HTTP record, so a second order would make a recovery poll of the orphan indistinguishable
  from a poll of the issued order.
- **Credentials.** The scenario's exact set of credentials, with serials unique per issuer.
  Every connection to the CA is authenticated by the bootstrap leaf.
- **Observations.** The scenario's exact observation points, once each, all for one DER and the
  generated key. That key is not the account key.
- **Declarations.** The deviations are the profile's v1 list, and there is a claim for the
  scenario's theorem.

**Each case.**

| Case | What a run must also show |
|---|---|
| `success` (T5) | One valid order with all five counters at 1 under `approve`. One delivered successful finalize, then the download, then `GET /health`. The health connection reaches the origin, is authenticated by the issued leaf, and returns 200 with the known body. |
| `deny` (T5-deny) | Every finalized order is `deny`, `invalid`, without a certificate, with all five counters at 0. No 200 from `/acme/cert/{id}`. Finalize refused with `403 unauthorized`. No ACME signing by the intermediate. No origin connection and no health exchange. |
| `lost_reply` (T5-lost) | `response_delivery` injected on finalize. One valid order at 1/1/1/1/1, created by one delivered POST newOrder (201) before the finalize. Exactly one finalize: a plain POST (not POST-as-GET) whose reply was 200 with no problem, undelivered. After it, exactly these requests and nothing else, each 200 and delivered: HEAD newNonce, one POST-as-GET of the order, one POST-as-GET of the certificate. The order is polled once, because under `response_delivery` the reply is produced after commit and the order is already `valid`. Exactly one order in the run (one newOrder, one order record, one order id in the transitions) stands in for "the same order": schema v1 names no resource on an HTTP record, so per-request resource correlation waits for schema v2. The recovered DER is identical to the committed DER. The endpoint is the download, not health. |

## Which boundary items a run crossed

The launcher decides this from **how it obtained the evidence**, never from what the evidence
says about itself.

- **The fixture provider.** Every item counts as `fixture`. Claims of `checked` are reported
  and ignored.
- **The command provider.** It is the launcher (`acceptance/run.py`).
  - **Drivers.** It starts the `ca` and `enroll` drivers itself, from their Bazel verdict outputs.
    In Rattle the `.verdict` output is the compiled executable. It requires both to exit 0 and
    to echo a fresh run token.
  - **Evidence.** It merges their observation files into evidence, and fills `run.revisions`,
    `run.pins`, `run.rattle` and `run.executables` itself, from git, `MODULE.bazel` and the
    compiler.
  - **External checks.** It runs the OpenSSL checks itself: `s_client` with strict
    verification, hostname check, the PQ group, ML-DSA signature algorithms, the suite and ALPN;
    and `openssl verify` of the enrolled chain.
- **What counts as checked.** An item counts only if the process that owns it reported it, and
  that process's executable is attested by the build manifest (below), checked before launch.
  Otherwise the item is `unattested` or `not_crossed`.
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
| `revisions` | Per repo in `command.json`'s `repos` (the `rattle-sha2-sha256` worktree included): `commit` and `clean` (`git status --porcelain`, untracked files count) |
| `rattle` | The toolchain checkout's `commit`, `clean` (tracked files only: it holds untracked logs and downloads) and `compiler_sha256` of `rattle/rattle/build/rattle` (all zeros when unreadable) |
| `module` | `module_bazel_sha256`, `lock_sha256` of `MODULE.bazel.lock` (or null) and every `*_override` call in the root `MODULE.bazel` with its string arguments; a `local_path_override` also has the `repo` it resolves to |
| `proof` | The `targets` built, the `packages` scanned with each BUILD file's SHA-256, the `unscanned_modules` and the `violations` |

**The proof-configuration scan** is the build's attestation that no verdict was weakened. From
each driver target it follows `deps` and `test_deps` through the workspace and every module with
a `local_path_override`. It skips `@rattle` (Rattle's trusted base, bound by commit and compiler
digest) and lists any other module as unscanned. Each scanned BUILD file, with its comments
removed, must have none of the following anywhere, even in another target of the package:
`proved = ` anything but `True`; a non-empty `unproved` or `unproved_tests`; non-empty `axioms`;
`cc_deps` or `rust_deps` (foreign code makes a verdict conditional); a `load` of anything but
`@rattle//bazel:rules.bzl`. A driver must be a `rattle_binary`. Deps that are not a plain list
of string labels, a missing package and a missing target are violations too: the scan fails
closed rather than guess.

**The launcher's check.** Before it launches anything, `run.py --provider command` recomputes
every section itself (`manifest.collect`) and compares. A driver is attested only when every
check below passes.

- **With a manifest present,** the launcher executes only what it attests. Any problem below
  refuses the run before a driver process starts (`error: refused before launch: …`), and every
  item is `not_crossed`.
- **Without a manifest** (`manifest_missing`), the drivers run as an unattested trial, for
  stand-ins and for drivers before their first manifest. Their items are `unattested` at best,
  so such a run can never integrate.

| Problem string | Meaning |
|---|---|
| `manifest_missing`, `manifest_unreadable` | No manifest, or not JSON in this format |
| `manifest_mismatch SECTION` | A section differs from what the launcher recomputes (`output_root`, `revisions`, `rattle`, `module`, `proof`, `drivers`, `unknown_section`) |
| `ROLE_manifest_digest_mismatch`, `ROLE_manifest_mismatch` | That driver's executable (or its published copy) has other bytes than the manifest says, or another entry differs |
| `ROLE_executable_not_a_bazel_output` | Its real path is outside the output tree, for instance a copy elsewhere or a link to one |
| `ROLE_executable_is_not_its_targets_verdict` | Its path is not `PKG/NAME.verdict` for its `target` |
| `ROLE_published_executable_differs_from_verdict`, `ROLE_verdict_lists_axioms`, `ROLE_executable_unreadable` | As named |
| `manifest_dirty_or_unknown_revisions` | A repo is dirty or not a git checkout |
| `manifest_compiler_digest_zero`, `manifest_compiler_digest_not_pinned` | The compiler is unreadable, or not `f33002fb…47e0` |
| `manifest_rattle_checkout_dirty_or_unknown` | The toolchain checkout has modified tracked files |
| `manifest_module_bazel_missing`, `manifest_override_not_revision_pinned MODULE`, `manifest_toolchain_override_not_the_pinned_rattle` | A local override points outside the repos whose revisions are bound, or Rattle is not `../rattle/rattle` |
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
strings from THEOREM.md) and `fixture` (`entropy` and `clock` flags). The rest are evidence
sections:

- `ca` provides `connections` (server side), `credentials`, `acme`, `claims` and the `ca_commit` observation;
- `enroll` provides `connections` (client side), `http`, `enrollment`, `health`, `outcome` and the other observations.

Each driver's emitter contract is in INTERFACES.md I5.

## Evidence schema v1

`evidence/schema-v1.json` implements INTERFACES.md I5. It was revised before first use in Wave 0
revision 2.

- **An allowlist.** Every object is closed, every string has an exact pattern or enum and is at
  most 64 characters, and every number is bounded. There is no free-text field.
- **What cannot be represented.** Private keys, seeds, `rnd`, JWS material, nonces, challenge
  tokens, key authorizations, traffic secrets, transcript hashes and HTTP bodies. The health
  body appears only as its SHA-256.
- **The validator.** It uses the standard library only, implements exactly the keywords that
  the schema uses, and refuses unknown keywords, duplicate JSON keys, and key names that suggest
  secret material. Its diagnostics name a path and a reason, never the rejected value.
- **What it cannot check.** Whether a fingerprint field really holds the SHA-256 of the public
  object it names. That is the emitter's contract (F).

## Layout

| Path | Contents | Owner |
|---|---|---|
| `acceptance/` | `cases.py` (the three cases, required items and external checks), `run.py` (fixture provider and launcher), `command.json` (the launcher's configuration) | F |
| `evidence/` | `schema-v1.json`, `validate.py` | F |
| `fixtures/` | generated traces and their generator | F |
| `tests/` | harness self-tests | F |
| `acme/` (Wave 1) | the ACME model twin and the checked transition function | A |
| `app/` (Waves 3–4) | binding, nonces, dispatcher, signer, HTTPS adapter, and the `ca` and `enroll` drivers | F |

## Licence

MIT ([LICENSE](LICENSE)).
