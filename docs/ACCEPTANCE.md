# The acceptance harness

What the launcher (`acceptance/run.py`) checks, how it decides which boundary items a run
crossed, what the build manifest binds, how the drivers talk to it, and what the evidence schema
allows. The [README](../README.md) has the overview and [REPRODUCING.md](REPRODUCING.md) the
commands. Paths are relative to the repository root. `THEOREM.md`, `ACME.md`, `INTERFACES.md`,
`PROFILE.md`, `PLAN-D2` and `CONVENTIONS.md` are the frozen design documents in
[rattle-http](https://github.com/mikekelly/rattle-http)'s `docs/` and its sibling repositories.

## The three cases

The checks are in `acceptance/cases.py`, over schema-v3 evidence (`evidence/SCHEMA-V3.md`).
They correlate events across driver records. These checks test a particular execution.
The [claims table](CLAIMS.md) describes the scope of the proofs.

**Every case.**

- **Connections** (W0-D2-1). `handshakes` hold the facts of completed handshakes only, in the
  exact profile: 0x0304, 0x1302, 0x11ec, 0x0905, 0x0906, `http/1.1`, and the server's own name as
  SNI. Each client record has the server's record of the same connection, agreeing, and a
  validated peer; a server record never claims one. Each (connection, observer) has exactly one
  terminal record, a `closures` or a `failures` record, and a handshake record exactly when
  that terminal record is `after_handshake`. A failure's deciding endpoint and category are D2's
  proved failure origin (rattle-tls M6 `Client::failure` / `Server::failure`, read by
  `cat_https::failure_view`; CR-13 (b), HANDOFF item 9): this observer's refusal of a record
  (`record`, PLAN-D2 §4.0 stage 1) or of handshake content (`handshake_message`, stage 2); of a
  message (category `unknown`: D2 does not export the stage, 3 to 6 or a provider row), except
  the client's certificate validation refusal (`certificate`, with its `validation_error`); a
  local failure (`unknown`; v3 has no `local`); the peer's fatal alert (the other side decided,
  category `unknown`, the alert received); the transport's EOF before completion (`decided_by`
  `unknown`, `no_alert_sent`; v3 has no `transport_eof`). So the cases require a category among
  `record`, `handshake_message`, `certificate` and `unknown` (`failure_category_not_from_the_origin`),
  stated only for this observer's own refusal and `certificate` exactly with a validation error
  (`failure_category_inconsistent`), no side only without an alert
  (`failure_undecided_with_an_alert`), and a peer's decision only with its alert
  (`failure_peer_decided_without_an_alert`); a certificate refusal's alert is PLAN-D2 §4.5's
  mapping of its `validation_error`; where both observers' records know the side, they agree on
  the decider, and the receiver saw the decider's alert or none. (Until CR-13 the drivers wrote
  `unknown` for both unless the engine reported a validation error: D2 exported no origin.) A `close_notify` received was sent, where both ends are Rattle
  drivers. Every record carries the connection's `tuple` (loopback addresses and ports, never
  port 0), the same on both sides, and `conn_id` is `c` + its client port. A closure's `ending`
  agrees with its flags, in PROFILE's D-T9 terms (revision 6, as corrected for the injected loss in revision 7) (`orderly`: this side's close_notify sent;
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
- **Declarations** (S4). The deviations match PROFILE.md's 27 identifiers. Each case requires
  its theorem and component implications once. For `success` those are T5, I-1–I-9 and I-R,
  for `deny` T5-deny, I-D, I-5 and I-8, and for `lost_reply` T5-lost, I-L, I-4, I-5, I-6 and
  I-8. Command evidence must also match **every** row of
  [the claims matrix](../acceptance/claims-matrix.json) on ID, status, review and hypothesis
  set. No extra or missing claims are allowed. I-5, I-6 and I-7 remain `tested_only`.
  Only T5-deny and I-D include R-POLICY. The [claims table](CLAIMS.md#claims-emitted-in-integration-evidence-cas-claims-record)
  explains why the full implications retain these statuses.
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
  `ca:socket`, `enroll:socket`) are then `tested_adapter`, "observed by tested adapter code", and
  never `checked`: their flags come from the tested socket loop (`app/https/net`, the drivers;
  A-TRANS), not from proved code with a functional contract (CR-10 ruling 1(c)). Integration
  needs each required non-adapter item `checked` and each required adapter item
  `tested_adapter`; the summary prints the two counts on separate lines.
- **Four checked HTTPS observations** (`cases.HTTPS_PROVED_ITEMS`, HANDOFF item 8).
  [CR-13 (a)](https://github.com/mikekelly/rattle-http/blob/935ce40cd5472c8e1a3879c0a9a06ccf738dc525/docs/WORKSTREAMS.md)
  records the current split. The shared crate and PROFILE checkout at `db9a61c` predates
  this documentation change. The observations have these local contracts.
  - For `ca:http_server` and `enroll:http_server_origin`, a true `ServerWrite::responded`
    means the server is `Closed`. The bytes acknowledged after TLS consumed them equal
    both the full response queue and the serialization of the supplied response. The
    admitted stream completes a request of the dispatched method.
  - For `enroll:http_client`, `ClientRead::answer` returning a response means the client
    is `Done`, the submitted request encoding is fully acknowledged and the parser reads
    that response from the admitted stream.
  - For `enroll:health`, a true `ClientRead::health` adds status 200 and a body of exactly
    `rattle-cat ok\n` (including the newline).

  The contracts cover local observations. Selecting the intended request, matching the
  connection's TLS bytes to HTTP in order and transcribing results through `conn.rs` and
  the drivers remain tested. In particular, the health predicate alone does not identify
  a particular `GET /health` or establish peer delivery.

  | Case | Required checked items | Required socket items | Required external checks |
  |---|---:|---:|---:|
  | `success` | 28 | 2 | 5 |
  | `deny` | 19 | 2 | 3 |
  | `lost_reply` | 22 | 2 | 4 |

  Only `success` requires the origin and health observations. Fixtures earn zero credit
  for checked items and socket observations.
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
  launcher must run with `RATTLE_SLICE` set: under rattle-http's `slice-lock`, whose
  `RATTLE_SLICE` it inherits, or set by hand (`docs/REPRODUCING.md`, "`RATTLE_SLICE`").
- **What stays trusted.** The launcher, the Bazel output, Python and OpenSSL are trusted test
  code (THEOREM.md A-LAUNCH).

The executable definitions are `REQUIRED_ITEMS` and `REQUIRED_EXTERNAL` in
[`acceptance/cases.py`](../acceptance/cases.py).

## Build manifest (B4)

The trusted build runs `acceptance/manifest.py` with `RATTLE_SLICE` set immediately after
building the drivers. See [the gate commands](REPRODUCING.md#the-gates-further-inputs).
Use a real sibling checkout of Rattle at `../rattle`. A symlink pointing elsewhere fails
the resolved-path check. With a disk cache, build with `--remote_download_outputs=all`
to materialise the verdict files.

The generator writes `bazel-bin/cat-build-manifest.json` (`manifest` in `command.json`)
beside the build outputs. A `bazel clean` removes it. It uses sorted JSON keys and no
timestamps, so the same inputs and output root produce the same bytes.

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

## Evidence schema v3

`evidence/schema-v3.json` implements INTERFACES.md I5 as changed by F-CR6
(the change request approved in CR-8: B5, B6, S4, S5, W0-D2-1 item 3, the 27 deviation
identifiers), CR-9 and CR-10 (`evidence/SCHEMA-V3.md`, whose top section lists exactly what
changed from v2). CR-9 added required fields under version 2; rattle-http CONVENTIONS.md requires
a version bump for that, so v3 replaces v2, which is retired. `evidence/schema-v1.json` stays only so that old records can be read;
`fixtures/v1-success.json` is its last trace, kept for the version-refusal tests.

- **Records.** `run` (with the revision read from the pinned profile, currently 7, and its 27 deviations), `boundaries`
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
