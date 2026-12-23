# Handoff (workstreams A and F, rattle-cat)

23 December 2026. The current build uses the published revisions
listed in [REPRODUCING.md](REPRODUCING.md#library-pins). The original publication and
the later gate on `roadmap` used different pins. Their results appear below for comparison.

- **Plans:** `docs/PLAN.md` (A, revision 5) and `docs/PLAN-F.md` (F, revision 2).
- **Reviews and dispositions:** `docs/REVIEWS.md`.
- **Planted bugs:** `docs/PROOFS.md` and `tests/mutations.py`.
- **Claims table:** `docs/CLAIMS.md` (in `README.md` until the README was restructured).
- **Commands, the cases, the build manifest:** `docs/REPRODUCING.md` and `docs/ACCEPTANCE.md`.

Where a record below names "the README's" claims table or rows, that content is now in
`docs/CLAIMS.md`.
- **Frozen design and rulings (CR-1 to CR-11):** rattle-http's `docs/`.

## Reproduce the last result

The root pins all eleven libraries in `MODULE.bazel`, including the 23 December TLS and ML-DSA proofs.
Use real sibling checkouts for the pinned Rattle toolchain and the profile. For this build
the profile checkout is rattle-http `db9a61c`, with PROFILE revision 7 unchanged. Historical
gates below used their own dependency sets. A disk cache requires
`--remote_download_outputs=all` to materialize intermediate verdicts.

Run these from the repository root with a clean tree. The two launcher steps refuse to run without
`RATTLE_SLICE`: run them under `rattle-http/tools/slice-lock`, which sets it, or set it yourself
(`docs/REPRODUCING.md`, "`RATTLE_SLICE`"; the example below pins the drivers to CPUs 0 to 3).
`tools/b` is an optional helper that checks the compiler before running Bazel.

```sh
export RATTLE_SLICE=0-3
bazel build //app/ca:ca //app/enroll:enroll //app/memrun:memrun //cli:acmecli //acme/laws:cat_acme_laws //app/https/check:https_check
python3 -I acceptance/manifest.py
python3 -I acceptance/run.py --provider command --require-integration --keep
python3 -I tests/memrun.py              # stage 3 in memory, with C's JOSE
python3 -I tests/acme_traces.py         # A's driver traces
python3 -I tests/test_harness.py        # the launcher and evidence self-tests
python3 -I tests/mutations.py --check   # every planted bug's patch still matches exactly once
python3 -I tests/confinement.py         # the ca and enroll closures exclude the stand-in signer
python3 -I app/https/check/run.py       # the HTTPS adapter's checks
```

- **Confinement:** `manifest.py` runs `tests/confinement.py` itself, and writes no manifest if it
  fails.
- **What the gate also needs:**
  - a rattle-http checkout at exactly the `rattle_http_shared` pin, for `docs/PROFILE.md`;
  - OpenSSL 3.5.5.

### Gate with owned connection histories and exact signing

At [`b16d102`](https://github.com/mikekelly/rattle-cat/commit/b16d10291760a6725951e493ef09ba11063e9b4c)
the command provider passed all three scenarios on 23 December at 14:04 UTC.
The [root pins](REPRODUCING.md#library-pins) included TLS `567e629`,
HTTP/1.1 `4f92740` and ML-DSA `5e0d88b`. The build used Rattle `3237c14`
and PROFILE revision 7 at `db9a61c`. Confinement passed. Both drivers were
attested and all three records in the local archive
`acceptance/archive/2026-12-23T140431Z` passed `evidence/validate.py --v3`.

| Case | Checked items | Tested sockets | External checks |
|---|---:|---:|---:|
| `success` | 28/28 | 2/2 | 5/5 |
| `deny` | 19/19 | 2/2 | 3/3 |
| `lost_reply` | 22/22 | 2/2 | 4/4 |

| Input or executable | SHA-256 |
|---|---|
| `MODULE.bazel` | `ec59eb44ee8d13ce9306f665fa0755288d4689e95b1aa4442ee9d0df2b198e19` |
| `MODULE.bazel.lock` | `19909a5786d984c335ad6d85d2fe8187a48a448b393d48d9d2b7579761d03770` |
| `ca` | `ed0809eb9aa4f39e0e13c7d0259ef790565405582c56837b24ac448d0e085b98` |
| `enroll` | `7056b69357531581326faf78ecc48693ee9495bf1504131472822f19d3a77279` |
| `memrun` | `d6296aa782d292e6ee49f411bde17f572ad444253745244d7a1b636ea29beb4c` |
| `acmecli` | `82d6c895738ae5da1f016d74f862f4371403f028248b877c210fecf41345c3b9` |
| `https_check` | `0108896e992bc9c40c5d3045dd25eb2fe2e53fee99e4ba2d6caab98feecbca81` |

All six listed targets passed. The in-memory suite passed 545 checks in
23 scenarios with live JOSE and 529 checks in 22 scenarios with the fixture.
The ACME suite passed 497 checks in 34 traces. The 173 harness tests, 16 HTTPS
checks and OpenSSL mixed-chain check passed. All 100 mutation patches matched
once. The [eleven new mutations](PROOFS.md#f1-eleventh-round-connection-history)
were rejected in focused trials. The fixture traces earned no integration credit.

The new theorem concerns the checked TLS owners and the stated buffer, reader
and transport relations. The live Rust driver's scheduling, peer association
and application response choice remain outside the proof. Neither the
evidence labels nor the historical review verdicts changed.

### Gate with TLS message history, HTTP streams and ML-DSA KeyGen

At [`99b1144`](https://github.com/mikekelly/rattle-cat/commit/99b114483035a9befa37219cd295e7624d93c6e8)
the command provider passed all three scenarios on 23 December at 09:32 UTC.
The [pins at that revision](https://github.com/mikekelly/rattle-cat/blob/99b114483035a9befa37219cd295e7624d93c6e8/MODULE.bazel) include TLS `0d2f9d0`, HTTP/1.1
`4f92740` and ML-DSA `4bba3e0`. The build used Rattle `3237c14` and the PROFILE
checkout `db9a61c`. Confinement passed. The manifest attested both drivers.
All three evidence records in the local archive
`acceptance/archive/2026-12-23T093223Z` passed `evidence/validate.py --v3`.

| Case | Checked items | Tested sockets | External checks |
|---|---:|---:|---:|
| `success` | 28/28 | 2/2 | 5/5 |
| `deny` | 19/19 | 2/2 | 3/3 |
| `lost_reply` | 22/22 | 2/2 | 4/4 |

| Input or executable | SHA-256 |
|---|---|
| `MODULE.bazel` | `46f98fb55cb3a2fcb2c5923ab4b980629e59cccdcfca3c70ae6420f7150ed28a` |
| `MODULE.bazel.lock` | `19909a5786d984c335ad6d85d2fe8187a48a448b393d48d9d2b7579761d03770` |
| `ca` | `5eccb5a8e50f05eed6cca1bccee3d1af036982ca673eb9cd926ccef4395bb85c` |
| `enroll` | `bfd529a311125938171c6fbd51e7c9affe0ed2ffb3d51bb52c5f98e1a33c43f2` |
| `memrun` | `d6296aa782d292e6ee49f411bde17f572ad444253745244d7a1b636ea29beb4c` |
| `acmecli` | `82d6c895738ae5da1f016d74f862f4371403f028248b877c210fecf41345c3b9` |
| `https_check` | `204c429e14567864854b894e60268f9247ed7e87e8f2ea703dbbe46bd069a7dc` |

The six listed targets built successfully. The live JOSE in-memory suite
passed 545 checks in 23 scenarios, its fixture version 529 in 22 scenarios
and the ACME suite 497 in 34 traces. The 173 harness tests, 15 HTTPS checks
and OpenSSL mixed-chain check passed. All 89 mutation patches matched once.
The three fixture cases passed their traces without integration credit.

The [adapter proofs](PROOFS.md#f1-tenth-round-tls-plaintext-and-http-streams)
and nine rejected mutations were first checked with the new TLS and HTTP pins
and ML-DSA `eac8947`. All 15 HTTPS checks also passed on that build. The gate
above uses the integrated ML-DSA update. The evidence classifications and
the open run-level assumptions remain unchanged.

### Gate with the published TLS and ML-DSA proofs, 23 December 2026

At [`7a95078`](https://github.com/mikekelly/rattle-cat/commit/7a950787720672963852f5cff30d10b5f2831150),
the command gate passed all three scenarios using the [pins at that revision](https://github.com/mikekelly/rattle-cat/blob/7a950787720672963852f5cff30d10b5f2831150/MODULE.bazel).
This run took both rattle-tls `5427985` and rattle-mldsa `eac8947` from their
published Git commits. The shared crate and PROFILE revision 7 remained at `db9a61c`.
The manifest attested both drivers and confinement passed. All executable hashes and
case counts match the tables immediately below. The module file now has SHA-256
`187d11fe277fa0b1f9d97e9d93e47bfea2c7aed2c9205bd06afbd4fefea45545`.
The lockfile is unchanged. The local archive is `acceptance/archive/2026-12-23T061253Z`.

The same supporting suites passed again, including the 173 harness tests, 13 HTTPS
checks, 80 matching mutation patches and the OpenSSL mixed-chain check. The three
fixture cases passed their traces and were refused integration credit as expected.

### Gate with the merged libraries, 23 December 2026

At `aa21c53`, the CA and enrolment client passed all three cases on the
[pins at that revision](https://github.com/mikekelly/rattle-cat/blob/aa21c530e3e43cceb6520a11eec62739812b1056/MODULE.bazel). The clean worktree used Rattle
`3237c14`, the compiler with SHA-256 `f33002fb…47e0`, and the sibling rattle-http
`db9a61c` for the revision 7 profile. All libraries came from the root's
`git_override` declarations. The shared disk cache was enabled with
`--remote_download_outputs=all`. Both executables matched their verdicts. The
manifest, including confinement, passed. The launcher used the command provider,
required integration and archived the result at `acceptance/archive/2026-12-23T055242Z`
(local, git-ignored). An earlier run at `e400506` (`2026-12-23T053750Z`), before the
stopped-engine and monotone completion clauses, had the same counts and hashes.

| Case | Trace | Integration | Checked | Tested socket observations | OpenSSL checks |
|---|---|---|---|---|---|
| `success` | PASS | PASS | 28/28 | 2/2 | 5/5 |
| `deny` | PASS | PASS | 19/19 | 2/2 | 3/3 |
| `lost_reply` | PASS | PASS | 22/22 | 2/2 | 4/4 |

| Input or executable | SHA-256 |
|---|---|
| `MODULE.bazel` | `56b90786c02ff0c26df49ee956e3928b9dcfd2c5beeb7afb371d098b64087b9b` |
| `MODULE.bazel.lock` | `19909a5786d984c335ad6d85d2fe8187a48a448b393d48d9d2b7579761d03770` |
| `ca` | `48d30cc106909914d27220b42b4bc0077af0e5e26d2485bd3b8ed762f339bd3e` |
| `enroll` | `c52e1c0200da1271dbe19894275076311369d67e55d64e03972eef9bceac8132` |
| `memrun` | `8976fc79263e66bb836092e996e4354bb9e9dedea3e3439d61dd5e7bea374b9b` |
| `acmecli` | `82d6c895738ae5da1f016d74f862f4371403f028248b877c210fecf41345c3b9` |
| `https_check` | `7fcddd6ba5d36e2209d7a3bf96124b58ee8c66317997b9d072bbaf7ce53887f4` |

The supporting checks passed on the same sources. Stage 3 with C ran 23 scenarios
and 545 checks. With the fixture it ran 22 scenarios and 529 checks. ACME ran 34
traces and 497 checks. The harness passed 173 tests, HTTPS passed all 13 checks and
the mixed-chain recipe passed. All 80 mutation patches matched once. The three
fixture cases passed trace checks and correctly lacked integration evidence.

### Compatibility with the local TLS and ML-DSA branches

Separate builds at `e400506` and `aa21c53` used the same root pins with two command-line overrides.
The local TLS branch at `5427985` includes the handshake input theorem. ML-DSA at
`eac8947` proves both public verification functions against its bounded twin.
To repeat this check with those revisions in real sibling checkouts, run

```sh
bazel build --lockfile_mode=error --remote_download_outputs=all \
  --override_module=rattle_tls="$PWD/../rattle-tls-roadmap" \
  --override_module=rattle_mldsa="$PWD/../rattle-mldsa-roadmap" \
  //app/ca:ca //app/enroll:enroll //app/https/check:https_check //app/memrun:memrun
python3 -I app/https/check/run.py
python3 -I tests/memrun.py
```

All four executable hashes matched the table above. The 13 HTTPS checks and all
545 checks in 23 in-memory scenarios passed. This separate worktree was used for
compatibility only. The attested gate above used neither override. Do a fresh
trusted build with the published pins for the gate.

### Historical gate at `4104c40` with the M6 pins (21 Dec, 13:32 UTC)

This gate preceded the merge to `main` at `7bac3af` by two documentation commits. The gate ran at rattle-cat `4104c4095fab7d7ac1a542871b537671d584ccee`, in a fresh
layout: a clone of this repository at that commit, a clone of rattle-http detached at the
`rattle_http_shared` pin `bfbd2d4`, and a clone of Rattle at `3237c14` with its built compiler
copied in (SHA-256 `f33002fb…`, checked). Every library came from GitHub by `git_override`;
rattle-tls and rattle-http1 are pinned to commits on their `roadmap` branches (`d565eac`, tagged
`roadmap-m6` locally, and `035478d`), the others as in the table below.

- The launcher exited 0 and the manifest attested the drivers.
- The build was cold, with no disk cache. A first attempt with a Bazel disk cache was refused by
  the manifest (`not built: bazel-bin/app/ca/ca.verdict`): with a disk cache Bazel writes only
  top-level outputs, so a gate build must not use one. A second attempt with the toolchain as a
  symbolic link was refused (`manifest_toolchain_override_not_the_pinned_rattle`): the toolchain
  must be a real sibling checkout.

| Case | Trace | Integration | Crossed by checked code | Observed by tested adapter code | External checks |
|---|---|---|---|---|---|
| `success` | PASS | PASS | 28/28 | 2/2 | 5/5 |
| `deny` | PASS | PASS | 19/19 | 2/2 | 3/3 |
| `lost_reply` | PASS | PASS | 22/22 | 2/2 | 4/4 |

The four HTTPS items are now crossed by checked code (CR-13 (a), section "The HTTPS adapter"
below); the two socket items remain observed by tested adapter code.

| Executable | SHA-256 |
|---|---|
| `ca` | `5bda10abe56387724cf55bdd315a0f5ee3f4c629c4bdeaaf9ce6b6434e1159ef` |
| `enroll` | `30e498cc9b10807424c15fa520a438d5ff1ee47a2a01846dd11cbff3833832c8` |

`MODULE.bazel` SHA-256 `6d8d1f77e371e1df7d67ea765761699e583ff7229f2de084b102c28b001fdd43`;
`MODULE.bazel.lock` unchanged. Archive `acceptance/archive/2026-12-21T133206Z` (git-ignored, not
published). This section is a docs-only commit after `4104c40`; the gate was not rerun at it. No
review has read this branch.

### Historical gate at the original publication pins (21 Dec, 00:29 UTC)

The publication gate ran at rattle-cat `c8eff20`, with every library taken from
its GitHub commit by `git_override`, and passed:

- the launcher exited 0, and the trusted build completed (`bazel-bin/cat-build.log`, archived);
- the evidence is schema v3, profile revision 7, read from PROFILE.md at the `rattle_http_shared`
  pin;
- the claims carry R-POLICY on T5-deny and I-D.

The HTTPS and socket items are **observed by tested adapter code**, not crossed by checked code
(CR-10 ruling 1(c)): `ca:socket`, `enroll:socket`, `ca:http_server`, `enroll:http_client`,
`enroll:http_server_origin` and `enroll:health`.

| Case | Trace | Integration | Crossed by checked code | Observed by tested adapter code | External checks |
|---|---|---|---|---|---|
| `success` | PASS | PASS | 24/24 | 6/6 | 5/5 |
| `deny` | PASS | PASS | 17/17 | 4/4 | 3/3 |
| `lost_reply` | PASS | PASS | 20/20 | 4/4 | 4/4 |

The other checks at the same revision:

| Check | Result |
|---|---|
| `tests/memrun.py` (C's instance) | 23 scenarios, 523 checks |
| `tests/acme_traces.py` | 34 traces, 497 checks |
| `tests/test_harness.py` | 172 tests, OK |
| `tests/mutations.py --check` | 45 plant patches, each matching exactly once |
| `tests/confinement.py` | PASS |
| `app/https/check/run.py` | 13 checks, all as expected |
| Proof scan (manifest) | 59 packages, no violations |
| `prove!` in rattle-cat's sources | none |
| Working tree | clean |

**Archive.** `acceptance/archive/2026-12-21T002929Z/` holds:

- the three validated merged v3 evidence files;
- the checked `cat-build-manifest.json`;
- the completed `build.log`;
- the launcher's `report.json`.

The archive is git-ignored, so it is not published. The run directories kept by `--keep` are
temporary.

This file is a docs-only commit after `c8eff20`. The gate is re-run at it, with the same driver
hashes. Earlier gates are superseded:

| Gate | Archive |
|---|---|
| CR-9, at `080745a` | `2026-12-20T232312Z` |
| CR-10, at `546f6d6` | `2026-12-21T000036Z` |
| CR-10, at `db9e3e3` | `2026-12-21T000217Z` |

### Pins (the manifest's `module` and `revisions`)

rattle-cat is bound by its commit and clean tree: `c8eff2046efee067195ae0aa06a0357c93ad6249`. Every
library is a `git_override`. The manifest binds its commit, its remote, and `source_sha256`, the
digest of the tree Bazel fetched.

| Module | Remote | Commit |
|---|---|---|
| `rattle_http_shared` (`strip_prefix = "shared"`) | `https://github.com/mikekelly/rattle-http.git` | `bfbd2d467a771b83264cb9a32ebc3b33198af12c` |
| `rattle_pki` | `https://github.com/mikekelly/rattle-pki.git` | `3806e5d75a0bf83be76dfc8cdbd643ef2cf1466a` |
| `rattle_jose` | `https://github.com/mikekelly/rattle-jose.git` | `eef5c6aa96fb338187d8d165ae47174d061e9a53` |
| `rattle_tls` | `https://github.com/mikekelly/rattle-tls.git` | `0bb89a10bfcd761c199ca42352f664691efef69b` |
| `rattle_http1` | `https://github.com/mikekelly/rattle-http1.git` | `f7a7c0de5326abb3af10d1c5dab4636ea1f5db6a` |
| `rattle_sha2` | `https://github.com/mikekelly/rattle-sha2.git` | `917a2f28aa20026a19ffb1c5fb2e102ed3e6b0c3` |

The crypto modules (`rattle_mldsa`, `rattle_mlkem`, `rattle_sha3`, `rattle_x25519`,
`rattle_x25519mlkem768`) at this gate are listed in `MODULE.bazel` at `c8eff20` and bound the same way.

- `MODULE.bazel`: SHA-256 `d98c16e9c16875043df3729745890aa9ec2411ce57ead984e209130cf76aebd4`.
- `MODULE.bazel.lock`: SHA-256 `19909a5786d984c335ad6d85d2fe8187a48a448b393d48d9d2b7579761d03770`.

### Executables (SHA-256)

| Executable | SHA-256 |
|---|---|
| `ca` (`//app/ca:ca`) | `ec63f1082d38d052cbbb14a5bb6a4555092ab1dd67074dc93e1a7baf22fefd57` |
| `enroll` (`//app/enroll:enroll`) | `487ecd111c1e11f0779f130d9f537259b20bc695d9a63579f0f418ea96e20dbc` |
| `memrun` (`//app/memrun:memrun`) | `7ad6d0374ab3ea5863b5cfcdfc36670b4803a6bc6d03743c71b158156a1b5a6c` |
| `acmecli` (`//cli:acmecli`) | `82d6c895738ae5da1f016d74f862f4371403f028248b877c210fecf41345c3b9` |

The hashes match the builds from the local sibling checkouts, because the sources are identical. Only
`ca` differs from CR-10's, since its claims gained R-POLICY in CR-11.

For each driver, the published copy's hash equals its verdict's hash, and neither driver lists axioms.

### Compiler

The compiler's SHA-256 is `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`, built
from Rattle `3237c1496bb7566637d2bacf51c67d8c984d4e56` with a clean tree.

## Roadmap item 8: the dispatcher's run invariant (branch `roadmap`, 21 December)

The roadmap's item 8 (the programme's roadmap of 21 December 2026, not published), clauses 1 to 4, each a commit on
`roadmap`. The statements, their proofs and the planted bugs are in `docs/PROOFS.md` (§F.1, sixth
round) and the claims rows in `docs/CLAIMS.md`. In brief:

- **Refusal isolation.** `Ca::calls`, each dispatch's trace of `transition` calls; a dispatch that
  `authenticate` did not accept (an answered or `Dropped` refusal, the directory, newNonce, an early
  refusal, an injected drop) leaves an empty trace, the core and the call counter (`isolated`).
- **The launch-selected policy.** `launch` selects it from the case; `Ca` keeps it (`launched`, its
  invariant `launch`); `dispatch` keeps it with the core's configuration; every `PolicyResult` in
  A's history is its decision.
- **The history.** `Core`'s invariant `reach`: A's state is the twin's `run` from the bootstrap
  state of this run's keys, so A's laws hold of the CA's state (`Ca::state`'s `history`).
- **I-5.** `dispatch`'s `authed`, `certificate` and `certificate_only`; `Ca::served`.
- **I-6.** `specs.I6`, from the history, the DER store and A's H1, H5, H7, H7-history;
  `Ca::committed`, which the `ca` driver now uses for `ca_commit` and `enrolled_leaf`.
- **Toward I-7 and T5 (3).** The key table's keys (`Keys::of`'s `rows`), the authenticated
  account's key (`account_key`, the CA's half of composition finding 10), and `from_jws`'s exact
  refusal mapping.

**Not changed:** `MODULE.bazel` and every pin, `app/https`, the evidence schema, `acceptance/`'s
cases and `claims-matrix.json`, and the claims `ca` emits. The `ca` driver changed (the policy from
`launch`, the committed DER from `Ca::committed`); its hash is below.

**Proposed change to THEOREM.md** (for the orchestrator; THEOREM.md is frozen and was not edited):
R-POLICY, I-5 and I-6 change status, resting on the theorems above. The entry is in this stream's
report. Until it is ruled, the emitted claims and `claims-matrix.json` keep THEOREM.md's statuses.

**Verification at the last commit of this pass** (the launcher gate was **not** rerun: it reads
`PROFILE.md` from a rattle-http checkout at exactly the `rattle_http_shared` pin, and the sibling
checkout has moved past it; it is rerun at integration):

| Check | Result |
|---|---|
| `bazel build //acme/twin:cat_acme_twin //acme/model:cat_acme //acme/laws:cat_acme_laws //cli:acmecli //app/auth:cat_auth //app/dispatch:cat_dispatch //app/ca:ca //app/enroll:enroll //app/memrun:memrun //app/https/check:https_check` | exit 0, no axiom |
| `tests/memrun.py` (C's instance) | 23 scenarios, 545 checks (the trace, policy, served and committed checks added) |
| `tests/memrun.py --fixture` | 22 scenarios, 529 checks |
| `tests/acme_traces.py` | 34 traces, 497 checks |
| `tests/test_harness.py` | 172 tests, OK |
| `tests/mutations.py --check` | 57 plant patches, each matching exactly once (f20–f31 new; f10, f14c re-anchored) |
| `tests/confinement.py` | PASS |
| `app/https/check/run.py` | 13 checks, all as expected |
| `acceptance/run.py` (fixtures) | trace PASS in all three cases; integration NOT SATISFIED (`provider_is_fixture`), as it must be |
| The launcher gate | **not rerun** (see above) |

| Executable | SHA-256 |
|---|---|
| `ca` (`//app/ca:ca`) | `8005221827e0b7e02d46212e6a8d9689936991203bb55ce476d69a7cf6ecfc4d` (changed) |
| `enroll` (`//app/enroll:enroll`) | `487ecd111c1e11f0779f130d9f537259b20bc695d9a63579f0f418ea96e20dbc` (unchanged) |
| `memrun` (`//app/memrun:memrun`) | `0319f203d8775adb53c78c9414400f58bd34c6dd304c009f8bbf6de1edd64c0a` (changed) |
| `acmecli` (`//cli:acmecli`) | `82d6c895738ae5da1f016d74f862f4371403f028248b877c210fecf41345c3b9` (unchanged) |
| `https_check` (`//app/https/check:https_check`) | `381d13199d5deb8c124ae4a9e6c6c27068d879e431093a71a87362d9b1264938` |

Compiler SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`; `MODULE.bazel`
and its lock unchanged. Two commits of this pass, `1a23ebe` and `168d3e8`, restricted
`//acme/laws:cat_acme_laws`'s visibility to `//app/dispatch`, which broke `//cli:acmecli`'s
analysis; the next commit restores the default visibility (the dispatcher needs none).

### Second pass (21 December)

Commits `99ae491` to the docs commit after `7dc3fae`, in the coordinator's order; the statements,
proofs and plants are in `docs/PROOFS.md` (§F.1, seventh round), the claims rows in
`docs/CLAIMS.md`.

- **I-7's refusal side** (`99ae491`). C's exact refusal equations through F's `Jose` trait
  (`refusals`, `full`, `verdict`; `sign_jws`'s `body`), proved for C's adapter and for the fixture;
  `authenticate`'s refusals as functions of the request, the tables and the logged verdict.
- **The route and the `kid`** (`9fe74fc`). `paths::path_of` and the canonical-target check
  (`canonical`, `authed`, `authed_principal`); each key-table row's `kid` (`rows`).
- **P's side of the account key** (`261e06a`). `cat_client`'s `body`, `account`, `account_key`,
  `registered`.
- **Clause 7, A's half, and the exact sign-event accounting** (`c827166`). `H1-acks`,
  `H1-sign-events-exact`; `Ca::state`'s `acks`.
- **Not done:** the run-level association (item 2's "by encapsulation" stays; the reason is under
  "First open proof obligations", item 2), clause 7 at the dispatch boundary (the plan is under
  "Next smallest useful claim"), the issued-nonce relation and the clock samples.
- **CR-12** acknowledged in `docs/REVIEWS.md` (`7dc3fae`).

**Not changed:** `MODULE.bazel` and every pin, `app/https`, the evidence schema, `acceptance/`'s
cases, `claims-matrix.json`, the claims `ca` emits and the README. The proposed THEOREM.md entries
are in this stream's report.

**Verification at `7dc3fae`** (code unchanged since; the launcher gate was **not** rerun, as in the
first pass: the rattle-http sibling has moved past the `rattle_http_shared` pin):

| Check | Result |
|---|---|
| `bazel build //acme/twin:cat_acme_twin //acme/model:cat_acme //acme/laws:cat_acme_laws //cli:acmecli //app/jose_api:cat_jose_api //app/jose_c:cat_jose_c //app/jose_fixture:cat_jose_fixture //app/auth:cat_auth //app/client:cat_client //app/dispatch:cat_dispatch //app/ca:ca //app/enroll:enroll //app/memrun:memrun //app/https/check:https_check` | exit 0; no axiom, `prove!`, `admit` or raised limit in the diff from `7d3c13c` |
| `tests/memrun.py` (C's instance) | 23 scenarios, 545 checks |
| `tests/memrun.py --fixture` | 22 scenarios, 529 checks |
| `tests/acme_traces.py` | 34 traces, 497 checks |
| `tests/test_harness.py` | 172 tests, OK |
| `tests/mutations.py --check` | 65 plant patches, each matching exactly once (f32–f39 new; f30 re-anchored) |
| `tests/confinement.py` (under the slice lock) | PASS |
| `app/https/check/run.py` | 13 checks, all as expected |
| `acceptance/run.py` (fixtures) | trace PASS in all three cases; integration NOT SATISFIED (`provider_is_fixture`), as it must be |
| The launcher gate | **not rerun** |

| Executable | SHA-256 |
|---|---|
| `ca` (`//app/ca:ca`) | `0c2b110049c63c4a6ac2e26f1cc011dfe7441f17acb76e4cb84f08efe3a7ec5b` (changed: the canonical-target check, the `kid` construction) |
| `enroll` (`//app/enroll:enroll`) | `487ecd111c1e11f0779f130d9f537259b20bc695d9a63579f0f418ea96e20dbc` (unchanged) |
| `memrun` (`//app/memrun:memrun`) | `6a6f8e92bc53869625678513bc5615fe52390b8a0639a3baf3f54c96977258db` (changed, as `ca`) |
| `acmecli` (`//cli:acmecli`) | `82d6c895738ae5da1f016d74f862f4371403f028248b877c210fecf41345c3b9` (unchanged) |
| `https_check` (`//app/https/check:https_check`) | `381d13199d5deb8c124ae4a9e6c6c27068d879e431093a71a87362d9b1264938` (unchanged) |

## The HTTPS adapter on rattle-http1's item 7 and rattle-tls M6 (branch `roadmap`, 21 December)

HANDOFF items 8 and 9 below, and R-APP's per-call parts, on rattle-http1's roadmap worktree
(035478d) and rattle-tls `roadmap-m6` (d565eac). The statements, proofs and plants are in
`docs/PROOFS.md` (§F.1, eighth round), the claims rows in `docs/CLAIMS.md`.

- **Development state.** `MODULE.bazel` took `rattle_http1` from `../rattle-http1-roadmap` and
  `rattle_tls` from `../rattle-tls-m6` by `local_path_override` (`b8fa945`), every other pin
  unchanged; both are now `git_override`s of their published `roadmap` commits, 035478d and
  d565eac (the re-pin after `080058e`). `acceptance/manifest.py` refuses a local override by design, so **the launcher gate
  cannot run in this state and was not rerun**; it also needs rattle-http at the
  `rattle_http_shared` pin. At publication both become `git_override`s at the published commits.
- **The loops** (`007b72c`). `SAgree` / `CAgree` are E's `server_reads` / `client_reads`; the
  copies of E's inductions are gone; `ServerRead::respond` and `ServerWrite` carry E's
  `server_writes` with the bytes TLS accepted `take t (respond_queue m r date)`.
- **The HTTPS observations** (`adca381`, item 8). `ServerWrite::responded`, `ClientRead::answer`
  and `ClientRead::health` compute `ca:http_server`, `enroll:http_server_origin`,
  `enroll:http_client` and `enroll:health`, each with a contract stating what it means (PROOFS.md).
  By the orchestrator's ruling (CR-13 (a)) those four items are now crossed by checked code:
  `acceptance/cases.py` `ADAPTER_ITEMS` is the two socket items, `HTTPS_PROVED_ITEMS` names the
  four and their functions. The client's response is the proved answer.
- **The failure origin** (`e9cb3d4`, item 9). The drivers take each failure's `decided_by` and
  `category` from D2's proved `failure()` through the proved `failure_view` (CR-13 (b)), within
  schema v3's existing values; `acceptance/cases.py` requires those values where it required
  `unknown`.
- **Not changed:** the evidence schema, `claims-matrix.json`, the claims `ca` emits, the README
  (its gate counts, 24/24, 17/17, 20/20 and 6/6, 4/4, 4/4, become 28/28, 19/19, 22/22 and 2/2 at
  the next gate), every other pin.

**Verification at `e9cb3d4`** (the launcher gate was **not** rerun: see above):

| Check | Result |
|---|---|
| `bazel build` of the 14 targets (as in the second pass) | exit 0; no axiom, `admit`, `prove!` or raised limit in the diff from `b53fa83` |
| `tests/memrun.py` (C's instance) | 23 scenarios, 545 checks |
| `tests/memrun.py --fixture` | 22 scenarios, 529 checks |
| `tests/acme_traces.py` | 34 traces, 497 checks |
| `tests/test_harness.py` | 173 tests, OK |
| `tests/mutations.py --check` | 76 plant patches, each matching exactly once (f40–f50 new) |
| `tests/confinement.py` (under the slice lock) | PASS |
| `app/https/check/run.py` | 13 checks, all as expected (the loopback exchange now checks the proved `health`, `answer` and `responded`; `garbage-to-server` the proved failure origin) |
| `acceptance/run.py` (fixtures) | trace PASS in all three cases; `0/28`, `0/19`, `0/22` crossed and `0/2` observed; integration NOT SATISFIED (`provider_is_fixture`), as it must be |
| The drivers by hand, by the driver protocol (not the launcher, not the gate) | `success`, `deny`, `lost_reply`: both drivers exit 0, every scenario item present, the health record from the proved answer |
| The launcher gate | **not rerun** |

| Executable | SHA-256 |
|---|---|
| `ca` (`//app/ca:ca`) | `4210edce7480f5612b8242954dc641619697d95f5e4263726109a0d78f6639b7` (changed: the libraries at the roadmap revisions, the write loop, the observations, the failure origin) |
| `enroll` (`//app/enroll:enroll`) | `88256b6dcb786700cd7441bcf4589739a9325be58e3787b386c73f71e42b8a9a` (changed, as `ca`, and the health observation) |
| `memrun` (`//app/memrun:memrun`) | `6a6f8e92bc53869625678513bc5615fe52390b8a0639a3baf3f54c96977258db` (unchanged) |
| `acmecli` (`//cli:acmecli`) | `82d6c895738ae5da1f016d74f862f4371403f028248b877c210fecf41345c3b9` (unchanged) |
| `https_check` (`//app/https/check:https_check`) | `e8a80f5904c1312ee1e350398c3f7166bc1c1d8c8a78a5b6cffe86ee462525a8` |

Each driver's published copy equals its verdict output, and neither lists axioms. `MODULE.bazel`
SHA-256 `d1c44e5e65900226a5ee0940c75c8fa9cf9246966050835de533cd4d3f1bc6fe`; `MODULE.bazel.lock`
unchanged (`19909a57…`).

**Where this stream stopped** (wrapped up at the coordinator's request). Finished: the local
overrides (step 0), the loops on E's lemmas (step 1), HANDOFF items 8 and 9 (steps 2 and 3), and
`951af5a`, which keeps a dispatched reader and the write loop on the peer's EOF (E ignores it: a
half-close). `MODULE.bazel` then still had local overrides for rattle-tls and rattle-http1 (re-pinned by
`git_override` since), so the gate could not run. At `951af5a` (code identical to this commit) the 14 targets build
and the suites pass as in the table above; `ca` is now `5bda10abe56387724cf55bdd315a0f5ee3f4c629c4bdeaaf9ce6b6434e1159ef`,
`enroll` `30e498cc9b10807424c15fa520a438d5ff1ee47a2a01846dd11cbff3833832c8`. Not done: R-APP's
fold (step 4: started, unbuilt, on branch `roadmap-wip`, `4d9a46e`) and moving `conn.rs`'s
ordering into proved code (step 5, item 6).

## The transition record's bound: how "the run fails (aborted)" is realised

PROFILE.md's "Size limits" (line 291) requires the run to fail, aborted, when the transition record
exceeds 256 entries. The parts:

- **The dispatcher.** It does not stop at the bound. `Ca::trail_overflowed()` is proved to report
  that the record went past its bound, and the record is never silently truncated (`6f9f5ac`).
- **The `ca` driver.** It decides through `cat_https_net::transitions_or_abort` (`85b9827`). When the
  record has overflowed, `ca`:
  - writes no observations file;
  - writes `aborted: acme trail overflow (256)` as the last line of its log (`1fb96ab`);
  - exits 1.
- **The launcher.** It refuses the run with `no_ca_observations` and `driver_exit_status ca=1`, and
  quotes the log's last line as `ca_log_last_line` (`0e58bf5`).
- **The `outcome` record** stays `enroll`'s alone.

The evidence for each part:

- `memrun`'s pagination scenario makes more than 256 transitions.
- `https_check trail-overflow` tests the decision: an overflowed record is never emitted, and a
  bounded one is unchanged. It also checks the log line.
- The launcher's self-tests cover the quoted refusal.

WIRE.md records this under "The transition record's bound".

## Final review dispositions (CR-9, `astra-final-2026-12-20`, composition findings)

| Finding | Disposition | Where |
|---|---|---|
| 1 I-5, I-6 | **Narrowed.** Both are tested only, and the component proofs are kept as separate statements. The postcondition and the history refinement are Open (below). | `faaf4aa` |
| 2 I-8 and the T5 composition | **Narrowed.** I-1, I-2 and I-4 are tested only. I-8, I-D, I-L and T5 are reviewed, conditional on R-TLS-HIST and R-APP. | `faaf4aa`, `7fda008` |
| 3 I5 success path | **Partly fixed in CR-9; completed in CR-10** (next section). `authenticate`, `verify_jws` and `verify_csr` are credited only through proved implications to this dispatch's log entries. `ca:signer` is credited only from `Produced`. The HTTPS and socket items are narrowed to observed by tested adapter code. memrun shows that a refusal earns no `verify_jws` or `verify_csr`. | `7faa80f`, `248cb08`, `d2b4b1b`, `b683695` |
| 4 Payload decoding | **Fixed.** Payloads go through C's bounded JSON parser, and row 12 is checked over its parsed events. A known account no longer bypasses the parse. The client decodes replies with typed parsing (`decode_reply`, which is tested, not proved). | `c1e9ac6`, `9799816`, `248cb08` |
| 5 The signer | **Fixed.** `Invoked` is recorded before the signing call. The stand-in has moved to `//acme/standin`, visible to `//cli` only. Recording requires the `//acme/recorder` capability. Confinement is checked and gates the manifest. | `62c6587`, `0b80edb`, `c881d38` |
| 6 Dispatcher claims | **Narrowed.** The claims are exactly what is proved, plus the new clauses (g) quiet, ordered, counted and runs. The full run invariant and the dispatch trace are **Open**. | `faaf4aa`, `1ffc93d`, `7faa80f` |
| 7 I-7's reason | **Fixed** (the record). The status stays tested only. The proof work is Open (below). | `faaf4aa` |
| 8 The `ClientTls` fold | **Fixed / narrowed.** The fold invariant now keeps the client role and the log identity (`ClientOwner`), and carries `Client::new`'s configuration and log ensures. `send` carries `ClientRead::send`'s equation. D2 exports no accepted-byte equation, so the README row is limited to what is established. Admitted HTTP input is counted apart from all TLS AppData (tested). | `ac715b7`, `3641c2b` |
| 9 T5-lost | **Fixed.** `t5-lost` is stated as prefix safety. `t5-recovered` gives the exact sequence once `Recovered` and binds the certificate URL. | `9799816`, `2d5b1c8` |
| 10 I-9 and the hypothesis lists | **Fixed / Open.** The emitted claims follow THEOREM.md's statuses and hypotheses, with H-TAKEONCE in T5's list. The account-key association is **Open** (owner F). | `7fda008` |
| 11 Connection evidence | **Fixed.** SNI and ALPN come from D's facts. The peer's anchor identity is checked. Closure endings use the D-T9 terms. In CR-10, a failure names its deciding side only where the engine reports it; otherwise the side is `unknown`. | `c371b26`, `248cb08` |
| 12 External attribution | **Fixed.** Successful `s_client` checks and external server records are matched one to one, by server role and connection tuple. A record with missing identity fails closed. | `c371b26`, `248cb08` |
| 13 Correlated checks | **Fixed.** The origin records the request it actually dispatched and the response it produced. The dropped finalize's own injection is `response_delivery`, matching exactly one recorded injection. Every emitted claim is checked against `claims-matrix.json`. | `c371b26`, `248cb08`, `080745a` |
| 14 Transition evidence | **Fixed.** The record is described as per-call phase deltas. Causes come from the affected resource and A's actual expiry decision. Overflow aborts the run (section above). `csr_error` is emitted. | `6f9f5ac`, `c059d60`, `d7236eb`, `e2fbec5`, `85b9827`, `1fb96ab`, `0e58bf5`, `0a2a01e` |
| 15 Deviations and promises | **Fixed.** On F's side: D-A1's key authorization is passed to the policy. A reply without `Replay-Nonce` clears the client's nonce. Injection is retitled as the in-memory harness's. Closures distinguish orderly, truncated, timeout, `broken_adapter` and `injected_loss`. Lost newOrder, D-T9, D-H2, D-H4 and the limits were settled by the coordinator's ruling 8 and PROFILE revision 6. | `7faa80f`, `9799816`, `ff2f304`, `7fda008`, `c371b26` |
| 16 Retained gate report | **Fixed.** `started_utc` is taken before launch. Each gate archives the merged evidence (schema v3 since CR-10), the manifest and the completed build log. The latest archive is above. | `c371b26` |
| 17 Stale claims | **Fixed.** The stale status and the stale revision references are gone, and the review id is `astra-final-2026-12-20`. No F claim rests on `prove!`: there is none in rattle-cat's sources. | `faaf4aa`, `c371b26`, this commit |

## Re-review dispositions (CR-10, Astra's re-review `astra-final-rereview`)

The re-review rated 8 of the 10 blockers resolved and confirmed the archived gate and all 28 claims.

| Item | Disposition | Where |
|---|---|---|
| C3 (a) Success implications | **Fixed, proved.** `dispatch` ensures `authenticated`: `crossed.authenticated` implies that `ca.log` is this dispatch's fresh log (`l.id ≡ ids.old.next`) and holds C's ok Jws verify entry for this request's signing input and signature. `dispatch` ensures `csr_verified`: `crossed.csr_verified` implies that the same log holds B's ok CsrSelf verify entry. Two plants are refused by proof. The CsrSelf entry is not tied to the payload's DER here; clause (c) ties it for the CSR that A receives. | `d2b4b1b` |
| C3 (b) Signer credit | **Fixed.** `ca:signer` is credited from `leaves` only, the ok production records. A record is ok exactly for a `Produced` execution (the twin's `run_record`). It is never credited from `Invoked`. | `d2b4b1b` |
| C3 (c) HTTPS items | **Narrowed**, chosen by cost: the flags would need functional contracts in `cat_https` tied to E's delivery and response-completion results, and the socket items can't be proved. The items are `tested_adapter` in schema v3, `cases.ADAPTER_ITEMS`, `run.py`'s classification and summary, and the README. | `b683695` |
| C6 Dispatcher narrowing | **Narrowed.** README's row now has (f) `cert_der`'s lookup relation only, with rendering Tested only, and (h) the `stepped` relation, with no sample count. PROOFS.md now treats policy preservation across the run as an unproved premise (I-D/T5-deny). | `b683695`, `d2b4b1b` |
| Evidence versioning | **Fixed.** The schema is v3 (`schema-v3.json`, `SCHEMA-V3.md` lists the changes from v2), and the validator refuses v2. `run.py` reads the profile revision (6) from PROFILE.md and refuses the run if it can't. | `b683695` |
| Enroll's timeout | **Fixed.** It sets `timed_out` (closure ending `timeout`). | `71b2123` |
| Failure origin | **Narrowed.** A failure names its deciding side only for the engine's own certificate validation error; otherwise `decided_by` and `category` are `unknown`. Nothing is inferred from alert numbers. The schema and `cases.py` enforce it. D2 exports no origin, which is Open (below). | `71b2123`, `b683695` |

**The injected loss on the wire** (D-T9 (a); `conn.rs` `close_without_response`, lines 698–715):

1. Under `response_delivery`, `ca` drops the finalize response after A's commit.
2. The CA's connection never offers E's response to TLS, so no response bytes are written.
3. The CA (the server) sends its own `close_notify` at once, by TLS `AppClose`.
4. The client reads `close_notify` with no response and ends the exchange. It sends its own `close_notify`.

The archived records show this. The server's record has ending `injected_loss`, with `close_notify` both sent and received. The client's has ending `orderly`, also with both flags true. The connection closes in order, with the response missing.

## Consistency round (CR-11, Astra's final check `astra-final-check`)

After the CR-10 gate, CR-11 made these changes:

- **R-POLICY** (the launch-selected policy preserved across the run; owner F) is now a hypothesis of
  T5-deny and I-D. It is in the README's claims table (rows split), `claims-matrix.json` (from
  README `ce1f1f2`), `ca`'s emitted claims and schema v3's hypothesis enum.
- **`quiet`** is stated in the README for exactly the results it is proved for.
- **Schema v3 is amended in place** before first release, with no field added or removed
  (`SCHEMA-V3.md`). `run.profile.revision` is a bounded integer, and `cases.py` checks its exact
  value against the PROFILE.md revision the launcher read. PROFILE is now revision 7.

No gate was run in CR-11 itself. The authoritative gate, at the published library revisions, is the
result above.

## First open proof obligations

Updated for the roadmap's item 8 (the dispatcher's run invariant, branch `roadmap`; section
"Roadmap item 8" below). Items 2 and 10 are now proved in the parts listed there; what is left of
them is listed under item 2.

1. **R-TLS-HIST and R-APP** (THEOREM.md, "Open implementation refinements").
   - **What they cover:** the concrete TLS connection's history (one transcript decomposition, the
     application keys, a named validation time, the link to consumed bytes), and the association of
     authenticated application bytes with HTTP on that connection.
   - **What waits on them:** I-1, I-2 and I-4 are tested only because of them, and I-8, I-9, I-D,
     I-L and T5 are conditional on them.
   - **D and F.** Both TLS owners now establish `Session.Reach` from construction.
     `Connection.history` cuts the trace at the unique completion and joins the
     incoming records, outgoing flights and post-completion traffic. Matching
     flights needs the engine running with writes open at the cut. In particular
     the final queue after shutdown is a different observation.
   - **Adapter progress.** [The eleventh round](PROOFS.md#f1-eleventh-round-connection-history)
     covers completion filtering, exact acknowledgements, network buffering,
     the full reader state across batches, peer framing and ciphertext prefixes.
     It includes a test with an entire response before submit and one afterwards.
   - **Remaining adapter work.** Prove the Rust event loop instantiates the
     buffered operations and reader transitions on those exact histories. Relate
     the two peers' epochs and actual network writes, including the absence of
     a held fragment, and connect the application's response choice to dispatch.
     Account for a client awaiting submit separately. Establish the exact TLS
     step refinement and the driver's treatment of close, failure and retirement.
2. **The dispatcher's run invariant** (`app/dispatch`). **Proved** (item 8): refusal isolation over
   a per-dispatch trace of transition calls, a `Dropped` refusal included; the launch-selected policy
   (R-POLICY at the dispatcher); A's state as a run of the twin (the history), with every
   `PolicyResult` the launched policy's; the authentication outcome (`authed`); (a) I-5's
   certificate response; (b) I-6's history refinement to the commit. Still **Open**:
   - the clock samples beyond the trace (`Clock::now` has no call-history contract);
   - the issued-nonce relation;
   - response construction beyond the certificate response (rendering is tested);
   - the run-level association of each `Request` input in A's history with the dispatch that
     authenticated it (per dispatch it is proved: clauses (c), (h), `isolated`; across the run it
     rests on `dispatch` being the only caller of `transition`, by encapsulation). The second pass
     did not replace this with a theorem: `Reach` is existential over A's event list and keeps no
     record of the dispatch that produced an event, and C's log (the authentication's evidence) is
     per dispatch. A theorem needs `Core` to carry its event list with, per `Request` event, the
     authentication that produced it, under an invariant that replaces the existential (or the
     driver's loop in proved code);
   - the `ca` driver's loop dispatching through the one `Ca` that `Ca::bootstrap` returned (Rust
     dialect, by inspection).
3. **I-7's refusal side:** **done** in the second pass (`99ae491`, `9fe74fc`): C's exact refusal
   equations through F's `Jose` trait (`refusals`, `full`, `verdict`), `authenticate`'s refusals as
   functions of the request, the tables and the logged verdict, the refusal mapping (`from_jws`'s
   `exact`), the key table's keys and `kid`s (`Keys::of`'s `rows`), and the route answered only at
   its canonical target (`paths::path_of`, `dispatch`'s `canonical`). `cat_wire::route` itself stays
   in the Rust dialect: the canonical check makes its result a proved relation of the request target.
   Left: carrying the full authenticated-request relation into A's input across the run (item 2).
4. **The account-key association for T5 (3).** The account key of O_P, under which the finalize
   verified, must be shown to be the key P generated (composition finding 10). The CA's half is
   proved (`dispatch`'s `account_key`). P's side is proved (`261e06a`): P signs every request under
   its one account key, newAccount by `jwk` and the rest by `kid` = the account URL, which is set
   only from the newAccount reply's `Location`. Open: that A's key for the account this `Location`
   names is the `jwk` of P's newAccount (the CA's NewAccount row and its rendered `Location`), and
   that the reply P received is the CA's reply to it (R-APP).
5. **Dispatcher (g)**, `acks = sign_actions` at every dispatch boundary. A's half is proved
   (`c827166`): `H1-acks`, and `Ca::state`'s `acks` for every state the CA reaches (an operation at
   `Signing` has `acks = 0`; any other has `acks = sign_actions` and no outstanding token). Open:
   that no operation is at `Signing` between dispatches (tested in every memrun trace); the plan is
   in "Next smallest useful claim".
6. **The connection ordering** in `app/https/src/conn.rs` remains tested. The
   checked owners retain the completion, the buffer applies each input consumption,
   and each accepted send identifies the event and bytes. Rust still chooses the
   calls, re-entry and HTTP reader, applies EOF and transcribes the observations.
   See item 1 for the remaining proof premises.
7. **A's exact sign-event accounting.** **Proved** (`c827166`, `Acks.antt` `H1-sign-events-exact`).
8. **Proved HTTPS observations.** **Done** (branch `roadmap`, `adca381`): `ServerWrite::responded`,
   `ClientRead::answer` and `ClientRead::health`, with contracts tied to E's response-completion
   (`server-writes-closed`, `sent-all`, `respond-ok`) and delivery results (E's parser,
   `client-reads-done`, the drained acknowledgement); the four HTTPS items are crossed by checked
   code (CR-13 (a)). The socket items stay adapter observations. Left: the transcription through
   `conn.rs` and the drivers (Rust dialect, item 6).
9. **The TLS failure origin.** **Done** (`e9cb3d4`): D2's proved `failure()` (rattle-tls M6) through
   the proved `failure_view` (CR-13 (b)). Left, as schema v3 cannot express it or D2 does not
   export it: a message refusal's stage (D2 exports the phase only, so `unknown`), a local
   failure's category (v3 has no `local`), the transport's EOF as a side (v3 has no
   `transport_eof`).
10. **Policy preservation across the run**: proved at the dispatcher (item 2; `launch`, `Ca`'s
    invariant `launch`, `dispatch`'s `launched` and `configured`, `Core`'s `reach`). The proposed
    THEOREM.md change is recorded below ("Roadmap item 8"); until it is ruled, R-POLICY stays a
    hypothesis of the emitted T5-deny and I-D claims.

The certificate URL in T5-lost's recovery is no longer open: `t5-recovered`, `2d5b1c8`.

## Profile and interface change requests

All of A's and F's change requests are ruled, and none is pending:

- A-CR1 to A-CR3;
- F-CR1 to F-CR9 (CR-1, CR-2, CR-3, CR-8);
- the CR-9 rulings on the final review, the CR-10 rulings on the re-review, and the CR-11
  rulings on the final check.

## Next smallest useful claim

Dispatcher (g) at the boundary (item 5): no operation at `Signing` between dispatches, which with
`Ca::state`'s `acks` gives `acks = sign_actions` for every operation there. The plan:

1. Twin lemmas, with `Settled s` (no operation at `Signing`) and `SettledBut s o` (only o may be):
   a step that emits no `Sign` keeps `Settled` (only P1 enters `Signing`, and it emits `Sign`); only
   a `PolicyResult` emits `Sign`, P1's token is for its operation and is outstanding after it
   (`tbs_eqb-refl`); any step from a settled state is `SettledBut` its input's operation; the
   signer's inputs keep the operations and append `Invoked`/`NotInvoked` of the token's operation;
   `SignNotExecuted o` after `NotInvoked o`, or `SignExecuted o` after `Invoked o`, settles a state
   that is `SettledBut` o.
2. Contracts: `sort` (no `Sign` in the effects: no authorization, A's state unchanged; `[Sign t]`:
   exactly t, unchanged); `step_at` and `step` (a refused call returns no effects, at the counter's
   end); `settle` (no authorization: A's state unchanged; one: its `SignerDrop`); `execute` (each
   `Ran` arm as the signer input it applied); `step_plain` (`quiet` for inputs that are not a
   `PolicyResult`, `closes` for the two closing inputs, each with "or the counter is at its end");
   `resolve` (`Settled` in, `Settled` out or the counter at its end) and `dispatch`, or a `Ca`
   invariant over `core` and `transitions` (`Settled`, or `transitions` at 2^64 − 1), which makes it
   a run-level theorem from the bootstrap state (no operations).

After it: the run-level association (item 2), which needs `Core` to carry its events with their
authentication.

## Output bases

There is one live base, for this checkout, of about 12 GB, which is over the programme's ~7 GB
guideline. It is the gate's output root, and holds the fetched library sources under `external/`
(links into Bazel's repository contents cache).

- The disposable worktrees' bases are expunged, and the worktrees are removed.

## Publication

Done at `c8eff20`, after CR-11.

- **Overrides.** The six libraries are `git_override`s at their published commits. Each commit
  equals GitHub `main` and the checkout the gate was built from. Only the toolchain, `rattle`, stays a local
  override (`../rattle/rattle`).
- **What the manifest binds:** every `bazel_dep`, each pin's commit and remote, and each fetched
  source's tree digest.
- **What attestation refuses** (`manifest_dependency_not_pinned`, `manifest_fetched_source_missing`):
  - any other local override;
  - a branch, a tag, a short commit or a non-https remote;
  - a dependency with neither an override nor a registry version;
  - a missing fetched source.
- **What the proof scan reads:** the libraries' fetched sources: 59 packages, the same coverage as
  before.
- **The profile check:** the launcher reads PROFILE.md only from a rattle-http checkout at the
  `rattle_http_shared` pin.
- **Published** on 21 December 2026 (`ee59a3e`, then documentation commits). A fresh clone from GitHub, with
  rattle-http at the pinned commit and Rattle beside it, reproduced the gate: three passes, the same
  `ca` and `enroll` hashes as above.
