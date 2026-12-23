# Reproducing the results

Run the commands below from the root of a clean checkout named `rattle-cat`. The
[README](../README.md) has the short version. [HANDOFF.md](HANDOFF.md) records the gates
and executable hashes. To repeat the run at `b16d102`, use the pins below
and sibling rattle-http at `db9a61c`. For the earlier 23 December gate at `99b1144`, use [its pins](https://github.com/mikekelly/rattle-cat/blob/99b114483035a9befa37219cd295e7624d93c6e8/MODULE.bazel)
and sibling rattle-http at `db9a61c`. For the earlier gate at `7a95078`, use [its pins](https://github.com/mikekelly/rattle-cat/blob/7a950787720672963852f5cff30d10b5f2831150/MODULE.bazel)
and sibling rattle-http at `db9a61c`. The earlier gate at `aa21c53` used that same
profile checkout with earlier TLS and ML-DSA commits. To reproduce the 21 December 2026 run, use rattle-cat at
`4104c40` and sibling rattle-http at `bfbd2d4`. That run used rattle-tls `d565eac`.
Use the following pins for the current checkout and compare results only within a pin set.

## Library pins

Bazel fetches these libraries from GitHub using the full commits in
[`MODULE.bazel`](../MODULE.bazel). The root overrides also bind transitive dependencies.

| Module | Commit |
|---|---|
| `rattle_http_shared` | `db9a61c1eaf11a0dce33649e9496be0790ca571a` |
| `rattle_pki` | `c397699e8e8e5fb0b684b622d5660b69b40fd33e` |
| `rattle_http1` | `4f9274000793f3510a10e2b1c306f7c9340f4b89` |
| `rattle_jose` | `9c8db978c969e6a30785cb92b8c6140b9b7dd19c` |
| `rattle_tls` | `567e6298e11c144d9b6435052f9f78b94fbc1026` |
| `rattle_x25519mlkem768` | `c8c8d2d246a15495bbecc78ee3558d9aa4800c10` |
| `rattle_mlkem` | `fbf0383b2637807169bbbc6c19354f45c2ae088e` |
| `rattle_x25519` | `ea26aec2742b2e7912277d69ffac4de0197cc6a7` |
| `rattle_mldsa` | `5e0d88b5c39bbae434aeb791908c11a0920e0ad0` |
| `rattle_sha3` | `745f7592404bb44cf12e1ea9e576c299af7a7482` |
| `rattle_sha2` | `70a002959287cd83a1b39a1c555673dd54606d7e` |

## What a build needs

The toolchain is the only local override. Use a real sibling checkout at `../rattle`.
The manifest resolves the path to `../rattle/rattle` and rejects a symlink to a different
location with `manifest_toolchain_override_not_the_pinned_rattle`.

1. Clone [anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
   `../rattle`, and check out commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`.
2. Build it as its README says (`./bootstrap.sh` in `../rattle/rattle`). The compiler,
   `../rattle/rattle/build/rattle`, should have SHA-256
   `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`; the build manifest and the
   launcher refuse any other.

The host is x86-64 Linux; Bazel's version is in `.bazelversion`
([Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel` picks it up).

Machine-local Bazel settings (`--jobs`, a repository cache) go in an optional `user.bazelrc` next
to `.bazelrc`; it is ignored by git.

## `RATTLE_SLICE`

`acceptance/manifest.py` and `acceptance/run.py --provider command` refuse to run unless the
environment variable `RATTLE_SLICE` is set. Run them under
[rattle-http](https://github.com/mikekelly/rattle-http)'s `tools/slice-lock`, which sets it, or set
it yourself.

- The manifest generator only checks that the variable is set.
- The launcher refuses an empty value (`not_run_under_slice_lock`), and starts the two drivers with
  `nice -n 19 taskset -c "$RATTLE_SLICE"`. For the gate the value must therefore be a CPU list that
  `taskset` accepts on your machine, for example `0-3`.

`tools/b` is an optional helper: it checks the compiler's SHA-256, then runs `bazel` with its
arguments; if `RATTLE_CPUS` is set to a `taskset` CPU list and rattle-http is checked out as a
sibling, it runs Bazel through `../rattle-http/tools/slice-lock` on those CPUs. The commands below
use plain `bazel`.

## The gate's further inputs

The launcher reads the profile revision from `../rattle-http/docs/PROFILE.md`. The sibling
checkout must match the `rattle_http_shared` pin of the revision under test (currently
`db9a61c`) and have an unmodified `docs/PROFILE.md`. Otherwise the launcher reports
`profile_not_at_the_pinned_commit`. Its external checks need OpenSSL 3.5.5.

**Bazel outputs.** On a fresh checkout, first build the drivers to create `bazel-bin/` for the
trusted build log. With a disk cache, pass `--remote_download_outputs=all` to both builds.
The manifest needs the `.verdict` files as well as the top-level binaries. A missing verdict
produces `manifest: not built` even if the corresponding executable exists.

```sh
export RATTLE_SLICE=0-3   # choose a CPU list valid on this host
bazel build --remote_download_outputs=all //app/ca:ca //app/enroll:enroll
bazel build --remote_download_outputs=all //app/ca:ca //app/enroll:enroll > bazel-bin/cat-build.log 2>&1 &&
  python3 -I acceptance/manifest.py &&
  python3 -I acceptance/run.py --provider command --require-integration
```

## Commands

| Stage | Command (from the repository root) | Expected result | Remaining trust assumptions |
|---|---|---|---|
| Wave 0: trace shapes | `python3 -I acceptance/run.py` | `trace PASS; integration NOT SATISFIED` for `success`, `deny` and `lost_reply`. Two lines each: `required items crossed by checked code: 0/28`, `0/19` and `0/22` (the non-adapter items), and `required items observed by tested adapter code: 0/2`, `0/2` and `0/2` (`cases.ADAPTER_ITEMS`, the socket items; CR-10 1(c) as narrowed by CR-13 (a): the four HTTPS items are proved observations). Exit 0. | Everything: the fixtures are hand-specified traces with placeholder fingerprints |
| Wave 0: the integration gate on fixtures | `python3 -I acceptance/run.py --require-integration` | exit 1, because the provider is a fixture | — |
| Harness self-tests | `python3 -I tests/test_harness.py` | 173 tests OK (the S5 tests run OpenSSL against a local `openssl s_server` on 127.0.0.1). They include Astra's seven W0-R1 counterexamples and its W0-R2 examples (each with its schema-v3 counterpart), stand-in drivers run under the launcher that must never integrate, the build-manifest (B4) mismatches and the missing-manifest refusal, the exact lost-reply recovery under resource ids, the ordered transition sequences, orphan orders, response/delivery attribution (B5), connection records, claims (S4), and the OpenSSL checks against a live `openssl s_server` (S5). | The harness is test code, outside every theorem |
| ACME traces | `bazel build //cli:acmecli && python3 -I tests/acme_traces.py` | 34 traces, 497 checks | Fixture keys and clock |
| Stage 3 in memory | `bazel build //app/memrun:memrun && python3 -I tests/memrun.py` | 23 scenarios, 545 checks with the JOSE implementation | Test driver without sockets |
| Validate evidence | `python3 -I evidence/validate.py [--v1 \| --v3] FILE.json` | `valid (schema v3)`, or the first problem. Rejected values are never echoed. `--v3` (the launcher's path) refuses v1 evidence and `--v1` refuses v3. Schema v2 is retired and refused on every path (`--v2` exits 2); the archived CR-9 evidence was validated by the validator at rattle-cat `080745a`. | — |
| The mixed-chain recipe (S5) | `python3 -I acceptance/mixed_chain.py [--keep DIR]` | `mixed chain: pass`: OpenSSL 3.5.5 builds and verifies a chain of the profile's shape, and refuses another root and the wrong name | A-LAUNCH (OpenSSL is trusted test code) |
| Trusted build and manifest | Run the two builds and `python3 -I acceptance/manifest.py` as above | Exit 0 and a manifest at `bazel-bin/cat-build-manifest.json`. Exit 1 lists attestation failures. Exit 3 means a driver verdict is missing. | A-LAUNCH covers the trusted build and manifest generator |
| **Phase-1 gate** | `python3 -I acceptance/run.py --provider command --require-integration` with `RATTLE_SLICE` set | Three integration passes, with 28/28, 19/19 and 22/22 checked items respectively, 2/2 socket observations each and 5/5, 3/3 and 4/4 external checks. Every claim matches the matrix. Missing slice or manifest prevents launch. | THEOREM.md's ledger, including the assumptions in the [emitted claims](CLAIMS.md#claims-emitted-in-integration-evidence-cas-claims-record), A-TRANS, A-LAUNCH and Rattle's trusted base |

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
