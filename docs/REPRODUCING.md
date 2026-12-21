# Reproducing the results

How to build rattle-cat, run its checks and reproduce the phase-1 gate. The
[README](../README.md) has the short version. Paths are relative to the repository root; run every
command from there. The last recorded results (hashes, counts, pins) are in
[HANDOFF.md](HANDOFF.md#reproduce-the-last-result).

## What a build needs

The libraries come from GitHub by `git_override`, each pinned to a full commit in `MODULE.bazel`
(rattle-http's `shared/` as `rattle_http_shared`, rattle-pki, rattle-jose, rattle-tls,
rattle-http1, rattle-sha2). Building needs only one sibling checkout, the toolchain:
`../rattle/rattle`, Rattle at `3237c1496bb7566637d2bacf51c67d8c984d4e56` with its compiler built
(SHA-256 `f33002fb…47e0`). With it, `bazel build //app/ca:ca //app/enroll:enroll` fetches the pinned
libraries and reproduces the drivers; their SHA-256s are in `docs/HANDOFF.md`.

To set the toolchain up (Rattle publishes no binaries; its build takes hours):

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

The launcher reads the profile's revision from
`../rattle-http/docs/PROFILE.md`, and only from a rattle-http checkout at exactly the commit pinned
for `rattle_http_shared`, with `docs/PROFILE.md` unmodified (`profile_not_at_the_pinned_commit`
otherwise). Its external checks need OpenSSL 3.5.5.

**On a fresh clone,** `bazel-bin/` does not exist until the first build, so the trusted-build
command below cannot yet redirect its log there. Build the two drivers once first (`bazel build
//app/ca:ca //app/enroll:enroll`), then run the trusted build as written; its second run reuses the cache and records a completed log. This was checked by
reproducing the gate from fresh GitHub clones on 21 December 2026 (three passes, the same
driver hashes as `docs/HANDOFF.md`).

## Commands

| Stage | Command (from the repository root) | Expected result now | Remaining trust assumptions |
|---|---|---|---|
| Wave 0: trace shapes | `python3 -I acceptance/run.py` | `trace PASS; integration NOT SATISFIED` for `success`, `deny` and `lost_reply`. Two lines each: `required items crossed by checked code: 0/28`, `0/19` and `0/22` (the non-adapter items), and `required items observed by tested adapter code: 0/2`, `0/2` and `0/2` (`cases.ADAPTER_ITEMS`, the socket items; CR-10 1(c) as narrowed by CR-13 (a): the four HTTPS items are proved observations). Exit 0. | Everything: the fixtures are hand-specified traces with placeholder fingerprints |
| Wave 0: the integration gate on fixtures | `python3 -I acceptance/run.py --require-integration` | exit 1, because the provider is a fixture | — |
| Harness self-tests | `python3 -I tests/test_harness.py` | 172 tests OK (about 20 s; the S5 tests run OpenSSL against a local `openssl s_server` on 127.0.0.1). They include Astra's seven W0-R1 counterexamples and its W0-R2 examples (each with its schema-v3 counterpart), stand-in drivers run under the launcher that must never integrate, the build-manifest (B4) mismatches and the missing-manifest refusal, the exact lost-reply recovery under resource ids, the ordered transition sequences, orphan orders, response/delivery attribution (B5), connection records, claims (S4), and the OpenSSL checks against a live `openssl s_server` (S5). | The harness is test code, outside every theorem |
| Validate evidence | `python3 -I evidence/validate.py [--v1 \| --v3] FILE.json` | `valid (schema v3)`, or the first problem. Rejected values are never echoed. `--v3` (the launcher's path) refuses v1 evidence and `--v1` refuses v3. Schema v2 is retired and refused on every path (`--v2` exits 2); the archived CR-9 evidence was validated by the validator at rattle-cat `080745a`. | — |
| The mixed-chain recipe (S5) | `python3 -I acceptance/mixed_chain.py [--keep DIR]` | `mixed chain: pass`: OpenSSL 3.5.5 builds and verifies a chain of the profile's shape, and refuses another root and the wrong name | A-LAUNCH (OpenSSL is trusted test code) |
| Trusted build of the drivers, then their build manifest | `bazel build //app/ca:ca //app/enroll:enroll > bazel-bin/cat-build.log 2>&1 && python3 -I acceptance/manifest.py` (with `RATTLE_SLICE` set; see "`RATTLE_SLICE`" above) | exit 0 and `manifest: wrote bazel-bin/cat-build-manifest.json`. Exit 1 lists why the build cannot be attested; exit 3 when a driver is not built. | A-LAUNCH: the manifest is as trustworthy as the build step that writes it |
| **Phase-1 gate** | `python3 -I acceptance/run.py --provider command --require-integration` (with `RATTLE_SLICE` set) | Three integration passes. Each prints `required items crossed by checked code: 28/28`, `19/19` and `22/22`, and `required items observed by tested adapter code: 2/2`, `2/2` and `2/2`: every required non-adapter item crossed by checked code and every required adapter item (`cases.ADAPTER_ITEMS`, the two socket items) observed by tested adapter code, never counted as checked (their flags come from the tested socket loop, CR-10 ruling 1(c); the four HTTPS items are proved observations of `cat_https`, CR-13 (a)). (The published gate, before CR-13, printed 24/24, 17/17, 20/20 and 6/6, 4/4, 4/4; on this branch the gate's result at the `roadmap` pins is in `docs/HANDOFF.md`.) Each has every claim matching the claims matrix (none `open`), and every external check passed; the result is archived with the merged evidence, the manifest and the build log (`docs/HANDOFF.md`). Without `RATTLE_SLICE` or a matching build manifest it refuses before launch, and no driver starts. Every invocation archives its result (below). | THEOREM.md's ledger: H-WRAP-*, H-TAKEONCE, H-MLDSA-*, H-MLKEM, A-ENT, A-CLK, A-TRANS, A-RES, A-KEY, A-BOOT, A-RUN, A-LAUNCH and Rattle's trusted base |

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
