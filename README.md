# rattle-cat

CA Testing ("CAT"): an ephemeral private ACME certificate authority, `cat.test`, and the enrolment
client that obtains a certificate from it, written in
[Rattle](https://github.com/anthropics/rattle) (a Rust dialect whose programs carry
machine-checked proofs, checked by its proof assistant AnTT). It is the tracer bullet of the
[rattle-http](https://github.com/mikekelly/rattle-http) programme: one end-to-end run through
post-quantum HTTPS, with a record of which steps ran proved code.

The scenario has four steps:

1. An ephemeral private ACME CA for `cat.test` issues an ML-DSA certificate (an ML-DSA-65 leaf)
   over a post-quantum TLS 1.3 profile (`TLS_AES_256_GCM_SHA384`, X25519MLKEM768, ML-DSA
   signatures).
2. A second HTTPS server, `example.test`, serves with that credential.
3. A fresh authenticated connection gets `GET /health`.
4. The run leaves evidence of which boundaries it actually crossed with checked code, and which
   it only observed through the tested HTTPS and socket adapter.

The ACME lifecycle follows RFC 8555 within the programme's frozen profile
([PROFILE.md](https://github.com/mikekelly/rattle-http/blob/main/docs/PROFILE.md)). The code was
written for this programme from the standards and that frozen design. It is assembled from
[rattle-pki](https://github.com/mikekelly/rattle-pki),
[rattle-jose](https://github.com/mikekelly/rattle-jose),
[rattle-tls](https://github.com/mikekelly/rattle-tls),
[rattle-http1](https://github.com/mikekelly/rattle-http1) and rattle-http's shared crate, each
pinned to a commit.

**Status:** research code, not audited. No constant time and no erasure of secrets are claimed,
challenge validation is simulated, and this is a test CA for two reserved names, not a CA for real
use. The end-to-end theorem is a reviewed paper argument over parts that are proved, parts that
are tested only, and three open refinements: read [the claims](docs/CLAIMS.md) before relying on
anything here.

**Update, 21 December 2026 (later the same day).** Work since publication is merged here: the
dispatcher's run invariant in part (refusal isolation, the launch-selected policy, and the
postconditions behind I-5 and I-6), I-7's refusal side, and an HTTPS adapter that rests on new
theorems in rattle-http1 and rattle-tls. The gate passed again at `4104c40`, with four of the six
HTTPS and socket items now crossed by checked code (28/28, 19/19 and 22/22 checked; 2/2 observed
by the adapter in each case). The summary below and [the claims](docs/CLAIMS.md) emitted in
evidence still give the statuses of the published review round, because rattle-http's THEOREM.md
has not yet been revised; [HANDOFF.md](docs/HANDOFF.md) records what is proved now, what is
still open, and the gate's result. No review has read this state.

## At a glance

**The end-to-end result.** After a trusted build of the two drivers, `ca` and `enroll`, a launcher
(`acceptance/run.py`) checks that they are exactly what the build manifest attests (every
dependency's pinned commit and fetched source, the compiler, the proof configuration). It then
runs three scenarios (`success`, `deny`, `lost_reply`), and accepts a run only if its evidence
(schema v3) passes the case checks and every emitted claim equals the claims matrix. The phase-1
gate passed all three scenarios at the published pins on 21 December 2026
([HANDOFF.md](docs/HANDOFF.md)), and was reproduced from fresh GitHub clones the same day.

What that result rests on, in the status words of the [claims tables](docs/CLAIMS.md):

- **Proved** (the ACME model, `acme/`): the safety laws H1–H12 over an AnTT twin of the ACME
  lifecycle, for every configuration and every finite input sequence, and a Rattle `transition`
  proved equal to the twin's `step`. Among them: at most one signature per operation and per
  order, unique `(issuer, serial)` pairs, no re-signing after an uncertain outcome, no `Sign`
  effect under a denying policy, ownership checked before any status, and orders that name exactly
  the allowed name. RETRY is proved for A's timed inputs only.
- **Proved** (parts of the integration, `app/`): the nonce store; the signer's relation; the
  dispatcher's clauses exactly as listed (not its full run invariant); the client's "at most one
  finalize" and its prefix safety after a lost reply; the HTTPS adapter's read and write relations
  as stated in `app/https/specs/`.
- **Proved, given** named hypotheses: `authenticate` (given C's instance), SHA-256 fingerprints
  (given H-SHA256), and the emitted implication I-3 (given H-WRAP-VERIFY).
- **Reviewed**, not proved: the composition theorems T5, T5-deny and T5-lost, and the implications
  I-8, I-9, I-D, I-L and I-R. They are paper arguments, conditional on the open refinements below
  and on the hypotheses of the assumption ledger, over implications several of which are tested
  only.
- **Tested only**: the implications I-1, I-2, I-4, I-5, I-6 and I-7, the `badNonce` retry
  composition, the connection ordering (`app/https/src/conn.rs`), the wire rendering, the
  in-memory stage-3 run and the gate itself. The six HTTPS and socket boundary items are "observed
  by tested adapter code", never counted as checked.
- **Open refinements** (rattle-http's
  [THEOREM.md](https://github.com/mikekelly/rattle-http/blob/main/docs/THEOREM.md), assumption
  ledger):
  - **R-TLS-HIST**: the concrete TLS connection's history (this connection's transcript, keys and
    validation time);
  - **R-APP**: the association of authenticated application bytes with requests and responses on
    that connection;
  - **R-POLICY**: that the policy selected at launch is preserved across the run. It also
    conditions T5-deny and I-D.

  The other open items (the dispatcher's run invariant, the account-key association, exact
  sign-event accounting and more) are listed in order in
  [HANDOFF.md](docs/HANDOFF.md#first-open-proof-obligations).
- **Interoperability**: in each gate run the launcher has OpenSSL 3.5.5 connect to both servers
  with `s_client` and verify the downloaded chain, and records what OpenSSL reported (5/5, 3/3 and
  4/4 external checks in the last gate). Nothing is claimed beyond those checks.
- **Reviews**: the final programme review by Astra 6.3 (GPT-6.3) and its re-review both returned
  "Does not conform". The claims above are as narrowed and fixed in response (rulings CR-9, CR-10
  and CR-11); the dispositions are in [HANDOFF.md](docs/HANDOFF.md) and
  [REVIEWS.md](docs/REVIEWS.md).

## Quick start

**Without a build.** The harness needs only Python's standard library, and OpenSSL 3.5.5 for its
external checks:

```sh
python3 -I acceptance/run.py        # the three cases on fixtures: "trace PASS; integration NOT SATISFIED"
python3 -I tests/test_harness.py    # the launcher's and the evidence validator's self-tests: 172 tests, OK
```

A fixture can never satisfy an integration case; that needs the built drivers.

**With a build.** You need an x86-64 Linux host and Rattle's compiler built from source (Rattle
publishes no binaries; its build takes hours):

1. Clone [anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
   `../rattle`, and check out commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`.
2. Build it as its README says (`./bootstrap.sh` in `../rattle/rattle`). The compiler,
   `../rattle/rattle/build/rattle`, should have SHA-256
   `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.

The libraries are fetched from GitHub at the commits pinned in `MODULE.bazel`. Then, with
[Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
# The ACME model: the twin, its laws, the proved transition and its driver. Exit 0: the proofs check.
bazel build //acme/twin:cat_acme_twin //acme/laws:cat_acme_laws //acme/model:cat_acme //cli:acmecli
python3 -I tests/acme_traces.py          # PASS: 34 traces, 497 checks
python3 -I tests/mutations.py --check    # every planted bug's patch still matches exactly once

# The integration: the ca and enroll drivers, and stage 3 in memory.
bazel build //app/ca:ca //app/enroll:enroll //app/memrun:memrun
python3 -I tests/memrun.py               # 23 scenarios, 523 checks
```

**The phase-1 gate.** It also needs a sibling checkout of
[rattle-http](https://github.com/mikekelly/rattle-http) at exactly the commit pinned for
`rattle_http_shared` (the launcher reads the profile's revision from its `docs/PROFILE.md`), a
clean tree, and OpenSSL 3.5.5.

```sh
export RATTLE_SLICE=0-3   # the CPUs the drivers are pinned to; see below
bazel build //app/ca:ca //app/enroll:enroll        # once, so that bazel-bin/ exists
bazel build //app/ca:ca //app/enroll:enroll > bazel-bin/cat-build.log 2>&1 && python3 -I acceptance/manifest.py
python3 -I acceptance/run.py --provider command --require-integration
```

A successful gate prints three integration passes: `required items crossed by checked code:
28/28`, `19/19` and `22/22`, and `required items observed by tested adapter code: 2/2`, `2/2` and
`2/2`. Without a matching build manifest the launcher refuses before any driver starts.

The manifest generator and the launcher refuse to run unless `RATTLE_SLICE` is set: run them under
rattle-http's `tools/slice-lock`, which sets it, or set it yourself. The launcher passes the value
to `taskset -c` when it starts the drivers, so for the gate it must be a CPU list valid on your
machine. `tools/b` is an optional helper that checks the compiler's SHA-256 before running Bazel
(and, when `RATTLE_CPUS` is set, runs it through rattle-http's `slice-lock` on those CPUs).

Every command, its expected output and its trust assumptions are in
[docs/REPRODUCING.md](docs/REPRODUCING.md).

## Using it

rattle-cat is a demonstration, not a library. The pieces you can run:

| Command | What it does |
|---|---|
| `python3 -I acceptance/run.py [--provider fixture\|command] [--case all\|success\|deny\|lost_reply] [--require-integration] [--report OUT.json] [--keep]` | Runs the acceptance cases and reports which boundary items each run crossed |
| `python3 -I evidence/validate.py [--v1 \| --v3] FILE.json` | Validates an evidence file: `valid (schema v3)`, or the first problem |
| `python3 -I acceptance/mixed_chain.py [--keep DIR]` | Has OpenSSL 3.5.5 build and verify a chain of the profile's shape: `mixed chain: pass` |
| `bazel-bin/app/ca/ca`, `bazel-bin/app/enroll/enroll` | The drivers; the launcher starts them ([driver protocol](docs/ACCEPTANCE.md#driver-protocol-for-f)) |

## Documentation

| Document | Contents |
|---|---|
| [docs/CLAIMS.md](docs/CLAIMS.md) | The full claims tables: [the ACME model](docs/CLAIMS.md#workstream-a-the-acme-model-wave-1) (H1–H12, what is not claimed), [the integration](docs/CLAIMS.md#workstream-f-cat-integration-waves-34), and the [claims emitted in integration evidence](docs/CLAIMS.md#claims-emitted-in-integration-evidence-cas-claims-record) with their hypotheses |
| [docs/REPRODUCING.md](docs/REPRODUCING.md) | What a build needs, `RATTLE_SLICE`, the [command table](docs/REPRODUCING.md#commands) with expected results, the gate archive, the harness's mutation check |
| [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md) | [The three cases](docs/ACCEPTANCE.md#the-three-cases), [which boundary items a run crossed](docs/ACCEPTANCE.md#which-boundary-items-a-run-crossed), the [build manifest](docs/ACCEPTANCE.md#build-manifest-b4), the [driver protocol](docs/ACCEPTANCE.md#driver-protocol-for-f) and [evidence schema v3](docs/ACCEPTANCE.md#evidence-schema-v3) |
| [docs/HANDOFF.md](docs/HANDOFF.md) | The last gate result with pins and executable hashes, the dispositions of the final review and re-review (CR-9, CR-10, CR-11), and the [open proof obligations](docs/HANDOFF.md#first-open-proof-obligations) |
| [docs/PROOFS.md](docs/PROOFS.md) | Proof records: the theorems, and every planted bug with the declaration that refused it |
| [docs/REVIEWS.md](docs/REVIEWS.md) | The independent reviews (Astra 6.3), their verdicts and dispositions |
| [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) | The review of the twin against RFC 8555 and the frozen ACME design |
| [docs/WIRE.md](docs/WIRE.md) | The wire format: routes, responses, problems, pagination, injection points, deviations |
| [docs/PLAN.md](docs/PLAN.md), [docs/PLAN-F.md](docs/PLAN-F.md) | The plans for the ACME model (A) and the integration (F), with their revisions |
| [evidence/SCHEMA-V3.md](evidence/SCHEMA-V3.md) | Evidence schema v3 and what changed from v2 |

The frozen design is in rattle-http's `docs/`. The theorem these cases test is
[THEOREM.md](https://github.com/mikekelly/rattle-http/blob/main/docs/THEOREM.md), and the
observable ACME behaviour is in
[ACME.md](https://github.com/mikekelly/rattle-http/blob/main/docs/ACME.md). Records in this
repository that cite `THEOREM.md`, `ACME.md`, `INTERFACES.md`, `PROFILE.md`, `CONVENTIONS.md` or
`WORKSTREAMS.md` mean those files. Source comments that cite a README section ("Driver protocol",
"Build manifest", "Claims emitted in integration evidence") mean the sections now in the documents
above.

## Status of the two workstreams

**21 December 2026: phase 1 integration (A and F), after the final fix rounds CR-9 and CR-10.**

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

## Layout

| Path | Contents | Owner |
|---|---|---|
| `acceptance/` | `cases.py` (the three cases, required items, claims and external checks), `run.py` (fixture provider and launcher), `manifest.py` (B4), `mixed_chain.py` (the S5 recipe), `command.json` (the launcher's configuration) | F |
| `evidence/` | `schema-v3.json`, `SCHEMA-V3.md` (its change requests), `validate.py`; `schema-v1.json` for old records | F |
| `fixtures/` | generated schema-v3 traces and their generator; `v1-success.json`, the last v1 trace | F |
| `tests/` | harness self-tests | F |
| `tools/b` | an optional Bazel helper (compiler check; `slice-lock` when `RATTLE_CPUS` is set) | F |
| `acme/` (Wave 1) | the ACME model twin and the checked transition function | A |
| `app/` (Waves 3–4) | binding, nonces, dispatcher, signer, HTTPS adapter, and the `ca` and `enroll` drivers | F |

## Related projects

- [rattle-crypto](https://github.com/mikekelly/rattle-crypto): the index of the verified
  cryptography these repositories build on, and the method.
- [rattle-http](https://github.com/mikekelly/rattle-http): the programme's hub, with the frozen
  design documents and the shared crate `rattle_http_shared`.
- The libraries this repository assembles:
  [rattle-pki](https://github.com/mikekelly/rattle-pki) (workstream B),
  [rattle-jose](https://github.com/mikekelly/rattle-jose) (C),
  [rattle-tls](https://github.com/mikekelly/rattle-tls) (D),
  [rattle-http1](https://github.com/mikekelly/rattle-http1) (E) and
  [rattle-sha2](https://github.com/mikekelly/rattle-sha2).
- The cryptographic modules pinned in `MODULE.bazel`:
  [rattle-mldsa](https://github.com/mikekelly/rattle-mldsa),
  [rattle-mlkem](https://github.com/mikekelly/rattle-mlkem),
  [rattle-sha3](https://github.com/mikekelly/rattle-sha3),
  [rattle-x25519](https://github.com/mikekelly/rattle-x25519) and
  [rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768).

## Licence

MIT ([LICENSE](LICENSE)). [NOTICE](NOTICE) lists the material taken from Rattle (toolchain
settings), which is under the Apache License 2.0 (`third_party/rattle/`).
