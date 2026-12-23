# rattle-cat

CA Testing (CAT) runs an ephemeral private ACME certificate authority and an enrolment client.
Both use [Rattle](https://github.com/anthropics/rattle), a Rust dialect with proofs checked by
AnTT. This is the end-to-end demonstration for the
[rattle-http](https://github.com/mikekelly/rattle-http) programme.

1. An ephemeral private ACME CA for `cat.test` issues an ML-DSA certificate (an ML-DSA-65 leaf)
   over a post-quantum TLS 1.3 profile (`TLS_AES_256_GCM_SHA384`, X25519MLKEM768, ML-DSA
   signatures).
2. A second HTTPS server, `example.test`, serves with that credential.
3. A fresh authenticated connection carries a `GET /health` request.
4. The launcher records which operations crossed checked code and which socket observations
   came from the tested adapter.

The ACME lifecycle follows RFC 8555 within the programme's frozen profile
([PROFILE.md](https://github.com/mikekelly/rattle-http/blob/main/docs/PROFILE.md)). The code was
written for this programme from the standards and that frozen design. It is assembled from
[rattle-pki](https://github.com/mikekelly/rattle-pki),
[rattle-jose](https://github.com/mikekelly/rattle-jose),
[rattle-tls](https://github.com/mikekelly/rattle-tls),
[rattle-http1](https://github.com/mikekelly/rattle-http1) and rattle-http's shared crate, each
pinned to a commit.

**Research use only.** This test CA simulates challenge validation for two reserved names. It
has had no audit and makes no constant-time or secret-erasure claims.

## At a glance

The launcher checks the `ca` and `enroll` executables against the trusted build manifest, runs
three scenarios and checks their schema-v3 evidence. Each emitted claim must match the
[claims matrix](acceptance/claims-matrix.json) in status, review and hypotheses.

**Recorded gate on 23 December 2026.** All three scenarios passed at
[`99b1144`](https://github.com/mikekelly/rattle-cat/commit/99b114483035a9befa37219cd295e7624d93c6e8)
with the [pins at that revision](https://github.com/mikekelly/rattle-cat/blob/99b114483035a9befa37219cd295e7624d93c6e8/MODULE.bazel), including
TLS `0d2f9d0`, HTTP/1.1 `4f92740` and ML-DSA `4bba3e0`.
[HANDOFF.md](docs/HANDOFF.md) records the inputs and executable hashes for each run.

| Case | Checked items | Tested socket observations | External checks |
|---|---:|---:|---:|
| `success` | 28/28 | 2/2 | 5/5 |
| `deny` | 19/19 | 2/2 | 3/3 |
| `lost_reply` | 22/22 | 2/2 | 4/4 |

The checked items include four [HTTPS observations](docs/ACCEPTANCE.md#which-boundary-items-a-run-crossed)
where required. The server reports a completed response, the client reports a parsed reply
and the health check requires status 200 and the exact expected body. The two servers use
the same checked predicate. The drivers' transcription of those results and the connection
ordering remain tested. The external checks use OpenSSL 3.5.5 against the CA in all cases,
the origin on success and the downloaded chain whenever one was issued.

### What the proofs cover

- **ACME model.** The safety laws H1–H12 hold for every configuration and finite input sequence
  of the AnTT model. The checked `transition` implements its `step`. The laws include at most
  one signature per operation and order, unique issuer and serial pairs, no second signing
  after an uncertain outcome, and no `Sign` under a denying policy. The model also proves
  exact sign-event accounting and RETRY for timed inputs.
- **Integration.** Component proofs cover the nonce store, signer relation, refusal isolation,
  policy preservation within a CA, certificate responses to authenticated owners, and
  issuance over a model history. The client finalizes at most once and follows a prefix of
  the recovery sequence after a lost reply. The [claims tables](docs/CLAIMS.md) give the
  precise contracts, including the assumptions for authentication, fingerprints and I-3.
- **Tested only.** The complete implications I-1, I-2, I-4, I-5, I-6 and I-7, the two-request
  `badNonce` retry, general wire rendering, stage 3 in memory and the gate itself retain
  this status. For an authenticated certificate request, a 200 carries the owner's exact
  committed chain. Covering every 200 at a raw certificate URL and linking a model finalize
  to its actual authenticated dispatch remain open.
- **Reviewed.** T5, T5-deny, T5-lost, I-8, I-9, I-D, I-L and I-R are paper arguments.
  The original programme review and re-review both returned "Does not conform".
  [REVIEWS.md](docs/REVIEWS.md) and [HANDOFF.md](docs/HANDOFF.md) record the responses.
  The review identifier in evidence refers to that historical review.

The [assumption ledger](https://github.com/mikekelly/rattle-http/blob/935ce40cd5472c8e1a3879c0a9a06ccf738dc525/docs/THEOREM.md)
retains three implementation refinements. For **R-TLS-HIST**, the owners now
link both handshake directions to one completion, with the outgoing bytes
split between acknowledged writes and the remaining queue. The completing
state must be running with writes open. Exact step refinement remains open.
For **R-APP**, the [connection proof](docs/PROOFS.md#f1-eleventh-round-connection-history)
covers the owned engines, network buffer operations and paired exchange under
the documented framing, transport and HTTP conditions. The live Rust driver
still has to establish those conditions on each connection. **R-POLICY** conditions T5-deny and I-D. Policy
preservation is proved for each `Ca`, while the driver's use of the same bootstrapped instance
throughout a run rests on inspection. See the [open obligations](docs/HANDOFF.md#first-open-proof-obligations)
for the remaining work.

## Quick start

**Without a build.** The harness uses Python's standard library. Its external checks require
OpenSSL 3.5.5.

```sh
python3 -I acceptance/run.py        # the three cases on fixtures: "trace PASS; integration NOT SATISFIED"
python3 -I tests/test_harness.py    # the launcher's and the evidence validator's self-tests: 173 tests, OK
```

Integration requires the built drivers. Fixtures exercise the trace checks only.

**With a build.** Use an x86-64 Linux host and build Rattle's compiler from source.

1. Clone [anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
   `../rattle`, and check out commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`. Use a real
   sibling checkout. A symlink to a toolchain elsewhere fails the manifest check.
2. Build it as its README says (`./bootstrap.sh` in `../rattle/rattle`). The compiler,
   `../rattle/rattle/build/rattle`, should have SHA-256
   `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.

Use [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel` to fetch the libraries
from GitHub at the commits pinned in `MODULE.bazel` and build the targets.

```sh
# The ACME model: the twin, its laws, the proved transition and its driver. Exit 0: the proofs check.
bazel build //acme/twin:cat_acme_twin //acme/laws:cat_acme_laws //acme/model:cat_acme //cli:acmecli
python3 -I tests/acme_traces.py          # PASS: 34 traces, 497 checks
python3 -I tests/mutations.py --check    # every planted bug's patch still matches exactly once

# The integration: the ca and enroll drivers, and stage 3 in memory.
bazel build //app/ca:ca //app/enroll:enroll //app/memrun:memrun
python3 -I tests/memrun.py               # 23 scenarios, 545 checks
```

**The phase-1 gate.** Run it in a clean checkout named `rattle-cat`, with OpenSSL 3.5.5 and
a sibling [rattle-http](https://github.com/mikekelly/rattle-http) checkout at the exact
`rattle_http_shared` pin (`db9a61c`). The launcher reads its `docs/PROFILE.md`.
With a Bazel disk cache, use `--remote_download_outputs=all` so the manifest can read both
`.verdict` files.

```sh
export RATTLE_SLICE=0-3   # choose CPUs available on this host
bazel build --remote_download_outputs=all //app/ca:ca //app/enroll:enroll  # creates bazel-bin/
bazel build --remote_download_outputs=all //app/ca:ca //app/enroll:enroll > bazel-bin/cat-build.log 2>&1 &&
  python3 -I acceptance/manifest.py &&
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

The launcher runs the drivers and produces a record that the validator can check.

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
| [docs/HANDOFF.md](docs/HANDOFF.md) | Recorded gate results with their pins and executable hashes, the dispositions of the final review and re-review (CR-9, CR-10, CR-11), and the [open proof obligations](docs/HANDOFF.md#first-open-proof-obligations) |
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
