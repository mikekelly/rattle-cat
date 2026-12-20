# rattle-cat

CA Testing: the tracer bullet of the [rattle-http](../rattle-http) programme, written in
[Rattle](https://github.com/anthropics/rattle). The scenario has four steps:

1. An ephemeral private ACME CA for `cat.test` issues an ML-DSA certificate over a
   post-quantum TLS 1.3 profile.
2. A second HTTPS server, `example.test`, serves with that credential.
3. A fresh authenticated connection gets `GET /health`.
4. The run leaves evidence of which boundaries it actually crossed with checked code.

**Status, 20 December 2026: Wave 0.**

- Present: the three acceptance cases, as correlated checks over run evidence; evidence schema v1 with its validator; and the launcher that will run the real drivers.
- Running against fixtures only: the harness. **No component is built, and no fixture can satisfy an integration case.**
- Not pushed.

The frozen design is in rattle-http's `docs/`. The theorem these cases test is
`docs/THEOREM.md`, and the observable ACME behaviour is in `docs/ACME.md`.

## Commands

| Stage | Command (from this directory) | Expected result now | Remaining trust assumptions |
|---|---|---|---|
| Wave 0: trace shapes | `python3 -I acceptance/run.py` | `trace PASS; integration NOT SATISFIED` for `success`, `deny` and `lost_reply`. `required items crossed by checked code: 0/30`, `0/21` and `0/24`. Exit 0. | Everything: the fixtures are hand-specified traces with placeholder fingerprints |
| Wave 0: the integration gate on fixtures | `python3 -I acceptance/run.py --require-integration` | exit 1, because the provider is a fixture | — |
| Harness self-tests | `python3 -I tests/test_harness.py` | 36 tests OK. They include Astra's seven W0-R1 counterexamples and its W0-R2 examples, and stand-in drivers run under the launcher that must never integrate. | The harness is test code, outside every theorem |
| Validate evidence | `python3 -I evidence/validate.py FILE.json` | `valid (schema v1)`, or the first problem. Rejected values are never echoed. | — |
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
  with each order's final status.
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
| `lost_reply` (T5-lost) | `response_delivery` injected on finalize. One valid order at 1/1/1/1/1. Exactly one finalize, undelivered. After it, in order: a fresh nonce, a POST-as-GET of the order, and a POST-as-GET of the certificate. No further finalize. The recovered DER is identical to the committed DER. The endpoint is the download, not health. |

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
  that process's executable lies inside a Bazel output tree. Otherwise the item is
  `unattested` or `not_crossed`.
- **The pathname check is a placeholder.** It is replaced by a build manifest, an F obligation
  from W0-3 in rattle-http `docs/WORKSTREAMS.md`.
- **Provenance and slices.** The compiler digest must equal the pinned Rattle compiler's. The
  launcher must run under `slice-lock`, whose `RATTLE_SLICE` it inherits.
- **What stays trusted.** The launcher, the Bazel output, Python and OpenSSL are trusted test
  code (THEOREM.md A-LAUNCH).

THEOREM.md lists each scenario's required items and external checks.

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
