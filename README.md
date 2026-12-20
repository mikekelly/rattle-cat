# rattle-cat

CA Testing: the tracer bullet of the [rattle-http](../rattle-http) programme, written in
[Rattle](https://github.com/anthropics/rattle). The scenario has four steps:

1. An ephemeral private ACME CA for `cat.test` issues an ML-DSA certificate over a
   post-quantum TLS 1.3 profile.
2. A second HTTPS server, `example.test`, serves with that credential.
3. A fresh authenticated connection gets `GET /health`.
4. The run leaves evidence of which boundaries it actually crossed with checked code.

**Status, 20 December 2026: Wave 0.**

- Present: the three acceptance cases, as checks over run evidence, and evidence schema v1 with its validator.
- Running against fixtures only: the harness. **No component is built, and no fixture can satisfy an integration case.**
- Not pushed.

The frozen design is in rattle-http's `docs/`. The theorem these cases test is
`docs/THEOREM.md`, and the observable ACME behaviour is in `docs/ACME.md`.

## Commands

| Stage | Command (from this directory) | Expected result now | Remaining trust assumptions |
|---|---|---|---|
| Wave 0: trace shapes | `python3 -I acceptance/run.py` | `trace PASS; integration NOT SATISFIED` for `success`, `deny` and `lost_reply`. `boundaries crossed by checked code: 0/14`. Exit 0. | Everything: the fixtures are hand-specified traces with placeholder fingerprints |
| Wave 0: the integration gate | `python3 -I acceptance/run.py --require-integration` | exit 1, because the provider is a fixture | — |
| Wave 0: harness self-tests | `python3 -I tests/test_harness.py` | 19 tests OK. Each plants one defect in a good trace and checks that it is refused. | The harness is test code, outside every theorem |
| Validate evidence | `python3 -I evidence/validate.py FILE.json` | `valid (schema v1)` or the first problem | — |
| Stage 5 (when F lands the drivers) | `python3 -I acceptance/run.py --provider command --require-integration` | three integration passes, each with 14/14 boundaries crossed by checked code. Today: `not built`, exit 3. | THEOREM.md's assumption ledger: H-MLDSA-*, H-MLKEM, A-ENT, A-CLK, A-TRANS, A-RES, A-KEY, A-BOOT, Rattle's trusted base |

Regenerate the fixtures with `python3 -I fixtures/make_fixtures.py`. The harness needs only
Python's standard library. Run it with `-I`.

## The three cases

| Case | What a run must show (`acceptance/cases.py`) |
|---|---|
| `success` (T5) | **Connections.** Every completed connection is the exact profile: 0x0304, 0x1302, 0x11ec, 0x0905, 0x0906, `http/1.1`. Every client connection has a validated identity equal to its SNI. Both `cat.test` and `example.test` are authenticated. **Issuance.** One `valid` order for `example.test`, with `sign_effects_emitted = sign_actions = signatures = commits = 1` under `approve`. **One certificate everywhere.** The same DER and SPKI SHA-256 at four points: the CA's commit, the ACME download, the origin's configuration, and the certificate that the health client validated. That SPKI is the client-generated key, and it differs from the account key. **Health.** The health connection is to the origin, authenticated by that leaf, and `GET /health` returns 200 with the known body. Bootstrap and enrolled serials are distinct. |
| `deny` (T5-deny) | **The order.** It is `deny`, its counters are 0/0/0/0, and it is `invalid` with no certificate. **No certificate anywhere.** No enrolled leaf, and no 200 from `/acme/cert/{id}`. **The refusal.** Finalize is refused with `403 unauthorized`, the intermediate has no ACME signing, and no second server started. |
| `lost_reply` (T5-lost) | **The loss.** `response_delivery` is injected on finalize, and exactly one finalize reply is undelivered. **The order.** It ends `valid` with 1/1/1/1. **Recovery.** After the loss there is a POST-as-GET poll of the order and a POST-as-GET download, no second successful finalize, and any repeated finalize is `403 orderNotReady`. **The certificate.** The recovered DER is identical to the committed DER. |

## Which boundaries a run crossed

The harness decides this from **where the evidence came from**, never from what the evidence
says about itself.

- **The fixture provider.** Every boundary counts as `fixture`. A fixture that claims `checked` is reported and ignored.
- **The command provider.** It runs the scenario in a fresh private directory, with `CAT_BIND=127.0.0.1`. A boundary counts as `checked` only when the evidence names a driver (`ca` or `enroll`) whose executable and verdict, hashed by the harness at that moment, match the SHA-256s that the evidence gives.
- **What blocks integration.** Fixture entropy or clocks, a dirty revision, an unbuilt driver, or any required boundary that is not `checked`.

The boundaries B1–B14 are defined in rattle-http `docs/THEOREM.md`. In phase 1 every case
requires all fourteen.

## Evidence schema v1

`evidence/schema-v1.json` implements INTERFACES.md I5.

- **An allowlist.** Every object is closed, every string has an exact pattern or enum, and every string is at most 64 characters. There is no free-text field.
- **What cannot be represented.** Private keys, seeds, `rnd`, JWS material, nonces, challenge tokens, key authorizations, traffic secrets, transcript hashes and HTTP bodies. The health body appears only as its SHA-256.
- **The validator.** It uses the standard library only, implements exactly the keywords that the schema uses, and refuses unknown keywords, duplicate JSON keys, and key names that suggest secret material.
- **What it cannot check.** Whether a fingerprint field really holds the SHA-256 of the public object it names. That is the evidence emitter's contract (F).

## Layout

| Path | Contents | Owner |
|---|---|---|
| `acceptance/` | `cases.py` (the three cases), `run.py` (providers and boundary attestation), `command.json` (the scenario command, to be filled in by F) | F |
| `evidence/` | `schema-v1.json`, `validate.py` | F |
| `fixtures/` | the generated traces and their generator | F |
| `tests/` | harness self-tests | F |
| `acme/` (Wave 1) | the ACME model twin and the checked transition function | A |
| `app/` (Waves 3–4) | binding, nonces, dispatcher, HTTPS adapter, and the `ca` and `enroll` drivers | F |

## Licence

MIT ([LICENSE](LICENSE)).
