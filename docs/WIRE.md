# F's wire format (stage 3, F-M3)

Owner: the A/F lead (worker S3). Written 20 December 2026 for F-R2 S1 ("freeze the wire contracts").
It fixes the bytes that `cat_wire` (routes, rendering) and `cat_dispatch` (`finish`, the one
finalization path) put on the wire, over E's HTTP/1.1 engines. Where it differs from PLAN.md §R or
a frozen rattle-http document, the frozen text wins and the difference is listed under
"Deviations and open items". Every example below is a line of `memrun`'s `show` (tests/memrun.py
checks the shapes; `Date` is shown as `DATE`, the nonces are fixture values).

BASE is the CA's origin, `https://cat.test:PORT` (memrun: `https://cat.test:41000`). The request
authority (`Host`) is `cat.test:PORT`.

## Routes

A request target is origin-form; the dispatcher routes on its exact bytes (`cat_wire::route`).
Indices are decimal without leading zeros, below 10^9 (`0` itself is allowed for an index).

| Target | Methods | Endpoint |
|---|---|---|
| `/directory` | GET, HEAD (HEAD answers the GET representation; E writes the head only) | directory |
| `/acme/new-nonce` | HEAD → 200, GET → 204 | newNonce |
| `/acme/new-account` | POST (`jwk`) | R1 |
| `/acme/new-order` | POST (`kid`) | R2 |
| `/acme/acct/{a}` | POST-as-GET | R3 |
| `/acme/acct/{a}/orders`, `…/orders?cursor=N` | POST-as-GET | R4 |
| `/acme/order/{o}` | POST-as-GET | R5 |
| `/acme/authz/{z}` | POST-as-GET | R6 |
| `/acme/chall/{c}` | POST-as-GET (R7) or POST of any JSON object (R8) | challenge |
| `/acme/order/{o}/finalize` | POST `{"csr":…}` | R10 |
| `/acme/cert/{k}` | POST-as-GET | R9 |

- The directory and newNonce refuse other methods with `405`, `Allow: GET, HEAD` and a
  `malformed` problem (D-A2: no POST-as-GET there). Every ACME resource refuses GET and HEAD with
  `405`, `Allow: POST` (ACME.md row 1).
- **Query strings.** Only the orders list takes one, and only `cursor=N` with N decimal, no
  leading zero and N > 0; any other query on that path, or a malformed N, is `400 malformed`
  before `authenticate` (its nonce is not consumed). A query on any other path is `404`. N's
  range (N < the visible orders' count) is checked only after A's R4 authorized the requester
  (an out-of-range N is then `400 malformed`), so no other account's count is disclosed.
- **The authenticated URL.** The URL that `authenticate` compares with the JWS `url` (ACME.md row
  9) is BASE followed by the request target's exact bytes, query included.
- An unknown path is `404 malformed` "no such resource", with a nonce.

## Responses

Every response leaves through `cat_dispatch::finish` (except the directory's), which writes the
fields in this order; rendering (`cat_wire::render`) decides only the typed head (`Head`: status,
media type, `Location`, `Link` up/next, `Allow`, `WWW-Authenticate`, `Cache-Control`), which has no
member that can name `Replay-Nonce`:

1. `Content-Type` (`application/json`, `application/problem+json`,
   `application/pem-certificate-chain`; none on an empty representation)
2. `Location` (newAccount, newOrder)
3. `Link: <BASE/directory>;rel="index"` (every response)
4. `Link: <AUTHZ>;rel="up"` (a challenge), `Link: <…?cursor=N>;rel="next"` (an orders page)
5. `Allow` (405), `WWW-Authenticate: ACME` (401), `Cache-Control: no-store` (newNonce)
6. `Replay-Nonce` — **exactly one, from one code path** (proved: `cat_dispatch::dispatch`
   `one_nonce`, `one_nonce_lost`); never on the directory; a failed nonce draw drops the
   response (`Dispatched::Dropped`), never a nonce-less reply
7. `Content-Length` (not on 204), `Date` (the connection's IMF-fixdate), `Connection: close`

These meet E's send predicates: one `Date`, `Connection: close` only, `Allow` on 405, an exact
`Content-Length`, bodies ≤ 65,536 bytes (the largest is the certificate chain, about 19.6 kB).

### Canonical examples

```
GET /directory
200 OK | Content-Type: application/json | Link: <BASE/directory>;rel="index" | Content-Length: 158 | Date: DATE | Connection: close
{"newNonce":"BASE/acme/new-nonce","newAccount":"BASE/acme/new-account","newOrder":"BASE/acme/new-order"}

HEAD /acme/new-nonce
200 OK | Link: <BASE/directory>;rel="index" | Cache-Control: no-store | Replay-Nonce: Og_I6k_SnXbOaSaHBpwQvw | Content-Length: 0 | Date: DATE | Connection: close

GET /acme/new-nonce
204 No Content | Link: <BASE/directory>;rel="index" | Cache-Control: no-store | Replay-Nonce: v-FojLuMSYUEOnMaTzVJHw | Date: DATE | Connection: close

POST /acme/new-account (new key)            [a known key: 200 OK, same Location and body]
201 Created | Content-Type: application/json | Location: BASE/acme/acct/0 | Link: <BASE/directory>;rel="index" | Replay-Nonce: … | Content-Length: 71 | …
{"status":"valid","orders":"BASE/acme/acct/0/orders"}

POST /acme/new-order
201 Created | Content-Type: application/json | Location: BASE/acme/order/0 | Link: … | Replay-Nonce: … | …
{"status":"pending","expires":"2025-12-20T17:00:15Z","identifiers":[{"type":"dns","value":"example.test"}],"authorizations":["BASE/acme/authz/0"],"finalize":"BASE/acme/order/0/finalize"}

POST /acme/authz/0 (POST-as-GET)
{"identifier":{"type":"dns","value":"example.test"},"status":"pending","expires":"2025-12-20T17:00:15Z","challenges":[{"type":"http-01","url":"BASE/acme/chall/0","status":"pending","token":"HA2w0448Dcqs8hpAl2e3ScTS6TW18Eh-wV4BT-xLcBw"}]}

POST /acme/chall/0 ({})                      [validated within the dispatch: AlwaysValid]
200 OK | Content-Type: application/json | Link: <BASE/directory>;rel="index" | Link: <BASE/acme/authz/0>;rel="up" | Replay-Nonce: … | …
{"type":"http-01","url":"BASE/acme/chall/0","status":"valid","token":"HA2w0448Dcqs8hpAl2e3ScTS6TW18Eh-wV4BT-xLcBw","validated":"2025-12-20T16:00:17Z"}

POST /acme/order/0/finalize                  [policy, signing and commit within the dispatch]
200 OK | …
{"status":"valid","expires":"2025-12-20T17:00:15Z","identifiers":[{"type":"dns","value":"example.test"}],"authorizations":["BASE/acme/authz/0"],"finalize":"BASE/acme/order/0/finalize","certificate":"BASE/acme/cert/0"}

POST /acme/acct/0/orders (POST-as-GET)
{"orders":["BASE/acme/order/0"]}

POST /acme/cert/0 (POST-as-GET)
200 OK | Content-Type: application/pem-certificate-chain | … | Content-Length: 19596 | …
-----BEGIN CERTIFICATE-----\n(leaf)…-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n(intermediate)…-----END CERTIFICATE-----\n
```

The order object has `certificate` only when `valid`, and `error` only when `invalid` with a
stored error (denial: `unauthorized` "issuance policy denied"; lost policy, signing or
preparation failure: `serverInternal` "internal error"; expiry stores none). The challenge has
`validated` only when `valid`, and `error` exactly when stored (`unauthorized` "challenge
validation failed"). Timestamps are RFC 3339 UTC, seconds, `Z`.

### Problems

`{"type":"urn:ietf:params:acme:error:NAME","detail":D}`, `application/problem+json`, with the fixed
details of PLAN.md §R:

| Source | Status, NAME, detail |
|---|---|
| row 1 (method) | 405 `malformed` "method not allowed", `Allow` |
| row 2 | 415 `malformed` "expected application/jose+json" |
| row 3 | 413 `malformed` "request too large" |
| rows 4, 5 (malformed nonce), 8, 12, a malformed orders query, A's R1/R2/R11 | 400 `malformed` "malformed request" |
| row 5 | 400 `badNonce` "bad or missing nonce" |
| row 6 | 400 `badSignatureAlgorithm` "only ML-DSA-65 is supported", plus `"algorithms":["ML-DSA-65"]` |
| row 7 | 400 `badPublicKey` "invalid account key" |
| row 9 (URL) | 401 `unauthorized` "URL mismatch", `WWW-Authenticate: ACME` (`Refusal::WrongUrl`, F-M5) |
| row 11 (signature) | 401 `unauthorized` "signature does not verify", `WWW-Authenticate: ACME` |
| row 10 | 400 `accountDoesNotExist` "no such account" |
| unknown resource (A) or path (F) | 404 `malformed` "no such resource" |
| ownership (H9) | 403 `unauthorized` "the account does not own this resource" |
| denial (P2) | 403 `unauthorized` "issuance policy denied" |
| finalize too early or late | 403 `orderNotReady` "the order is not ready" |
| CSR | 400 `badCSR` "CSR refused: " + `malformed`, `unsupported_profile`, `name_mismatch`, `key_prohibited`, `bad_signature`, `der_mismatch` |
| reserved or disallowed name | 400 `rejectedIdentifier` "this server issues only for example.test" |
| new-account key in another role | 400 `badPublicKey` "this key is in use for another purpose" |
| internal (capacity, lost policy, signing, preparation, overflow, CSR log full, the log) | 500 `serverInternal` "internal error" |

## Requests (what the client sends)

- Fields: `Host: cat.test:PORT`, `User-Agent: cat-memrun/1` (RFC 8555 §6.1; `enroll` will send
  its own product token), `Content-Type: application/jose+json` (POST), `Content-Length`,
  `Connection: close`; one request per connection.
- **Nonces.** 16 bytes from the nonce source (`OsNonces` live, `FixtureNonces` in fixtures),
  `Replay-Nonce` carries them as base64url without padding, 22 characters (canonical: the
  trailing bits are zero). The client always uses the nonce of the latest response; a missing
  one is fetched with `HEAD /acme/new-nonce`.
- **JWS.** C's flattened JSON serialization (rattle-jose, F-M5), through F's adapter
  `cat_jose_c::CJose` on both sides: the CA's `verify_jws`/`protected_nonce`, the client's
  `sign_jws`; the header's `nonce` is the `Replay-Nonce` text. The test-only `cat_jose_fixture`
  (not JSON, raw nonce bytes; never linked into `ca` or `enroll`) remains for the separate
  `memrun.py --fixture` run. C-CR4's integration cases are memrun's `c_cr4`: a duplicate `payload`
  is `400 malformed` with the nonce **not** consumed; an extra `header` member is `400 malformed`
  and a bad `alg` `400 badSignatureAlgorithm`, both with the nonce consumed.
- **Payloads** (ACME.md row 12; PLAN.md §R; CR-9 #4). Every non-empty payload is parsed by C's
  bounded JSON parser (`jose_json::parse`, proved equal to RFC 8259's subset: whitespace, member
  order and escapes as JSON allows; no numbers; duplicate names refused), and row 12 is read over
  the parsed events by `cat_wire::payloads::JsonPayloads`, the `cat_auth::Payloads` instance,
  proved equal to specs/Payloads.antt. POST-as-GET: the empty payload. newAccount for a new key:
  an object whose only member, if any, is `termsOfServiceAgreed` with a boolean (`contact`,
  `onlyReturnExisting` and unknown members are `malformed`). newAccount for a known key, and a
  challenge response: any JSON object, its members ignored (RFC 8555 §7.3.1, §7.5.1), but it must
  parse: no account path skips the payload parse. newOrder: exactly
  `{"identifiers":[{"type":"dns","value":NAME}]}`, the inner members in either order, anything
  else refused. finalize: exactly `{"csr":TEXT}`, TEXT canonical base64url without padding (C's
  `decode_url`). F's client encodes them with `cat_wire::encode::JsonEncoder` (its
  `PayloadEncoder`; newAccount sends `{"termsOfServiceAgreed":true}`).
- **Challenge token.** 32 bytes (two nonce-source draws), base64url, 43 characters. The **key
  authorization** (`token "." b64url(SHA-256(JWK thumbprint input))`, 87 characters) is C's
  `jose_thumb::key_authorization` of the account key, computed by the dispatcher for each
  validation (`Ca::key_authorization`); memrun's `keyauth` checks it equals the client's. The
  simulated validation policy (`Validation::AlwaysValid`/`AlwaysInvalid`, D-A1) does not use it.
- **Encodings and fingerprints.** base64url and strict PEM are C's (`jose_b64`, `jose_pem`); the
  client's chain check is C's `decode_chain`, then at most 22,528 bytes and exactly two
  certificates (`cat_wire::pem::PemDecoder`, proved). Fingerprints are SHA-256 (C's `sha2::sha256`,
  rattle-sha2 `sha256`).

## Pagination (CR-2)

The account's orders that are not `invalid`, in creation order, 16 per page. Tested
(tests/memrun.py `pages_16`, `pages_17`, `pages_256`): 16 owned orders → one page, no `next`;
17 → 16 URLs and `Link: <BASE/acme/acct/0/orders?cursor=16>;rel="next"`, then 1 URL and no
`next`; 256 → 16 pages, the last at `cursor=240`, and a 257th order is `500 serverInternal`
(`max_orders`); `?cursor=0`, `?cursor=016`, `?cursor=x`, `?cursor=17` with 17 orders and
`?cursor=256` with 256 are `400 malformed`; another account's page is `403` whatever its cursor.

## The transition record's bound (PROFILE "Size limits": the run fails, aborted)

The dispatcher keeps serving after its per-run transition record reaches 256 entries
(`Ca::trail_overflowed()`, proved; `memrun`'s pagination scenario makes more than 256 transitions),
and the abort is realised at the `ca` driver: when the record has overflowed, `ca` writes no
observations file, writes one line `aborted: acme trail overflow (256)` to its own log, and exits 1.
The launcher then refuses the run (`no_ca_observations`, `driver_exit_status ca=1`) and quotes the
last line of `ca.log`. The `outcome` record stays `enroll`'s alone. (CR-9 finding 14, the
orchestrator's ruling.)

## Injection points (in-memory harness only)

Per-point injection belongs to `memrun`, selected by its `config` line (there is no `--inject` flag); the `ca` driver injects only `response_delivery`, for the `lost_reply` scenario (ACME.md, CR-9).

Each fires once, on the operation named, and is then disarmed. Expected counters
(emitted/actions/successes/signatures/commits/acks of the finalize's operation) are ACME.md's;
tests/memrun.py checks each, with the transition count.

| Point | Operation | Fault | Reply | Counters |
|---|---|---|---|---|
| `before_authenticate` | finalize | dropped after HTTP parse, no response | none (I/O error); the same nonce then succeeds | 0, no transition |
| `after_nonce_invalidate` | finalize | rows 4–5 only (nonce consumed), dropped | none; the old nonce then `badNonce` with a fresh one; that succeeds | 0, no transition |
| `before_reservation` | finalize | `PolicyLost` | 500 | 0/0/0/0/0, no serial |
| `after_reservation` | finalize | `SignerDrop`, `SignNotExecuted` | 500 | 1/0/0/0/0, serial burned (A and B) |
| `after_signing` | finalize | signed, `SignExecuted`, `SignCompleted(Uncertain)` | 500, order `processing` | 1/1/1/0/0, acks 1 |
| `response_delivery` | finalize | reply produced after commit, not written | none; recovery by HEAD newNonce, order, cert | 1/1/1/1/1 |
| `challenge_validation` | challenge ack | `ChallengeResult(Invalid)` | 200, challenge `invalid` | authz and order `invalid` |

## The HTTPS adapter's exchanges and failure records (branch `roadmap`)

What changed on the wire side with HANDOFF items 8 and 9 (`docs/PROOFS.md` §F.1, eighth round):

- **The server's response.** E answers only a dispatched request (`ServerRead::respond`, E's
  `Dispatched` phase). Its queue is r's own serialization when E's encoder accepts r, and E's
  500 otherwise; `ca:http_server` and `enroll:http_server_origin` are credited only when TLS
  accepted the whole queue and it is r's serialization (`ServerWrite::responded`). E's own error
  responses (after a refused request or an EOF) are sent as before and credit nothing.
- **The client's response.** The response the ACME client and the health client act on is E's
  parse of the admitted stream (`ClientRead::answer`), given only once TLS has accepted the whole
  request and E has delivered; E's client never delivers on EOF, so no response is lost by this.
  A request E's encoder refuses is not sent (`Broken::Unencodable`, as before).
- **The health check.** The origin serves `cat_https::health_body()` ("rattle-cat ok" and a line
  feed); `enroll:health` and the `health` record's status and body digest are read from the
  proved answer (`ClientRead::health`).
- **Failure records.** `decided_by` and `category` are D2's proved failure origin
  (`failure_view`): `record`, `handshake_message`, `certificate` or `unknown`, with the side
  `client`, `server` or `unknown` (the transport's EOF), never inferred from an alert number
  (`docs/ACCEPTANCE.md`, "Every case").

## Deviations and open items

- **Status codes and reasons** are RFC 9110's; `413` is "Content Too Large".
