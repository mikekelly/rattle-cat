# Evidence schema v3 (F-CR6, CR-9, CR-10, CR-11, CR-13)

**CR-13 (a) and (b), 23 December 2026.** The HTTPS observations and TLS failure
origins below use existing v3 values. The [schema](schema-v3.json),
[validator](validate.py), required items per case and claim statuses are unchanged.

`evidence/schema-v3.json` is current; `evidence/validate.py` accepts schema v1 (old records) and
v3, and refuses v2. Schema v2 is retired: CR-9 added required fields without changing the version,
which rattle-http docs/CONVENTIONS.md, "Changing a frozen document" item 3, does not allow ("A
change to I5, including any change to its required fields, bumps `schema_version`").
The archived CR-9 evidence was validated by the validator at rattle-cat `080745a`.

## Current observations (CR-13)

**(a) HTTPS.** An item leaves `ADAPTER_ITEMS` only when a proved function computes
the observation and its contract states what it means. [The case definitions](../acceptance/cases.py)
list four such items in `HTTPS_PROVED_ITEMS`. [The adapter contracts](../app/https/src/lib.rt)
give these implications on success.

| Item | Function | What success establishes |
|---|---|---|
| `ca:http_server`, `enroll:http_server_origin` | `ServerWrite::responded` | The admitted bytes complete a request of the dispatched method. The HTTP server is closed and TLS accepted the complete response queue, exactly the intended serialization. |
| `enroll:http_client` | `ClientRead::answer` | TLS accepted the complete encoding of a submitted request of the given method. The HTTP client is done and the parser reads the returned response from the admitted stream. |
| `enroll:health` | `ClientRead::health` | The same client guarantees hold and the response has status 200 and body `specs.HEALTH_BODY`. |

For items reported by an attested owner, [the launcher](../acceptance/run.py) sets
`boundaries[].crossed_by` to `tested_adapter` for `ca:socket` and `enroll:socket` alone
and to `checked` for the rest. Only `success` requires the origin server and health
observations. Transcription by `conn.rs` and the drivers, event order and the link to
that connection's authenticated bytes still rely on tests.

**(b) TLS failure origin.** The proved `failure_view` maps D2's `Client::failure` or
`Server::failure` and the presence of a validation error to the following values.
Observer and peer each denote the corresponding `client` or `server`. An alert number
alone cannot identify the origin.

| Origin | `failures[].decided_by` | `failures[].category` |
|---|---|---|
| `RefusedRecord` | observer | `record` |
| `RefusedHandshake` | observer | `handshake_message` |
| `RefusedMessage` with `validation_error` | observer | `certificate` |
| Other `RefusedMessage` or `Local` | observer | `unknown` |
| `PeerAlert` | peer | `unknown` |
| `TransportEof` | `unknown` | `unknown` |

The cases allow a known side with an unknown category. Only the observer's own
refusal can have a known category. A certificate refusal requires the validation
error and its mapped alert. A peer decision requires a received alert and an unknown
side requires `no_alert_sent`. When both observers identify the deciding side, the
cases check agreement on side and alert. D2 supplies a message's phase only, so the
cases reject the finer refusal stages in the v3 enum. [String encoding and record
assembly](../app/https/net/src/lib.rs) remain tested. New categories for local failures,
peer alerts or transport EOF would require a new schema version.

## v3 change history (CR-9 through CR-11)

What changed from v2 as approved (`d4e4335`), exactly:

**CR-9** (`git diff d4e4335 080745a -- evidence/schema-v2.json`; Astra final #11, #12, #13):
- `handshakes[]`, `failures[]` and `closures[]` require `tuple` (`client_ip`/`server_ip` exactly
  `127.0.0.1`, `client_port`/`server_port` 1–65535); `external_checks[].observed` gains an
  optional `tuple` of the same shape.
- `closures[]` requires `ending`: `orderly`, `truncated`, `timeout`, `broken_adapter` or
  `injected_loss`.
- `acme.orders[].csr_error` adds `der_mismatch`.
- `http_responses[].body_sha256` (optional, 64 hex).
- `claims[].hypotheses` adds `R-TLS-HIST` and `R-APP`; `claims[].review` is exactly
  `astra-final-2026-12-20` (replacing `astra-w0-r1-r2-theorem-rev3`).

**CR-10** (Astra's final re-review; the coordinator's CR-10 rulings):
- `schema_version` is `3`.
- `run.profile.revision` was the constant `6`; CR-11 replaced it (below). The launcher reads the
  revision from rattle-http `docs/PROFILE.md` and refuses the run (`profile_revision_unreadable`)
  when it cannot; there is no literal fallback.
- `boundaries[].crossed_by` adds `tested_adapter` (ruling 1(c)). CR-10 initially applied
  this to all six HTTPS and socket items. CR-13 (a) narrows it to the two socket items.
- `failures[].decided_by` adds `unknown`; `failures[].category` adds `unknown` and drops `local`,
  `peer_alert` and `transport_eof`. CR-13 (b) supersedes the initial case check that
  required side and category to be known together.

**CR-11: amended in place before first release** (the coordinator's CR-11 rulings; OR-50: v3 has
never been released, so there is no compatibility shim and no new version). No field is added or
removed, so CONVENTIONS' rule that a change to the required fields bumps `schema_version` is not
triggered; only these two value constraints change:
- `claims[].hypotheses` adds `R-POLICY` (THEOREM.md: I-D and T5-deny are conditional on the
  launch-selected policy being preserved across the run; owner F).
- `run.profile.revision` is an integer 1–999 instead of the constant `6`. Its exact value is
  checked by `acceptance/cases.py` against the revision the launcher read from PROFILE.md for that
  run (`profile_revision_not_profiles`); command evidence evaluated without a reading is refused.
  Evidence archived at revision 6 (rattle-cat `db9e3e3`, `2026-12-21T000217Z`) stays valid as
  history.

Item 2's failure categories and item 1's profile revision below are superseded by the lists
above; the rest of the v2 change request stands as approved.

---

# Evidence schema v2: change request (F-CR6)

Proposed text for rattle-http `docs/WORKSTREAMS.md`, "Changes affecting running workstreams"
(newest first). The A/F lead files it; rattle-cat carries the implementation
(`evidence/schema-v2.json`, `evidence/validate.py`, `acceptance/`). Nothing here changes a
frozen contract of A, B, C, D2 or E; it changes I5 and the drivers' observation protocol (F).

---

**Proposed change from F (A/F lead): F-CR6, I5 evidence schema v2 (INTERFACES.md I5; THEOREM.md
"Boundaries and scenario coverage"; affects F only, and D2/E for information).** Schema v1
cannot express what W0-3 (B5, B6, S4, S5), W0-D2-1 item 3 and CR-1/CR-2/CR-7 (27 deviation
identifiers) require, so integration evidence moves to v2. v1 stays readable (the validator
dispatches on `schema_version`); the v1 path refuses v2 and the v2 path refuses v1, and only v2
evidence can satisfy an acceptance case.

1. **Profile and deviations (S4, CR-1, CR-2).** `run.profile` is `{id: "rattle-cat-phase1",
   revision: 5, deviations}`, and `deviations` (`maxItems` 32, unique) takes exactly
   PROFILE.md's 27 identifiers: D-T1–D-T9, D-A1–D-A6, D-X1–D-X5, D-H1–D-H5, D-P1 and D-J1
   (CR-7). Every run declares exactly these 27.
2. **Connections (W0-D2-1 item 3).** Three record kinds replace v1's `connections`. Each names
   `conn_id`, `server_role` (`ca` | `origin`), `observer` (`client` | `server`) and `source`.
   - `handshakes`: the `HandshakeFacts` of a **completed** handshake only (version, suite, group,
     CertificateVerify scheme, certificate signature scheme, ALPN, SNI; the client's validated
     peer: leaf DER and anchor SPKI fingerprints).
   - `failures`: a failed connection, with the **deciding endpoint** (`decided_by`: `client` |
     `server`), the **refusal category** (below), `after_handshake`, and the deciding `alert`
     from the enumeration of rattle-tls PLAN-D2 §4 — `bad_certificate`, `bad_record_mac`,
     `certificate_expired`, `decode_error`, `decrypt_error`, `handshake_failure`,
     `illegal_parameter`, `internal_error`, `missing_extension`, `no_application_protocol`,
     `protocol_version`, `record_overflow`, `unexpected_message`, `unknown_ca`,
     `unrecognized_name`, `unsupported_certificate`, `unsupported_extension` — or
     `no_alert_sent` (D-T9, a received alert, EOF, `Exhausted`). A non-deciding observer
     records what it received: that alert, `no_alert_sent` (nothing arrived), or
     `unlisted_alert` (a foreign peer's description outside the enumeration). A certificate
     refusal carries `validation_error` (B's `ValidationError` kind, or `log_full`), and its
     alert must be PLAN-D2 §4.5's mapping of that kind.
     Refusal categories (one per dispatch stage of PLAN-D2 §4.0 and the provider and
     post-handshake rows): `record`, `handshake_message`, `framing`, `version`, `extensions`,
     `negotiation`, `key_exchange`, `certificate`, `certificate_verify`, `finished`,
     `post_handshake`, `local` (decided by the observer itself: `internal_error`, a full log,
     `Exhausted`, D-T9), and, when the peer decided, `peer_alert` or `transport_eof`.
   - `closures`: an orderly end (`close_notify_sent`, `close_notify_received`,
     `after_handshake`).
   Each (connection, observer) has exactly one terminal record (a closure or a failure), and a
   handshake record exactly when that terminal record is `after_handshake`.
   No transcript hash, secret, traffic key, shared secret or signature randomness has a field.
3. **HTTP (B5, B6).** v1's `http` splits into two record kinds, correlated by connection,
   operation and resource:
   - `http_responses` (server-produced; the CA for `server_role: ca`, `enroll`'s origin for
     `origin`): the server's own `seq`, `conn_id`, `operation`, method, route, `post_as_get`,
     `resource`, status, problem, and `disposition` (`sent` | `dropped`) with the `injection`
     point when a fault was injected. This is where a lost reply's status is recorded.
   - `http_deliveries` (client-observed, `enroll` only): the client's `seq`, the same request
     fields, and `outcome` (`received` with the status and problem it read, or `no_response`).
   `operation` is one of `directory`, `new_nonce`, `new_account`, `get_account`,
   `list_orders`, `new_order`, `get_order`, `get_authz`, `challenge_ack`, `get_challenge`,
   `finalize`, `get_cert`, `health`, and fixes the route, method and POST-as-GET.
   **Resource references (B6).** Every HTTP record carries `resource: {kind, id}` naming the
   ACME resource it touched: `account` (`a…`), `order` (`o…`), `authz` (`z…`), `challenge`
   (`h…`), `cert` (`k…`), or `{kind: "none"}` for the directory, newNonce, `/health`, and a
   request refused before it touched an existing resource. Lifecycle transitions use the same
   ids (`r…` for reservations), and each `acme.orders` record names its `account_id`,
   `authz_id`, `challenge_id`, and its `reservation_id` and `cert_id` once committed (at most
   64 order records, for orphans). `acme.injections[].operation` uses the same operation names.
   Routes add `/acme/acct/{id}` and `/acme/acct/{id}/orders` (CR-2, A-CR3).
   *As built, additive:* transition causes include `policy_lost` (A's P3, `before_reservation`)
   and `sign_not_executed` (P5, `after_reservation`). A finalized order whose decision was lost
   has policy `none`, which the cases accept exactly when its transitions show `policy_lost`.
   `acme.orders[].csr_error` adds `der_mismatch` (A's own binding failure: the CSR DER differs
   from the authenticated finalize payload; PLAN.md §R), beside B's five `badCSR` kinds.
4. **Hypothesis registry and claims (S4).** `claims[].id` is one of T5, T5-deny, T5-lost,
   I-1–I-9, I-R, I-D, I-L, H1–H12 and RETRY. `claims[].hypotheses` (`maxItems` 32) names
   entries of THEOREM.md's ledger: H-WRAP-VERIFY, H-WRAP-SIGN, H-WRAP-KEYGEN, H-TAKEONCE,
   H-MLDSA-VERIFY, H-MLDSA-SIGN, H-MLDSA-KEYGEN, H-MLKEM, H-SHA256, H-AESGCM, H-HKDF; A-ENT,
   A-CLK, A-TRANS, A-TRANS-PROGRESS, A-RES, A-KEY, A-BOOT, A-RUN, A-LAUNCH; and the
   computational assumptions as C-EUF-CMA-MLDSA65,
   C-EUF-CMA-MLDSA87, C-IND-CCA-MLKEM768, C-AEAD-AESGCM, C-PRF-HMAC-SHA384, C-CR-SHA2 and
   C-TLS13-HANDSHAKE (names proposed here; the ledger has no identifiers for them).
   Implications (I-1–I-9, I-R, I-D, I-L) are claim ids only, never hypotheses (Astra F-R2 S2).
   *As built, additive (CR-8 condition; CR-9):* `claims[].review` names what reviewed a claim
   (closed enum, exactly `astra-final-2026-12-20`, which replaced `astra-w0-r1-r2-theorem-rev3`);
   it is required when the status is `reviewed` and forbidden otherwise. The hypothesis registry
   adds `R-TLS-HIST` and `R-APP`, the implementation refinements THEOREM.md's ledger names
   (CR-9). Every claim in command evidence, not only the required ones, must equal its row of
   `acceptance/claims-matrix.json` (the README's table "Claims emitted in integration evidence" at `7fda008`, now in `docs/CLAIMS.md`):
   same ids, status, review and hypothesis set; extra, missing or stronger claims are refused.
   **Scenario-specific requirements:** `success` needs T5 with I-1–I-9 and I-R; `deny` needs
   T5-deny with I-D, I-5 and I-8; `lost_reply` needs T5-lost with I-L, I-4, I-5, I-6 and I-8.
   The theorem's claim is `proved_given`, `reviewed` or `tested_only` (never `proved`: it has
   premises) and lists at least its premises (A-ENT, A-CLK, A-RES, A-KEY, A-BOOT, A-RUN,
   H-WRAP-*, H-TAKEONCE, H-MLDSA-*, H-MLKEM). Status `open` is allowed **only** in fixture
   evidence; a command run with an `open` required claim fails its case.
5. **External checks (S5).** Each record is written by the launcher only and carries what
   OpenSSL actually reported: checks `version` (the tool and library are 3.5.5), `mixed_chain`
   (the checked-in recipe `acceptance/mixed_chain.py`), `s_client` and `verify_chain`, with
   `observed`: version, suite, group, CertificateVerify scheme and ALPN as negotiated, the
   chain's DER fingerprints and algorithms, the anchor's DER and SPKI fingerprints (`-CAfile`
   holds only the run's root; no default store), and the verified name. Every
   `anchor_spki_sha256` in the evidence, the client's validated peer included, is the SHA-256 of
   rattle-pki's `TrustAnchor::spki()` (the root's SPKI TLV), not `ValidatedPeer::anchor()`
   (a SHA-384 identifier). *As built, additive (orchestrator ruling, 21:50):* each `s_client`
   record's `observed.conn_id` names the connection by OpenSSL's own client port (the launcher
   binds it, `-bind`), as the drivers name connections. The server driver's records of that
   connection are kept and attributed to the check: its client is external OpenSSL, it has no
   client-side record, and the two-sided `close_notify` comparison applies only where both ends
   are Rattle drivers. A connection without a Rattle client that no `s_client` check names is
   refused, as is a Rattle client record on a named one.
   *As built, CR-9 (Astra final #11, #12):* every connection record carries a required `tuple`
   (`client_ip`/`server_ip` exactly `127.0.0.1`, `client_port`/`server_port` 1–65535; no port 0;
   a driver that cannot read its socket's ports writes no record), the same on both observers'
   records, with `conn_id` = `c` + client port. External connections are correlated by server role
   plus tuple, as a bijection: every successful `s_client` check names its tuple and has that
   connection's server handshake and terminal record, and every client-less connection is named by
   exactly one check. Closure records carry a required `ending`, in PROFILE revision 6's D-T9
   terms: `orderly` (this side's close_notify was sent), `injected_loss` (D-T9 (a): the server
   observer of a connection whose response was dropped under `response_delivery`), `timeout` and
   `broken_adapter` (D-T9 (b)), and `truncated` (the peer ended without close_notify; none
   received). Every normal exchange closes `orderly` on both sides; the only exception is a
   response dropped under `response_delivery` (the lost finalize), whose server closure is
   `injected_loss` and whose client closure is `orderly`. Each `injected_loss` ending matches exactly one recorded
   `response_delivery` entry of `acme.injections` naming its response's operation, and no entry
   accounts for two losses (orchestrator's condition, CR-9). A `truncated`, `timeout` or
   `broken_adapter` closure anywhere fails the run. `http_responses[].body_sha256` (optional) is the
   SHA-256 of the body the server produced; the origin's `/health` response must carry the
   health body's. The dropped finalize's own `injection` must be `response_delivery`. The cases compare the
   chain and anchor fingerprints with the credentials and fingerprint observations.
6. **Fragment ownership (B5).** Before merging, the launcher checks each record's owner: `ca`
   reports the CA's server-side connection records and responses, the credentials, `acme`
   and `ca_commit`; `enroll` reports every client-side record, **both sides of the origin
   connection** (its server-side records and the `/health` response), every delivery,
   `enrollment`, `health`, `outcome` and the other observation points; a claim comes from one
   driver only. A misattributed record is not merged and the run cannot integrate. Fragments
   are closed and bounded before merging: each record is checked against its v2 definition and
   its category's bound, duplicates are refused, and a fragment over 1 MiB is not read.
   Limits as PROFILE.md "Size limits": 256 transitions and 256 HTTP records of each kind; the
   evidence file 1 MiB.
7. **Exclusions** as v1, plus: no transcript hash, secret or signature randomness (also
   refused by key name: `random`, `psk`, `master`, `shared_key`).
8. **Launcher (B4, S6; Astra F-R2 S3).** Under `--provider command` a missing or malformed
   manifest, any mismatch, and a missing `RATTLE_SLICE` all refuse before a child process
   starts. There is no unattested trial mode in phase 1. The drivers are `//app/ca:ca` and
   `//app/enroll:enroll`; the gate runs under `slice-lock`.
9. **Archive (CR-9, Astra final #16).** `run.started_utc` is taken when the run starts, before
   any check or launch. Each `--provider command` invocation archives, under
   `acceptance/archive/<started_utc>/` (ignored by git), every case's validated merged evidence,
   the manifest the launcher checked, the trusted build's log and the report; a build log without
   Bazel's completion line is `build_log_missing_or_incomplete`, so the gate cannot pass.
10. **Frozen wording.** WORKSTREAMS.md's phase-1 exit gate ("It validates against schema v1")
   and INTERFACES.md's I5 references to schema v1 read "schema v2".

Lost-reply recovery (B6) is now checked as "the polled order and the downloaded certificate
are the finalized order's", by resource id, replacing v1's "exactly one order in the run";
orphan orders (A-R4 S6) are therefore allowed in `lost_reply` too, and a poll or download of
an orphan is refused.
