# Plan for A (ACME lifecycle) and F (CAT integration and evidence), Wave 1

Lead: the A/F deliverable lead (Opus 5.5). Slice 8-15. Written 20 December 2026. **Revision 2**,
after Astra's plan review A-R1 (verdict "revise first"), **revision 3** after its re-review A-R2
(verdict "A0 not released"), **revision 4** after A-R3 ("A0 not released", narrower), and **revision 5** after A-R4 ("A0 not released" on three named corrective items); `docs/REVIEWS.md` A-R1 and A-R2, and the two revision tables at the
end). Revisions 1 (`9efd9e9`) and 2 (`cc60c75`) were the reviewed texts. Where this plan and the
twin differ, the twin (`acme/twin/specs/*.antt`) is normative and `docs/SPEC-REVIEW.md` §A.2 lists
every decision the table left open. The frozen inputs are rattle-http `docs/`
at revision 3 with W0-D2-1 (`bf56157`) and DECISIONS.md. Where this plan and a frozen document
differ, the frozen document wins, and the difference is filed as a change request in
WORKSTREAMS.md (§5).

## 0. Wave 1 milestones and their order

| # | Milestone | Owner | Gate |
|---|---|---|---|
| F1 | `rattle-http/shared`: I0 types, I1 `CryptoLog` and wrappers, the I1 demonstrator | F (worker) | **Passed** at 15:23 UTC, rebuilt and retested by the lead at 15:46 (rattle-http `e8a359b`; WORKSTREAMS.md "F-I1-GATE") |
| A0 | **The complete transition table (§A.4)**, reviewed by Astra with this plan | A (lead) | **released** at A-R5 ("released with conditions"; conditions applied in `0b5125c`, `fda4642`), after A-R1 "revise first" and A-R2–A-R4 "not released" |
| A1 | The AnTT twin `cat_acme_twin`: state, inputs, `step`, `run`, the bootstrap state | A (worker T) | **done**: twin revision 3 (`f748bec`, exact-token signer inputs, B-CR1 preparation domain, `CsrLogFull`) |
| A2 | The laws crate `cat_acme_laws`: H1, H5, H8, H11 first, then H2, H3, H4, H6, H7, H9, H10, H12 and `badNonce` retry equivalence, each over every finite input sequence | A (worker T) | **done**: every law of §A.5 revision 2 proved (`3aa5c5a`), no axiom, `prove!` or open goal |
| A3 | The Rattle transition `cat_acme::transition`, proved to refine `step` (§A.6), first for the operation sub-machine (policy, signing, reconcile, commit), then for the whole table | A (worker R) | **done**: the whole `step`, unconditionally (`2976028`) |
| A4 | The checked driver `cli:acmecli` running the traces of §A.7 over fixtures, and `tests/acme_traces.py` | A (worker R) | **done**: the driver links the laws (`4bb2501`); revision 3: 30 traces, 414 checks (`67f2f8f`), rebuilt and rerun by the lead at `6eda2cb`; revision 4 adds the A-R3 traces |
| A5 | Planted bugs (§A.8), the claims table (§A.9), the Astra conformance review | A (lead) | twin plants 1–12 and implementation plants m1–m9 (§A.8; A-R3 adds m2b, m4b); claims table in README |
| F2 | Carried F obligations (§F), in the order they become useful | F (lead) | B4 launcher side done (`1ca8dce`, 23 regression tests); the rest §F |

**Time box for this session: 19:30 UTC.** A0 and F1 are the hard deliverables. A1–A4 are carried as
far as the time allows, committing what is proved at each step; what remains is reported with its
first open goal and file.

## A. The ACME model

### A.1 Crates (rattle-cat, Bazel module `rattle_cat`)

| Package | Crate | Contents |
|---|---|---|
| `acme/twin` | `cat_acme_twin` | AnTT only (`specs/`): the twin. Written from ACME.md, INTERFACES.md I4 and RFC 8555 §§7.1, 7.3–7.5, never from the implementation. |
| `acme/laws` | `cat_acme_laws` | AnTT only: H1–H12 and the retry equivalence, as theorems about `run` from the bootstrap state. A separate crate so that proofs never edit files that the model's build reads. |
| `acme/model` | `cat_acme` | Rattle: `AcmeState`, `transition`, the refinement contract. Depends on `cat_acme_twin`. |
| `cli` | `cat_acmecli` | The proved driver: reads one trace step per line, prints the outcome and the counters. |

Crate names use the `cat_` prefix (CONVENTIONS.md). In Wave 1 the module depends on Rattle's
standard library only: B's and C's results are **A-local abstract types** (§A.2), never
`rattle_http_shared` stubs.

### A.2 Abstract types and parameters (A-local)

| A-local type | Stands for | Refinement obligation when the provider lands |
|---|---|---|
| `Key` = byte list | `Public65` / `Public87` bytes | F's binding passes `VerifiedCsr.public`, account and issuer public keys as their bytes (equal by I0's types) |
| `Name` = byte list; `Names` = list of `Name` (phase 1: length 1) | `DnsNameSet` (canonical bytes) | `DnsName` canonical bytes; identity is byte equality of canonical forms |
| `Csr { der, public : Key, names : Names }` | B's `VerifiedCsr` (its ghost `ok`) | `VerifiedCsr`'s runtime fields; `der ≡ specs.csr…` is B's |
| `CsrError` = `Malformed | UnsupportedProfile | NameMismatch | KeyProhibited | BadSignature | CsrLogFull` | B's `CsrError` (with B-CR4's `LogFull`) | identical kinds; `CsrLogFull` gives `500 serverInternal`, never `badCSR` |
| `Tbs { issuer, serial, public, names, not_before, not_after }` — a free constructor | `prepare_leaf(csr, issuer, serial, now, profile).tbs` | B's `encode_tbs` is injective on every field (B's lemma), so equal `Tbs` ⇔ equal TBS bytes. `prepare_leaf`'s `Err` is the twin's `tbs_window` returning `none`: `now < 60`, `now ≥ 2524608000`, or an empty window (B-CR1; leaf completeness under the premises of §A.10 is B's obligation) |
| `Cert { tbs : Tbs, sig : Sig }` — a free constructor | `encode_cert(tbs, alg87, sig)` | B's `decode_cert (encode_cert t a s) ≡ (t, a, s)` |
| `Sig` = byte list | `Sig87` | — |
| `Principal = Account AccountId | NewAccountKey Key` | the `principal` of F's `AuthenticatedRequest` | F proves the request's ghost `bound` (I4); C's `JwsVerified` |
| `Payload` per operation (§A.4) | `specs.acme.decode op jws.payload` | F's typed decode |

`AccountId`, `OrderId`, `AuthzId`, `ChallengeId`, `OperationId`, `CertId`, `IssuerId` and `Serial`
are distinct one-field records in the twin and distinct newtypes in Rattle (indices into the
state's lists, never interchangeable). `IssuerId = Root | Intermediate`. Nonces are not in A's
model.

### A.3 State, counters and the signer's history

```
Config  { policy : ApproveAll | DenyAll; allowed : Name (example.test); reserved : Name (cat.test);
          lifetime : 3600; max_accounts : 64; max_orders : 256; max_outstanding : 16;
          serial_limit : 2^63 (serials at most 8 octets, positive);
          issuer_not_after : Time (the bootstrap intermediate's notAfter, ≤ 2524607999 in phase 1) }
-- prep_ok: tbs_window cfg now = some (now − 60, min (now + 86400) issuer_not_after) exactly when
--   60 ≤ now, now < 2524608000 and the window is not empty; otherwise none (P1b, PrepFailed)
State   { accounts : List Account; orders : List Order; authzs : List Authz; challenges : List Challenge;
          ops : List Op; store : List Stored; issued : List (IssuerId × Serial × Origin);
          next_serial : IssuerId → Serial; issuer_keys : (Key × Key); leaf_keys : List Key;
          csr_keys : List Key;                                   -- CSR keys accepted at finalize
          tokens : List Token;                                   -- outstanding SignAuthorizations
          intermediate_der : Bytes;                              -- bootstrap's intermediate, for `chain`
          history : List (Invoked OperationId | NotInvoked OperationId);   -- the signer's, append-only
          records : List Record }                                -- the signer's production records
Account { key : Key }                                          -- status always valid in phase 1
Order   { account; names; status : pending|ready|processing|valid|invalid; created; expires;
          authzs : List AuthzId; op : Option OperationId; cert : Option CertId; error : Option Problem }
Authz   { order; account; name; status : pending|valid|invalid; created; expires; challenge : ChallengeId }
Challenge { authz; status : pending|processing|valid|invalid; attempt : ℕ; token : Bytes (F's 32 random bytes); validated : Option Time; error }
Op      { order; account; request : PolicyRequest; payload_der; finalized_at : Time;
          stage : PolicyPending | Signing | Executed | Uncertain | Committed | Denied | Lost
                | NotExecuted | Failed | NoSerial | PrepFailed;
          decision : Option Decision; reservation : Option Reservation;
          emitted : ℕ; acks : ℕ; signatures : ℕ; commits : ℕ }
PolicyRequest { op; account; order; csr : Csr; profile = ApprovedLeafProfile }   -- immutable once stored
Reservation { op; order; account; issuer = Intermediate; serial; csr; profile; tbs : Tbs }
Token   { op; tbs }                                            -- SignAuthorization: linear, consumed once
Record  { op; tbs; sig; ok : Bool }                            -- the signer log's (Sign, CertIssue) entry
Stored  { order; cert : Cert }                                 -- the immutable certificate store
Origin  = Bootstrap | Acme OperationId
```

**The five counters** of an operation (and of its order; an order has at most one operation,
since finalize needs `ready` and an order never returns to `ready`), and globally as sums:

| Counter | In the twin |
|---|---|
| `sign_effects_emitted` | `op.emitted`: set by the transition that emits `Sign(token)` |
| `sign_actions` | the number of `Invoked(op)` in the signer's `history` (**A-CR1**, below) |
| `sign_successes` | the number of `ok` `records` for `op`, counted from the production record, whatever is delivered |
| `signatures` | `op.signatures`: a matching signature accepted, by `SignCompleted(Signed)` or `Reconcile(FoundSignature)` |
| `commits` | `op.commits`: DER inserted in `store` |

**A-CR1 (approved in CR-1, rattle-http `6b82fbb`; I4 now reads this way; the rest of this paragraph is the historical motivation).** INTERFACES I4 defined `sign_actions` as "`SignExecuted(op)`
is accepted (the signer called `sign_tbs_intermediate`)". The signer appends `Invoked(op)` and
writes its production record *before* `SignExecuted(op)` can be delivered, so under the literal
reading `sign_successes ≤ sign_actions` (H1) is false in the states between the two. A therefore
counts `sign_actions` from `Invoked(op)` (what the parenthesis says), and keeps the accepted
`SignExecuted` inputs as `op.acks`, with `acks ≤ sign_actions` always and `acks = sign_actions` at
every dispatch boundary under F's signer protocol (F's obligation; ACME.md's table counters are
those boundary values). No frozen number in ACME.md changes.

**The signer as environment.** F's signer is modelled by two twin inputs that only touch `tokens`,
`history` and `records`, so the twin's input sequences cover every interleaving of the signer with
A's transitions:

- `SignerRun(t, r)`, `t = Token{op, tbs}`, r = `Produced sig | Error` (twin rev 3): enabled only if
  **exactly** `t` (same op and TBS) is outstanding (`has_token t`); removes exactly `t`, appends
  `Invoked(t.op)`, then `Record(t.op, t.tbs, sig, true)` or `Record(t.op, t.tbs, [], false)`. One
  call, one record.
- `SignerDrop(t)`: enabled only if exactly `t` is outstanding; removes exactly `t` and appends
  `NotInvoked(t.op)`.

A disabled signer input gives `(s, [], Stale NoToken)` (no expiry: signer inputs are untimed). F's refinement obligation: its signer's entry point consumes
the linear token by move, and its history and log have exactly these effects (INTERFACES I4,
"The signer").

**Bootstrap.** `bootstrap(cfg, root, intermediate, leaf, intermediate_der)` is `none` unless the three keys are
pairwise distinct (H11's first stage). Otherwise the state is empty but for `issuer_keys`,
`leaf_keys = [leaf]`, `issued = [(Root, 1, Bootstrap), (Root, 2, Bootstrap), (Intermediate, 1,
Bootstrap)]` (root self-certificate, intermediate, `cat.test` leaf) and `next_serial = (Root ↦ 3,
Intermediate ↦ 2)`. No ACME path allocates a root serial (I-R's confinement is F's).

**Known keys** at a state: `known_keys s = account keys ∪ issuer keys ∪ leaf_keys` (the
`prohibited` set of I2's `verify_csr`).

### A.4 The complete transition table

`step cfg s input now = (s', effects, outcome)`. Every **timed A input** (a request, a challenge
result, a P input) first applies **expiry at `now`** (row X), and its row reads the expired state;
the signer's environment inputs (row S) apply none. `outcome` is `Reply r` (an HTTP reply), `NoReply`
(the reply is deferred to a later transition of the same dispatch), `Applied` (an internal input
took effect), or `Stale reason` (H3: a no-op, recorded). A reply names a resource **by reference**
(`Order o`, `Authz z`, `Challenge c`, `Cert k`, `Account a`, `OrderList a`) or a problem; F renders
the representation from the state at the end of the dispatch. A row's guard columns are checked
**in the order written**; the first failing guard decides.

**X. Expiry (first, in every transition).**

| Pre-state | Change |
|---|---|
| order `pending` or `ready`, `now ≥ expires` | order `invalid` (no `error`) |
| authz `pending`, `now ≥ expires` | authz `invalid`; its `pending` or `processing` challenge `invalid` (none stays `processing` for ever, A-R1 S2.2); its order, if `pending`, `invalid` |
| anything else | none (`processing` and `valid` orders, `valid` and `invalid` authzs never expire) |

Expiry is idempotent and monotone: `expire t2 (expire t1 s) ≡ expire t2 s` for `t1 ≤ t2`. **Only timed A inputs expire** (requests, `ChallengeResult`, P inputs); the signer's environment inputs do not (A-R1 S2.1; law `signer-untimed`).

**R. Requests: `Request(req, csr)`**, `req = (principal, operation, resource, payload)`. F has
already authenticated it (ACME.md request errors 1–12); A owns rows 13–14 (ownership, known key).
`csr` is present only for `Finalize`.

| # | Operation, payload | Guard (in order) → outcome; anything not listed changes nothing |
|---|---|---|
| R1 | `NewAccount` (no key in the payload: the key is **only** the authenticated principal's, `NewAccountKey key`) | principal is not `NewAccountKey` → `400 malformed`. `key` is an account's key → `200 Account a` (existing; RFC 8555 §7.3.1; fields ignored). `key ∈ issuer_keys ∪ leaf_keys ∪ csr_keys` → `400 badPublicKey` (H11). `max_accounts` reached → `500 serverInternal`. Else **append** `Account{key}` → `201 Account a`. |
| R2 | `NewOrder(names)` | principal is not an existing `Account a` → `400 accountDoesNotExist`. `names` is not exactly one name → `400 malformed`. The name is `cfg.reserved`, or is not `cfg.allowed` → `400 rejectedIdentifier` (H12; no order, no authz). `max_orders` reached → `500 serverInternal`. `now + lifetime ≥ 2^64` → `500 serverInternal`, nothing created (last guard, so ownership and name refusals keep precedence). Else **create** authz z (`pending`, name, `expires = now + lifetime`), challenge c (`pending`, attempt 0, the request's **challenge token** supplied by F: 32 random bytes, F's obligation), order o (`pending`, `created = now`, `expires = now + lifetime`, `[z]`) → `201 Order o`. Never reuses an order (not idempotent). |
| R3 | `GetAccount(a′)` (POST-as-GET) | unknown `a′` → `404 malformed`; principal ≠ `Account a′` → `403 unauthorized` → else `200 Account a′` |
| R4 | `GetOrders(a′)` (POST-as-GET, DECISIONS.md 1) | as R3 → `200 OrderListR a′`: a reference to the authorized account; F filters (orders not `invalid`, creation order) and paginates from the dispatch-end state (§R) |
| R5 | `GetOrder(o)` (POST-as-GET) | unknown → `404`; not o's owner → `403 unauthorized` (H9: before any status) → `200 Order o` |
| R6 | `GetAuthz(z)` | as R5 → `200 Authz z` |
| R7 | `GetChallenge(c)` | as R5 → `200 Challenge c` |
| R8 | `RespondChallenge(c)` (payload: any JSON object, members ignored) | unknown → `404`; not owner → `403 unauthorized`. Challenge `pending` and its authz `pending`: `attempt + 1 ≥ 2^64` → `500 serverInternal`, no change; else challenge `processing`, `attempt + 1`; **effect** `ValidateChallenge(c, attempt+1, token, account key)` (what F needs for the key authorization) → `200 Challenge c`. Otherwise (already `processing`, `valid` or `invalid`, or authz no longer `pending`) → `200 Challenge c`, no change. |
| R9 | `GetCert(k)` (POST-as-GET) | unknown → `404`; not the owner of k's order → `403 unauthorized` → `200 Cert k` (the store's DER; the store is the only source) |
| R10 | `Finalize(o, csr_der)` with `csr : Option (Result Csr CsrError)` | unknown o → `404`; not o's owner → `403 unauthorized` (H9). o not `ready` → `403 orderNotReady`, no change (H10; `pending`, `processing`, `valid`, `invalid`). `csr` absent → `500 serverInternal`, no change. `Err CsrLogFull` (B-CR4) → `500 serverInternal`, o stays `ready`, no `badCSR`. `Err k` for the five other kinds (`Malformed`, `UnsupportedProfile`, `NameMismatch`, `KeyProhibited`, `BadSignature`) → `400 badCSR(k)`, o stays `ready`. `Ok c` with `c.der ≠ csr_der` → `badCSR(DerMismatch)`; `c.names ≠ o.names` → `badCSR(NameMismatch)`; `c.public ∈ known_keys s` → `badCSR(KeyProhibited)` (re-checked against current state); any authz of o not `valid` or `now ≥ expires` → `403 orderNotReady`. Outstanding operations (stages `PolicyPending`, `Signing`, `Executed`, `Uncertain`) at `max_outstanding` → `500 serverInternal`, o stays `ready`. Else: fresh `op`; store `Op{order o, account, request = PolicyRequest{op, account, o, c, profile}, payload_der = csr_der, finalized_at = now, stage PolicyPending, counters 0}`; o `processing`, `o.op = op`; append `c.public` to `csr_keys`; **effect** `EvaluatePolicy(PolicyRequest)` (the stored request itself) → `NoReply` (the finalize reply comes from the transition that resolves `op`). |
| R11 | residual: reached only when no route-specific guard above applies — `OtherOperation` with either principal kind (`Account a` or `NewAccountKey k`), and a `NewAccountKey` principal on any route but newAccount and newOrder (newOrder's own guard gives `accountDoesNotExist`; SPEC-REVIEW §A.2) | `400 malformed`, no change |

**C. `ChallengeResult(c, attempt, v)`.**

| Guard | Change, outcome |
|---|---|
| c exists, `processing`, `attempt` = its attempt, its authz `pending` | `Valid`: challenge `valid` (`validated = now`), authz `valid`; the order, if `pending` and all its authzs `valid`, → `ready`. `Invalid`: challenge `invalid` (`error unauthorized`), authz `invalid`, the order, if `pending`, `invalid`. → `Applied`, no effect |
| otherwise (unknown, stale attempt, not `processing`, authz expired or invalid) | `Stale`, no change |

**P. Policy and operations.** "op is at stage S" means op exists and `op.stage = S`. The **finalize
reply** for op (`F:` below) is the outcome of the row that resolves it.

| # | Input | Guard | Change | Effect | Outcome |
|---|---|---|---|---|---|
| P1 | `PolicyResult(op, Approve p)` | op at `PolicyPending`; **`cfg.policy` gives `Approve` on op's stored request** (I-D); `next_serial Intermediate < serial_limit`; `tbs_window cfg now` is `some (nb, na)` | allocate `serial = next_serial Intermediate`, increment it, append `(Intermediate, serial, Acme op)` to `issued`; `reservation = {op, order, account, Intermediate, serial, csr, profile, tbs = Tbs(Intermediate, serial, csr.public, csr.names, nb, na)}` from the **stored** request; `decision = Approve`; `emitted = 1`; append `Token{op, tbs}`; stage `Signing` | `Sign(Token{op, tbs})` | `NoReply` |
| P1a | same | as P1 but the serial counter is exhausted | stage `NoSerial`, order `invalid` (`error serverInternal`), `decision = Approve` | — | `F: 500 serverInternal` |
| P1b | same | P1a does not apply (it has priority) and `prep_ok` fails, i.e. `tbs_window cfg now` is `none`: `now < 60`, or `now ≥ 2524608000` (from 2050, B-CR1), or the window `(now − 60, min (now + 86400) issuer_not_after)` is empty | serial allocated and burned as in P1, `decision = Approve`, **no** reservation or token, stage `PrepFailed`, order `invalid` (`error serverInternal`) | — | `F: 500 serverInternal` |
| P2 | `PolicyResult(op, Deny)` | op at `PolicyPending`; `cfg.policy` gives `Deny` | `decision = Deny`; stage `Denied`; order `invalid` with `error unauthorized` ("issuance policy denied") | — | `F: 403 unauthorized` |
| P3 | `PolicyLost(op)` (`before_reservation`) | op at `PolicyPending` | stage `Lost`; order `invalid` (`error serverInternal`); no serial | — | `F: 500 serverInternal` |
| P4 | `SignExecuted(op)` | op at `Signing`; `Invoked(op) ∈ history` | `acks = 1`; stage `Executed` | — | `Applied` |
| P5 | `SignNotExecuted(op)` (`after_reservation`) | op at `Signing`; `NotInvoked(op) ∈ history` | stage `NotExecuted`; order `invalid` (`error serverInternal`); the serial stays burned | — | `F: 500 serverInternal` |
| P6 | `SignCompleted(op, Signed(sig, e))` | op at `Executed`; record `e` exists, `e.op = op`, `e.ok`, `e.tbs = reservation.tbs`, `e.sig = sig` | `signatures = 1`; **commit in the same transition**: append `Stored{order, Cert(tbs, sig)}` as `k`, `commits = 1`, order `valid`, `order.cert = k`; stage `Committed` | — | `F: 200 Order o` (status `valid`, `certificate` k) |
| P7 | `SignCompleted(op, Failed err)` | op at `Executed`; op's production record has `ok = false` (the definite failure that was recorded) | stage `Failed`; order `invalid` (`error serverInternal`) | — | `F: 500 serverInternal` |
| P8 | `SignCompleted(op, Uncertain)` (`after_signing`) | op at `Executed` **and** op has an `ok` production record with `tbs = reservation.tbs` (A-R1 B1: after a definite failure, `Uncertain` is `Stale`, so P7 is the only resolution) | stage `Uncertain`; order stays `processing` (H4; never expires) | — | `F: 500 serverInternal` |
| P9 | `Reconcile(op, FoundSignature(sig, e))` (operator, never HTTP) | op at `Uncertain`; `e` as in P6 | as P6: `signatures = 1`, commit, order `valid`, stage `Committed` | — | `Applied` |
| P10 | `Reconcile(op, NotSigned)` | op at `Uncertain`; `NotInvoked(op) ∈ history` (unsatisfiable while `Invoked(op)` is recorded: the token was used once) | stage `NotExecuted`; order `invalid` with error `serverInternal` | — | `Applied` |
| P0 | any P input | its guard fails (unknown op, wrong stage, a decision that is not the configured policy's, a record of another op, another TBS or signature, a repeated or reordered input) | none | — | `Stale reason` |

**S. The signer (environment, §A.3).** `SignerRun(t, r)` and `SignerDrop(t)`: enabled only when
exactly the token `t` is outstanding, which they remove; otherwise `(s, [], Stale NoToken)`. They
never change A's part of the state and apply no expiry.

**Unreachable by construction, and why.** A second `Sign` for an order: `Sign` is emitted only by
P1, from `PolicyPending`, which only R10 creates, from `ready`, which no transition re-enters
after `processing`. A successful finalize reply before its commit: P6 and P9 are the only rows that make an
order `valid`, and they commit in the same transition. A `NotSigned` after execution: P10's guard.

**How phase 1's dispatcher drives one finalize** (one dispatch, ACME.md). *Approved:* R10 →
`EvaluatePolicy(request)` → P1 → `Sign(t)` → signer `SignerRun(t, Produced sig)` → P4 → P6 → the
finalize reply `200 Order o`. *Denied:* R10 → `EvaluatePolicy(request)` → P2, which is terminal:
no effect, the finalize reply `403 unauthorized`, nothing is signed. Injection points are fault inputs between
transitions: `before_reservation` = P3 in place of P1; `after_reservation` = `SignerDrop` then P5;
`after_signing` = `SignerRun(Produced)` then P4 then P8 (counters 1/1/1/0/0); `response_delivery`
= P6 then a lost reply (A's state unaffected; T5-lost recovery is R5 then R9);
`challenge_validation` = R8 then C with `Invalid`; `before_authenticate` and
`after_nonce_invalidate` reach no transition (F).

### A.5 The laws (crate `cat_acme_laws`), revision 2: as strengthened after A-R1 B3

Each law over runs is `∀ cfg root inter leaf s0 es. bootstrap cfg root inter leaf ≡ Some s0 → P (run
cfg s0 es)` for **any** finite list `es` of `(input, now)` (stronger than a well-formed-config
premise, A-R1 M2: it holds for every configuration, so also for the phase-1 one and for the small
fixture configurations of the boundary traces). Step lemmas hold at any state. The induction goes
through separate preserved invariants whose product is `Inv` (`Inv1`, `InvL`, `Inv11`, `InvS`, `InvD`,
`InvO`/`InvK`, `InvN`/`InvT` and the per-op tests in `acme/laws/specs/*.antt`; listed with their
clauses in `docs/PROOFS.md` §A.1). Theorem names are those in `acme/laws/specs/Laws.antt`,
`Steps.antt` and `Retry.antt`.

| # | Statement as built (revision 2) | Theorems |
|---|---|---|
| H1 | per op **and per order**: `commits ≤ signatures ≤ successes ≤ actions ≤ emitted ≤ 1`, `acks ≤ actions`; two ops never share an order | `H1`, `H1-counters`, `H1-order`, `op-unique` |
| H2 | no duplicate `(issuer, serial)` in `issued`; a step that emits `Sign t` emits exactly `[Sign t]`, appends exactly `(Intermediate, t.tbs.serial, Acme t.op)` with every earlier intermediate serial smaller, and creates the reservation itself from the stored request (issuer, serial, CSR, TBS); per op `actions + drops + outstanding tokens ≤ 1` | `H2-unique`, `H2-sign-fresh`, `H2-reservation`, `H2-tokens` |
| H3 | (step) a `Stale` outcome leaves `expire now s` with no effect; an op input changes state only at its row's stage (both directions); stale challenge results likewise | `H3-stale-no-op`, `H3-only-outstanding`, `H3-stage`, `H3-challenge` |
| H4 | an `Uncertain` op has `emitted = 1`, is its order's only op, has **exactly one** `ok` production record with `tbs = reservation.tbs`, `signatures = commits = 0`, its order `processing`; it is resolved only by `FoundSignature` with that record; no later `Sign` for its order; `NotInvoked(op) → ¬Invoked(op)`; P10 is stale at every reachable state | `H4-uncertain`, `H4-uncertain-record`, `H4-resolution`, `resolve-step`, `H4-no-sign`, `H4-once`, `H4-no-not-signed`, `H4-P10-stale` |
| H5 | a `valid` order has an op `Committed` with `commits = 1`, its unique reservation r, a cert k with `store[k] = Stored{order, Cert(r.tbs, sig)}` and the exact ok record (by index) with that TBS and signature; a finalize success reply (`200 Order o` from an op step) gives exactly that in the post-state | `H5`, `H5-exact`, `H5-reply` |
| H6 | (two-state) stored, issued and record entries keep their places and values; ops never shrink; counters monotone; reservation, decision, request and order of an op, once set, unchanged; a `valid` order stays `valid` with the same cert; the bootstrap intermediate and the cert chain stable | `H6`, `H6-monotone`, `chain-stable`, `ider-fixed` |
| H7 | for an op with `emitted = 1`: **in the input sequence** ∃ k, the accepted `Finalize` that created it (from the order's owner, order `ready` in the expired pre-state, payload DER = `c.der`, `c.names` = order names, key ∉ `known_keys`, every authz `valid` with `now < expires`), and ∃ k′ > k, the accepted `PolicyResult(op, Approve)`; plus the state form | `H7`, `H7-history`, the acceptance-step lemma |
| H8 | under `DenyAll` every op has `emitted = 0` (no premise on the inputs); an order `invalid` with error `unauthorized` ⇔ ∃ an accepted `PolicyResult(op, Deny)` (outcome 403) for its op in the input sequence | `H8-no-sign`, `H8-denial`, `H8-denial-history`, `H8-deny-history` |
| H9 | (step) every reply that names a resource **or carries a status-bearing error** (`orderNotReady`, `badCSR`, …) goes only to that resource's owner; a non-owner gets `403 unauthorized` and nothing but expiry changes; newAccount replies by key; a deferred finalize reply belongs to the op's original requester | `H9-owner-only`, `H9-before-status`, `H9-deferred-owner` |
| H10 | (step, **ownership-qualified**, A-R1 B3) R10 by the owner on an existing order that is not `ready` (after expiry) gives `403 orderNotReady`, no effect, state `expire now s`; `badCSR` leaves the state `expire now s` and the order `ready` | `H10-not-ready`, `H10-bad-csr` |
| H11 | the staged key sets (issuer and leaf keys pairwise distinct; account keys distinct and apart from issuer, leaf and CSR keys; CSR keys apart from issuer and leaf keys); the CSR-key set is append-only, including denied and lost ops | `H11`, `H11-append-only` |
| H12 | every order, authz, request CSR, reservation, TBS and token names exactly `[cfg.allowed]`, never `cfg.reserved`; (step) `NewOrder` for the reserved name gives `400 rejectedIdentifier` and state `expire now s` | `H12`, the refusal step theorem |
| RETRY | `step cfg (expire t1 s) i t2 ≡ step cfg s i t2` for `t1 ≤ t2` and every timed A input; expiry idempotent and monotone; signer inputs untimed. The composition theorem (a refused request reaches no transition; the logical retry with the fresh nonce decodes to the same request) is **F's**, open until F's `authenticate` and `NonceStore` exist (A-R1 S2) | `RETRY`, `expire-idem`, `expire-twice`, `signer-untimed` |

**A-CR1** was approved in CR-1 (rattle-http `6b82fbb`): I4 now counts `sign_actions` from
`Invoked(op)`, so H1 is proved for the frozen definition.

### A.6 The Rattle transition (crate `cat_acme`), as built

`pub fn transition(s: &mut State, cfg: &Config, input: Input, now: u64) -> (Vec<Effect>, Outcome)`,
`#[total]`, `ensures { (s.new, result.0, result.1) ≡ specs.acme.step cfg.now s.old input now }`:
the **whole** twin `step` (expiry, R1–R11, C, P0–P10, the overflow rows), on the whole twin
`State`, with no projection and no premise (`acme/model/src/acme.rt`). Every Rattle type has an
`impl Model` whose value is the twin's own record; `State`'s fields are private. `op_transition`
(exactly `op_step`), `signer_run`/`signer_drop` (exactly `signer_step`, and `step` on `SignerIn`),
`bootstrap` and `counters` are stated the same way. `SignAuthorization` is linear (no `Drop`, no
`Clone`, private fields; model the twin's `Token`): only P1 constructs it, only the signer
stand-in takes it apart. The u64 overflow rows are rows of the twin (§A.4 R2, R8), placed after
the ownership and name guards so that H9 and H12 keep their strength.

### A.7 Driver and traces (`cli:acmecli`, `tests/acme_traces.py`)

The driver reads `cfg` and one input per line (`now` explicit, fixture clock), prints the outcome,
the effects and the five counters of every op. Traces, each also as known-answer theorems of the
twin by evaluation:

| Trace | Expected end state |
|---|---|
| `success` | account, order, challenge valid, finalize → P1, signer, P4, P6: order `valid`, 1/1/1/1/1, `F: 200` |
| `deny` (`DenyAll`) | P2: order `invalid` with `unauthorized`, 0/0/0/0/0; an `Approve` input is `Stale` |
| `lost_reply` | as success; then R5 (order `valid`, same cert) and R9 (same DER); no second finalize |
| `overlapping_finalize` | a second R10 on the same order while `processing` and after `valid`: `403 orderNotReady`, counters unchanged |
| `uncertain` | P8: `processing`, 1/1/1/0/0; `NotSigned` `Stale`; `FoundSignature` with the record → `valid`, 1/1/1/1/1; a second `FoundSignature` `Stale` |
| `expiry` | an order not finalized within 3600 s → `invalid`; a finalize after expiry → `orderNotReady` |
| each injection point (ACME.md) | the table's counters: `before_reservation` 0/0/0/0/0 no serial; `after_reservation` 1/0/0/0/0 serial burned; `after_signing` 1/1/1/0/0; `response_delivery` 1/1/1/1/1; `challenge_validation` authz and order `invalid` |
| refusals | reserved name, non-owner on every resource kind, CSR DER ≠ payload, CSR names ≠ order names, CSR key = account key, stale policy and sign inputs, completion for another op |

### A.8 Planted bugs (mandatory, CONVENTIONS.md), as exact patches in `tests/mutations.py`

In the twin and in the implementation separately, each recorded as bug | where | first refused
declaration | intended law, in `docs/PROOFS.md` §A.2 (twin) and §A.3 (implementation: m1–m9, all
refused by the refinement proof, `cb6da1c`).

**Revision 2 (A-R1 S7).** Plants are applied only in a **disposable git worktree**
(`/home/ubuntu/code/rattle-cat-mut`), never in the main checkout. To stay within two output bases,
the finished shared crate's base was expunged first (17:10 UTC); the worktree's base is expunged and
the worktree removed when the campaign ends. The plants are those of A-R1 S4: a second `Sign`
through a *second operation* on the same order driven through approval (per-order H1 and
`op-unique`); a completion that uses *another operation's* record with the binding bypassed
(`H5-exact`); the reply before the commit (`H5-reply`); `Deny` emitting `Sign` (`H8-no-sign`); a
bootstrap/ACME serial collision (`H2-unique`); `NotSigned` accepted after execution (the step
lemma and `H4-resolution`); a CSR DER that is not the payload's (the acceptance-step lemma);
`orderNotReady` to a non-owner (`H9-before-status`); a reserved name accepted (`H12`). Results:
`docs/PROOFS.md` §A.2.

### A.9 Claims table (README, `acme/`)

Rows: each H, RETRY, the refinement, each trace; statuses exactly CONVENTIONS.md's. What stays
assumed and is listed as such: `VerifiedCsr`'s meaning (B), `AuthenticatedRequest`'s binding (C,
F), the signer protocol and token linearity in F's process (F), the policy's output being the
configured one (F's binding), `encode_tbs` injectivity (B), and the dispatcher's sequencing.

### A.10 Refinement relations still owed by the providers (A-R1 B5, A-R2 B4 and S3)

Each is a complete statement now and an **Open** proof obligation until its provider lands.

| Relation | Statement | Owner, status |
|---|---|---|
| **Signer simulation** (F) | (1) each outstanding abstract token ↔ exactly one live `SignAuthorization` held by the one owning dispatcher, carrying the same op **and TBS**. The twin (rev 3) guarantees only that a signer input acts on an outstanding token with exactly that operation and abstract TBS; it checks **no state or run identity**, so F must keep each authorization associated with the state and bootstrap issuer that created it (one owning dispatcher, no authorization crossing states); (2) each execution opens its own log with `new_log`, records its id, and calls B's `issue_by_intermediate` (B-CR5/B-CR6: one `sign_tbs_intermediate` call and the infallible assembly) on the reservation's exact TBS DER; (3) the production record is that log's entry `(Sign, CertIssue, intermediate public, TBS DER, sig, ok)`, identified by (log id, index 0); (4) a fresh one-call log is never `LogFull` (`sig.rt`'s `room` clause at length 0); an `Entropy::draw` failure before the call takes the unexecuted path (`NotInvoked`, the twin's `SignerDrop`); (5) the interval between appending `Invoked` and the primitive's return is not observable: the dispatcher is single-threaded and blocked in the call, and a non-returning call ends the issuer's lifetime (no uniqueness across restarts is claimed); (6) only the signer's code appends to its history and logs (privacy, as the I1 demonstrator showed); the model's stand-in signer (`acme/model`, fixture module) is used only by `acmecli` and is never linked into `ca`; (7) `acks = sign_actions` at every dispatch boundary | F, Open (Waves 3–4) |
| **Issuer binding** (B, F) | the issuer id of the reservation and of the serial token, the bootstrap intermediate's `IssuerInfo` (name, SKI, `not_after`, public key, role), the intermediate public key in the production record, and the key that actually signs are all one: B-CR6 (landed in rattle-pki `209c4c9`) makes `issue_by_*` refuse unless the signing key is the preparation's issuer key and role; F passes the one bootstrap `IssuerInfo` for `Intermediate`; `cfg.issuer_not_after` is that `IssuerInfo`'s `not_after` | B done (B-CR6 approved in CR-1); F Open |
| **Preparation domain** (B) | twin rev 3's `tbs_window` refuses when `now < 60`, `now ≥ 2524608000` or the window is empty, and otherwise gives `(now − 60, min (now + 86400) not_after)`. **Leaf completeness is a premise-qualified obligation of B**, not yet frozen in I2 for the leaf: under a valid bootstrap intermediate `IssuerInfo` whose `not_after` is representable (≤ 2524607999, PROFILE D-X3), a serial token of that issuer, a `VerifiedCsr` and the approved profile, `prepare_leaf` returns `Ok` exactly when `tbs_window` is `some`, with the TBS of that window. The twin's late fixture (issuer `not_after` 9000000000) is **abstract-only**; the representable-boundary known answer is the phase-1 case | B, Open (to be stated in I2 for the leaf); A done in the twin |
| **Assembly** (B) | B-CR5: `assemble` cannot fail under its precondition (the ok `(Sign, CertIssue, issuer public, p.tbs, sig)` entry and `p.issuer = issuer.id`), so P6 and P9 need no failure row and `H4-resolution` (leaving `Uncertain` commits) stays as proved. B-CR5 was approved in CR-1 | B (approved) |
| **Verified inputs** (B, C, F) | the stored `PolicyRequest` keeps B's `VerifiedCsr` by move; its `sig_entry` indexes an ok `(Verify, CsrSelf, c.public, cri_span der, sig der)` entry in the **originating dispatch's own log** (id recorded at the dispatch's start, index ≥ the log's length then); the `AuthenticatedRequest`'s `JwsVerified.entry` indexes an ok `(Verify, Jws, account key, signing input, sig)` entry in the same log; the twin's `Csr`, principal and payload are those values' runtime fields and ghost `bound` | F, Open |
| **Configured policy** (F) | a `PolicyResult` reaches `transition` only as the configured policy's output on the stored request (the twin's P1/P2 guard is the abstract form) | F, Open |
| **Production configuration** (F) | the `ca` driver's `Config` is the closed phase-1 one (`cat.test`, `example.test`, 3600, 64/256/16, the serial limit, the bootstrap `not_after`), immutable for the run; the laws hold for every `cfg`, and a specialisation theorem states them for that one | F Open; A's specialisation in the laws |

### R. A/F resource contracts (A-R1 B2; F renders, A decides)

A's replies name a resource by reference; F renders it from the state at the **end of the same
dispatch** (single-threaded dispatcher: no other dispatch intervenes, F's obligation), to the
principal that H9 proves owns it. Every response carries `Link: <BASE/directory>;rel="index"`;
every response to a POST, HEAD or GET newNonce carries one fresh `Replay-Nonce` (ACME.md).

| Route (F-only rows first) | Method | Response |
|---|---|---|
| `/directory` (PROFILE.md) | GET | `200 application/json` `{"newNonce","newAccount","newOrder"}` URLs; no nonce |
| `/acme/new-nonce` | HEAD / GET | `200` / `204`, empty, `Cache-Control: no-store` |
| any route, other method | — | `405`, `Allow`, `malformed` problem for ACME resources |
| `/acme/new-account` | POST (`jwk`) | R1: `201` (new) or `200` (known key, submitted fields ignored, RFC 8555 §7.3.1), `Location: BASE/acme/acct/{a}`, body the account. New key: payload members `termsOfServiceAgreed` (ignored) only; `contact` and `onlyReturnExisting` → `malformed` (PROFILE D-A deviations) |
| `/acme/acct/{a}` | POST-as-GET | R3: `{"status":"valid","orders":"BASE/acme/acct/{a}/orders"}` |
| `/acme/acct/{a}/orders` | POST-as-GET | R4: `{"orders":[order URLs]}`, the account's orders **not `invalid`** (RFC 8555 §7.1.2.1), creation order, at most 16 per page (PROFILE's array limit), `Link: <…?cursor=N>;rel="next"` while more remain |
| `/acme/new-order` | POST | R2: `201`, `Location: BASE/acme/order/{o}`, body the order |
| `/acme/order/{o}` | POST-as-GET | R5: `{"status","expires","identifiers":[{"type":"dns","value":"example.test"}],"authorizations":[URL],"finalize":URL}` plus `"certificate"` only when `valid` and `"error"` (a problem) only when `invalid` with an error |
| `/acme/authz/{z}` | POST-as-GET | R6: `{"identifier","status","expires","challenges":[challenge]}` |
| `/acme/chall/{c}` | POST `{}` / POST-as-GET | R8 / R7: `{"type":"http-01","url","status","token"}` plus `"validated"` when `valid`, and `"error"` exactly when the challenge stored one (validation failure: `unauthorized`; expiry stores none); `Link: <authz URL>;rel="up"` |
| `/acme/order/{o}/finalize` | POST `{"csr"}` | R10, then the resolving row: the order object (`200`), or a problem |
| `/acme/cert/{k}` | POST-as-GET | R9: `200 application/pem-certificate-chain`: the committed leaf, then the bootstrap intermediate (`chain`), never the root |

**Payloads (F decodes, PROFILE limits).** newAccount: `{}` or `{"termsOfServiceAgreed":B}` with B
either Boolean (accepted and ignored, PROFILE); `contact` or `onlyReturnExisting` → `malformed`; any other member of a **new** key's
request → `malformed`; a **known** key's request ignores every member (RFC 8555 §7.3.1), which takes
precedence. newOrder: exactly `{"identifiers":[{"type":"dns","value":NAME}]}`; `notBefore`,
`notAfter` or any other member → `malformed`; NAME is passed to A, which refuses a reserved or
disallowed one (R2). Challenge response: **any JSON object**, members ignored (RFC 8555 §7.5.1); the
client sends `{}`. finalize: exactly `{"csr": base64url(DER)}`, the DER passed to B's `verify_csr`
and, unchanged, to A as `csr_der`. POST-as-GET: the empty payload, distinct from `{}`.

**Conditional members.** `error` is rendered exactly when the stored resource has an error: an
expired challenge or authorization has **none** (expiry stores no error; A-R2 B2), a challenge that
failed validation has `unauthorized`, an order invalid by denial `unauthorized`, by a signing or
preparation failure `serverInternal`. `validated` only on a `valid` challenge; `certificate` only on
a `valid` order.

**Orders list pagination (F renders).** The account's orders that are not `invalid`, in creation
order; a page is at most 16 URLs starting at index N of that list. The first page's URL is
`BASE/acme/acct/{a}/orders`; a later page's is `…/orders?cursor=N`, N in decimal without leading
zeros, `0 < N < count`. **Order of checks:** the cursor's syntax may be checked first (any other
query, or a malformed N, → `400 malformed`); its range depends on the account's visible orders and
is checked only **after** R4 has authorized the requester (an out-of-range N → `400 malformed`), so
no other account's order count is disclosed. The JWS `url` must
equal the page's exact URL, query included. `Link: <…?cursor=N+16>;rel="next"` while more remain.
A's reply is the account reference `OrderListR a`; F renders the filtered list and its pages from the
dispatch-end state (boundary tests at 16, 17 and 256 owned orders are F's).

Problems are `application/problem+json` `{"type":"urn:ietf:params:acme:error:NAME","detail":D}` with
a fixed `detail` per row; `badSignatureAlgorithm` adds `"algorithms":["ML-DSA-65"]`; `401`s add exactly
`WWW-Authenticate: ACME`. `badCSR` from A's own `DerMismatch` (CSR DER ≠ payload) is `400 badCSR` with the
evidence kind `der_mismatch`, outside the five `badCSR`-producing `CsrError` kinds (I2 defines six
kinds; the sixth, `LogFull`, gives `500 serverInternal`). Timestamps are RFC 3339 UTC.

| Problem family | Status, `type`, `detail` |
|---|---|
| ownership | `403 unauthorized`, "the account does not own this resource" |
| unknown resource | `404 malformed`, "no such resource" |
| finalize too early or late | `403 orderNotReady`, "the order is not ready" |
| CSR | `400 badCSR`, "CSR refused: " + kind (`malformed`, `unsupported_profile`, `name_mismatch`, `key_prohibited`, `bad_signature`, `der_mismatch`) |
| CSR log full (B-CR4) | `500 serverInternal`, "internal error"; the order stays `ready` |
| reserved or disallowed name | `400 rejectedIdentifier`, "this server issues only for example.test" |
| new-account key in another role | `400 badPublicKey`, "this key is in use for another purpose" |
| unknown account (`kid`) | `400 accountDoesNotExist`, "no such account" |
| denial | `403 unauthorized`, "issuance policy denied" |
| internal (capacity, lost policy, signing, preparation, overflow) | `500 serverInternal`, "internal error" |

**Canonical examples** (BASE = `https://cat.test:41000`, the run's CA port being illustrative; a
challenge token is 43 base64url characters, e.g. `LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0`;
times are RFC 3339 UTC; one per resource, in the order of the table): directory
`{"newNonce":"https://cat.test:41000/acme/new-nonce","newAccount":"https://cat.test:41000/acme/new-account",
"newOrder":"https://cat.test:41000/acme/new-order"}`;
account `{"status":"valid","orders":"BASE/acme/acct/0/orders"}`; orders list
`{"orders":["BASE/acme/order/0"]}`; pending order `{"status":"pending","expires":
"2026-12-20T18:00:00Z","identifiers":[{"type":"dns","value":"example.test"}],"authorizations":
["BASE/acme/authz/0"],"finalize":"BASE/acme/order/0/finalize"}`; valid order: the same with
`"status":"valid"` and `"certificate":"BASE/acme/cert/0"`; invalid (denied) order: the same with
`"status":"invalid"` and `"error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":
"issuance policy denied"}`; authorization `{"identifier":{"type":"dns","value":"example.test"},
"status":"valid","expires":"2026-12-20T18:00:00Z","challenges":[{"type":"http-01","url":
"BASE/acme/chall/0","status":"valid","token":"LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0","validated":
"2026-12-20T17:00:05Z"}]}`; problem `{"type":"urn:ietf:params:acme:error:badCSR","detail":"CSR
refused: name_mismatch"}`. **Deadline equality** (row X uses `now ≥ expires`; CR-2's D-A6): (1) a **pending**
authorization with `expires = now` is rendered `invalid`, its pending or processing challenge
`invalid`, both with no `error`, and its pending order `invalid`; (2) a **valid** authorization
with `expires = now` stays `valid` with its `valid` challenge, while its order, if still `ready`
at that instant, is rendered `invalid` (ready orders expire; valid authorizations do not). **Pagination boundaries** (owned, non-invalid orders): 16 → one page, no `next`; 17 → page 1 has
16 URLs and `Link: <BASE/acme/acct/0/orders?cursor=16>;rel="next"`, page 2 has 1 URL and no `next`;
256 → 16 pages, the last at `cursor=240`. `?cursor=0`, `?cursor=016`, `?cursor=17` with 17 orders,
`?cursor=x` and any other query → `400 malformed`. **F-originated problems** (ACME.md's error
table): `405` `malformed` "method not allowed"; `415 malformed` "expected application/jose+json" (`Content-Type: application/problem+json`, with the ordinary fresh `Replay-Nonce`, as every error response);
`413` `malformed` "request too large"; `400 malformed` "malformed request"; `400 badNonce`
"bad or missing nonce"; `400 badSignatureAlgorithm` "only ML-DSA-65 is supported" with
`"algorithms":["ML-DSA-65"]`; `400 badPublicKey` "invalid account key"; `401 unauthorized` "URL
mismatch" and "signature does not verify", each with `WWW-Authenticate: ACME`; challenge validation
failure: the challenge's `error` is `unauthorized` "challenge validation failed". F freezes the
byte-exact rendering in its Wave 3 plan; these examples are its tests' first cases.

**Expiry advertised against expiry applied (A-R1 S2.3).** Orders and authzs advertise `expires =
created + 3600`. Frozen rule kept: `processing` and `valid` orders never expire, and in phase 1 a
`valid` authorization does not expire either (RFC 8555 §7.1.6 lets it): deviation **D-A6**
(A-CR2, approved in CR-2, rattle-http `670c0cb`).

### Revision 2: Astra's findings and what changed

| Finding | Change |
|---|---|
| B1 P8 after a definite failure | P8 needs the op's ok production record matching `reservation.tbs`; P7 the recorded definite failure; the B1 trace is `Stale`, then `SignFailed` gives `invalid`, 1/1/0/0/0 (`Op.antt` rev 2, `781aef2`; traces) |
| B2 resource and effect contracts | §R; NewOrder stores F's challenge token; `ValidateChallenge(c, attempt, token, account key)`; `EvaluatePolicy(PolicyRequest)`; `chain` renders [leaf, intermediate] |
| B3 laws weaker; H10 false as written | §A.5 revision 2 (all proved; H10 ownership-qualified) |
| B4 A-CR1 | (historical) kept as a proposal at revision 2; since approved in CR-1 (`6b82fbb`) |
| B5 refinement relations | §A.10 |
| S1 partition | P0 exactly when no row matches; P1a before P1b; `PrepFailed`; outstanding = four stages; R11 residual (SPEC-REVIEW §A.2); overflow rows in the twin; `badCSR` 400 on every branch |
| S2 retry and expiry | RETRY kept for timed A inputs; signer inputs untimed; challenge invalid on authz expiry; deadline trace; composition theorem is F's (open); A-CR2 |
| S3 wire choices | kept, with the orders list filtered and paginated (§R); ACME.md's "orders list is an omission" and PROFILE D-A2 corrected by **A-CR3** (DECISIONS.md 1) |
| S4 plants | §A.8 revision 2 |
| S5 traces | injection-point × operation matrix in `docs/SPEC-REVIEW.md` §A.5; the added traces (signing error, false uncertainty, duplicate and reordered signer inputs, record mismatches, owner/non-owner finalize per status, corrected CSR, deadline equality, capacity under a fixture config) |
| S6 F priorities | F2 below |
| S7 mutation checkout | disposable worktree (§A.8) |
| M1 claims | the laws crate is linked into the proved driver `acmecli`; claims table in `README.md` with Open rows for §A.10 |
| M2 config | laws hold for every `cfg` (stronger); small-limit fixture configs only in traces |
| M3 wording | "a **successful** finalize reply before its commit"; this session's deliverables are distinct from WORKSTREAMS' first milestone, which also needs the three acceptance traces in the driver (done: `tests/acme_traces.py`) |

### Revision 3: Astra's re-review A-R2 and what changed

| A-R2 | Change |
|---|---|
| B1 A-CR1 | Unchanged: the orchestrator's decision; the claims table keeps "H1 under frozen I4" Open |
| B2 resource contracts | `/directory` (PROFILE); payloads, conditional members (expiry stores no error), pagination with cursor syntax and the authenticated URL, problem details, `WWW-Authenticate: ACME`, examples per resource (§R); A-CR2 and A-CR3 filed in WORKSTREAMS.md (`rattle-http@ba8d1a0`) |
| B3 effects ↔ facts | the emission-step theorem, effect-level `DenyAll`, H7 from an actual `Sign`, global sums (worker T, revision 3 of the laws) |
| B4 provider relations | §A.10: B-CR1's preparation domain in the twin, B-CR5's infallible assembly, B-CR6's issuer binding, the verified-input log relation |
| B5 denial plant | a real `Sign` effect plant (and an effect-only variant); implementation plants m1–m9 (`cb6da1c`) |
| B6 injection and recovery coverage | `lost_reply` has no further finalize; the repeated finalize moves to `overlapping_finalize`; driver traces for a genuine two-op record mismatch, the owner/non-owner matrix, capacity and reordered inputs; the launcher's recovery check made exact (F) |
| S1 laws | deferred replies, supplied entry, H4 over any suffix, H6 history prefix, H3 disabled signer, overflow response, closed-config specialisation |
| S2 refinement domain | `transition` refines every representable **timed A input**; `signer_run`/`signer_drop` refine `step` on `SignerIn` |
| S3 token association | the twin's signer inputs carry the whole token (rev 3); the stand-in signer is a fixture module |
| S4 driver bypasses | a specified disabled-signer helper; diagnostic reads and end-of-input cleanup documented as outside the trace |
| S5 plants | as B5; plant 1's same-order two-approval witness; plant 9 under the normal configuration; PROOFS.md wording corrected |
| S6 F | a manifest mismatch refuses before launch; evidence projection below |
| M1 README | claims table added |
| M2/M3 | vocabulary matched to the twin (state, bootstrap, timed inputs, R1, R11); signing errors abstracted: P7 ignores the error kind (all definite failures are equivalent at A's boundary; F's evidence may still record the kind) |

**Evidence projection (schema v1, for the three acceptance traces).** A's twin events map to
`acme.transitions` as: R1 → account `none→valid` `new_account`; R2 → order, authz, challenge
`none→pending` `new_order`; R8 → challenge `pending→processing` `challenge_ack`; C Valid → challenge
`processing→valid` `challenge_valid`, authz `pending→valid` `authz_valid`, order `pending→ready`;
R10 accepted → order `ready→processing` `finalize`; P1 → reservation `none→signing` `reserve`
(`policy_approve`); P2 → order `processing→invalid` `policy_deny`; P6 → reservation
`signing→committed` `commit`, order `processing→valid`; P8 → reservation `signing→uncertain`
`sign_uncertain`; **P9 → reservation `uncertain→committed` `reconcile`**, order `processing→valid`;
P7 → `sign_failed`; expiry → `expiry`, including a challenge `pending→invalid` without an
acknowledgement. The ordered sequences the launcher checks for the issued order: **success** and
**lost_reply** = order `none→pending` (new_order), challenge `pending→processing` (challenge_ack),
challenge `processing→valid`, authz `pending→valid`, order `pending→ready`, order
`ready→processing` (finalize), reservation `none→signing` (reserve), reservation
`signing→committed` (commit), order `processing→valid`; **deny** = the same through
`ready→processing`, then order `processing→invalid` (policy_deny) and no reservation. `PolicyPending`, `Executed` and `acks`,
stale inputs, and injection applicability beyond schema v1's six operations wait for schema v2.

### Revision 4: Astra's A-R3 and what changed

| A-R3 | Change |
|---|---|
| B1 table vs twin | §A.4 now matches twin rev 3: R10 splits `CsrLogFull` (500, stays ready) from the five `badCSR` kinds; P1b states the full `prep_ok` domain; the signer rows carry the whole token; the dispatcher's denied path ends at P2 with 403; R11 includes `OtherOperation` for both principal kinds; P10 stores `serverInternal` |
| B2 implementation plants | m4b (a deny that returns a real `Sign` effect, counter unchanged) and m2b (a reachable cross-operation record, witness `signed 0 2b 1`); m2/m4 relabelled; the whole implementation campaign re-run on the final model (worker R, `docs/PROOFS.md` §A.3) |
| B3 injection matrix | operation × injection point, with n/a cells, witnesses and Open F obligations (`docs/SPEC-REVIEW.md`, worker T); driver traces for `get-orders`, a live wrong-attempt challenge result, and loss of the newAccount, newOrder and challenge-ack replies (worker R) |
| B4 contracts | deadline examples for pending and valid authorizations; the challenge's `error` only when stored; concrete examples, token format, pagination at 16/17/256 and invalid cursors, F-originated problems; cursor range checked only after ownership; leaf preparation completeness stated with its premises (B's obligation), the late fixture labelled abstract-only and a representable-boundary known answer added |
| S4 launcher | the lost finalize must be a non-POST-as-GET POST answered 200 with no problem and undelivered; its newOrder a delivered 201 before it (`779e937`) |
| S5 projection | P9 projects `uncertain→committed` (reconcile); a challenge may expire `pending→invalid`; the launcher checks the ordered transition/cause sequence of the issued order |
| M1–M3 | approval wording current (A-CR1, A-CR2, A-CR3 approved); README claims and reproduction record updated; stale signer references and unused public surface removed |

### Revision 5: Astra's A-R4 and what changed

| A-R4 | Change |
|---|---|
| B1 authentication columns | two shared obligations, AUTH-BEFORE (`before_authenticate`: the nonce stays usable; retry with the same nonce) and AUTH-AFTER (`after_nonce_invalidate`: the old nonce gives `badNonce`, then the fresh one succeeds), referenced from every R1–R10 row (`docs/SPEC-REVIEW.md` §A.5); a common read-preservation lemma and owner-read retry traces for the R3–R7 and R9 loss cells |
| B2 §R | `415 malformed` problem+json with a fixed detail and a fresh nonce; `termsOfServiceAgreed` of either Boolean value; a concrete directory example; the superseded placeholder example deleted |
| S1 vocabulary | `CsrLogFull` in §A.2; the preparation domain (`prep_ok`) and `issuer_not_after` in §A.3's `Config` |
| S2 R4 diagnostic | the driver's `orders A` shows only the non-`invalid` orders (CR-2's visible list) |
| S6 orphan orders | the launcher's ordered-sequence check applies to the issued order only; orphan orders' creation and expiry are allowed (ACME.md "newOrder is not idempotent") |
| S3, S4 | recorded as Open in the README: event accounting proves bounds, not equality; signer association across states is a production obligation of F |
| M1–M3 | stale "pending" wording marked historical or updated; README claims corrected |

## F. Carried obligations (W0-3, W0-D2-1)

| Obligation | Wave 1 action | Later |
|---|---|---|
| F1 shared crate and I1 demonstrator | **done** | Astra conformance review of `shared/` and of the H-WRAP-* lines |
| B4 build manifest | the manifest format and its check in `acceptance/run.py`, with regression tests (driver digest, source revisions, overrides, compiler digest `f33002fb…`, never zeros); remove the pathname heuristic | produced by the trusted build once `ca`/`enroll` exist |
| B5 observation attribution | split server facts from client facts in the observation files; ownership per category; `enroll` reports both origin sides | needs schema v2 |
| B6 resource references | traces carry `order`, `authz`, `cert` ids, tying poll and download to the finalized order (§A.4's references) | schema v2 |
| S4 schema v2 (+ W0-D2-1) | through the change procedure: deviation ids D-T1…D-P1 (`maxItems` 32), every alert of rattle-tls PLAN-D2 §4 plus "no alert sent", deciding endpoint and refusal category, failure and closure observations apart from `HandshakeFacts`, hypothesis registry, scenario claims, `open` only for fixtures; a v1 validator refuses v2 | — |
| S5 external checks | OpenSSL version check, run anchor only, ALPN and negotiated parameters, DER fingerprints against observations, the mixed-chain recipe | when drivers exist |
| S6 slices | done in Wave 0 (`RATTLE_SLICE`) | — |

**Revision 2 (A-R1 S6).** B4 is **done** for the launcher side (`1ca8dce`: `acceptance/manifest.py`,
the pre-launch equality check, 23 regression tests, the pathname heuristic removed as the deciding
condition). Added obligations, each tracked: keep the launcher, cases and evidence v1 in step with
A's traces (the projection from A's stages to evidence transitions: `PolicyPending`/`Signing`/
`Executed` ↦ `processing`, `Committed` ↦ `valid`, the terminal failure stages ↦ `invalid`,
`Uncertain` ↦ `processing`); the shared crate's independent review (H-WRAP lines) and the DNS twin's
SPEC-REVIEW; schema v2 with W0-D2-1's items and exclusions (no transcript hash, secret or signature
randomness; failure and closure observations apart from `HandshakeFacts`), the v1 validator refusing
v2; B5/B6 designed with S4, keeping every earlier B6 regression; F-CR1..F-CR4 tracked one by one;
S5's mixed-chain recipe and OpenSSL checkpoint as soon as B's and D2's executables exist.

## Risks

| Risk | Mitigation |
|---|---|
| Rattle's proof of the whole-table refinement exceeds the time box | the operation sub-machine first (the part that carries "issued once"); the request rows follow; what remains is reported with its first open goal |
| An inductive `Inv` that is too weak | state H1–H12 over one strengthened `Inv` (tokens ↔ `Signing` with no history entry; records only after `Invoked`; at most one op per order) |
| The twin agreeing with the implementation because one was copied from the other | the twin is written from this table and the RFC first, by a different worker from the model's |
| A-local abstract types drifting from B's and C's | §A.2's refinement obligations are named and tracked in the claims table |
| Shared host | slice 8-15 only, `slice-lock` for full builds (server started outside the lock, F-CR4), two output bases (`rattle-http/shared`, `rattle-cat`) |

## Delegation

Workers are Senior (Opus 5.5, high), report to the lead, and never commit outside their package:
worker T owns `acme/twin` and `acme/laws`; worker R owns `acme/model`, `cli/` and
`tests/acme_traces.py`. The lead owns this plan, the claims table, `docs/`, the acceptance harness
and every change request.
