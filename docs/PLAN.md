# Plan for A (ACME lifecycle) and F (CAT integration and evidence), Wave 1

Lead: the A/F deliverable lead (Opus 5.5). Slice 8-15. Written 20 December 2026, revision 1, for
Astra's plan review (CONVENTIONS.md, "Astra reviews"). The frozen inputs are rattle-http `docs/`
at revision 3 with W0-D2-1 (`bf56157`) and DECISIONS.md. Where this plan and a frozen document
differ, the frozen document wins, and the difference is filed as a change request in
WORKSTREAMS.md (§5).

## 0. Wave 1 milestones and their order

| # | Milestone | Owner | Gate |
|---|---|---|---|
| F1 | `rattle-http/shared`: I0 types, I1 `CryptoLog` and wrappers, the I1 demonstrator | F (worker) | **Passed** at 15:23 UTC, rebuilt and retested by the lead at 15:46 (rattle-http `e8a359b`; WORKSTREAMS.md "F-I1-GATE") |
| A0 | **The complete transition table (§A.4)**, reviewed by Astra with this plan | A (lead) | this review |
| A1 | The AnTT twin `cat_acme_twin`: state, inputs, `step`, `run`, the bootstrap state | A (worker T) | builds; known-answer traces by evaluation |
| A2 | The laws crate `cat_acme_laws`: H1, H5, H8, H11 first, then H2, H3, H4, H6, H7, H9, H10, H12 and `badNonce` retry equivalence, each over every finite input sequence | A (worker T) | builds with no axiom, no `prove!`-dependent claim |
| A3 | The Rattle transition `cat_acme::transition`, proved to refine `step` (§A.6), first for the operation sub-machine (policy, signing, reconcile, commit), then for the whole table | A (worker R) | `bazel build //acme/model` |
| A4 | The checked driver `cli:acmecli` running the traces of §A.7 over fixtures, and `tests/acme_traces.py` | A (worker R) | traces pass on the proved driver |
| A5 | Planted bugs (§A.8), the claims table (§A.9), the Astra conformance review | A (lead) | — |
| F2 | Carried F obligations (§F), in the order they become useful | F (lead) | each with regression tests |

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
| `CsrError` = `Malformed | UnsupportedProfile | NameMismatch | KeyProhibited | BadSignature` | B's `CsrError` | identical kinds |
| `Tbs { issuer, serial, public, names, not_before, not_after }` — a free constructor | `prepare_leaf(csr, issuer, serial, now, profile).tbs` | B's `encode_tbs` is injective on every field (B's lemma), so equal `Tbs` ⇔ equal TBS bytes. `prepare_leaf`'s `Err` (notBefore ≥ notAfter) is the twin's `tbs_window` returning `none`. |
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
          serial_limit : 2^63 (serials at most 8 octets, positive) }
State   { accounts : List Account; orders : List Order; authzs : List Authz; challenges : List Challenge;
          ops : List Op; store : List Stored; issued : List (IssuerId × Serial × Origin);
          next_serial : IssuerId → Serial; issuer_keys : (Key × Key); leaf_keys : List Key;
          csr_keys : List Key;                                   -- CSR keys accepted at finalize
          tokens : List Token;                                   -- outstanding SignAuthorizations
          history : List (Invoked OperationId | NotInvoked OperationId);   -- the signer's, append-only
          records : List Record }                                -- the signer's production records
Account { key : Key }                                          -- status always valid in phase 1
Order   { account; names; status : pending|ready|processing|valid|invalid; created; expires;
          authzs : List AuthzId; op : Option OperationId; cert : Option CertId; error : Option Problem }
Authz   { order; account; name; status : pending|valid|invalid; created; expires; challenge : ChallengeId }
Challenge { authz; status : pending|processing|valid|invalid; attempt : ℕ; validated : Option Time; error }
Op      { order; account; request : PolicyRequest; payload_der; finalized_at : Time;
          stage : PolicyPending | Signing | Executed | Uncertain | Committed | Denied | Lost
                | NotExecuted | Failed | NoSerial;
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

**A-CR1 (filed in WORKSTREAMS.md).** INTERFACES I4 defines `sign_actions` as "`SignExecuted(op)`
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

- `SignerRun(op, r)`, r = `Produced sig | Error`: enabled only if a token for `op` is outstanding;
  removes it, appends `Invoked(op)`, then appends `Record(op, token.tbs, sig, true)` or
  `Record(op, token.tbs, [], false)`. One call, one record.
- `SignerDrop(op)`: enabled only if a token for `op` is outstanding; removes it and appends
  `NotInvoked(op)`.

A disabled signer input is a no-op. F's refinement obligation: its signer's entry point consumes
the linear token by move, and its history and log have exactly these effects (INTERFACES I4,
"The signer").

**Bootstrap.** `bootstrap(cfg, root, intermediate, leaf)` is `none` unless the three keys are
pairwise distinct (H11's first stage). Otherwise the state is empty but for `issuer_keys`,
`leaf_keys = [leaf]`, `issued = [(Root, 1, Bootstrap), (Root, 2, Bootstrap), (Intermediate, 1,
Bootstrap)]` (root self-certificate, intermediate, `cat.test` leaf) and `next_serial = (Root ↦ 3,
Intermediate ↦ 2)`. No ACME path allocates a root serial (I-R's confinement is F's).

**Known keys** at a state: `known_keys s = account keys ∪ issuer keys ∪ leaf_keys` (the
`prohibited` set of I2's `verify_csr`).

### A.4 The complete transition table

`step cfg s input now = (s', effects, outcome)`. Every input first applies **expiry at `now`**
(row X); every other row reads the expired state. `outcome` is `Reply r` (an HTTP reply), `NoReply`
(the reply is deferred to a later transition of the same dispatch), `Applied` (an internal input
took effect), or `Stale reason` (H3: a no-op, recorded). A reply names a resource **by reference**
(`Order o`, `Authz z`, `Challenge c`, `Cert k`, `Account a`, `OrderList a`) or a problem; F renders
the representation from the state at the end of the dispatch. A row's guard columns are checked
**in the order written**; the first failing guard decides.

**X. Expiry (first, in every transition).**

| Pre-state | Change |
|---|---|
| order `pending` or `ready`, `now ≥ expires` | order `invalid` (no `error`) |
| authz `pending`, `now ≥ expires` | authz `invalid`; its order, if `pending`, `invalid` |
| anything else | none (`processing` and `valid` orders, `valid` and `invalid` authzs never expire) |

Expiry is idempotent and monotone: `expire t2 (expire t1 s) ≡ expire t2 s` for `t1 ≤ t2`.

**R. Requests: `Request(req, csr)`**, `req = (principal, operation, resource, payload)`. F has
already authenticated it (ACME.md request errors 1–12); A owns rows 13–14 (ownership, known key).
`csr` is present only for `Finalize`.

| # | Operation, payload | Guard (in order) → outcome; anything not listed changes nothing |
|---|---|---|
| R1 | `NewAccount(key)`, principal `NewAccountKey key` | principal is not `NewAccountKey` → `400 malformed`. `key` is an account's key → `200 Account a` (existing; RFC 8555 §7.3.1; fields ignored). `key ∈ issuer_keys ∪ leaf_keys ∪ csr_keys` → `400 badPublicKey` (H11). `max_accounts` reached → `500 serverInternal`. Else **append** `Account{key}` → `201 Account a`. |
| R2 | `NewOrder(names)` | principal is not an existing `Account a` → `400 accountDoesNotExist`. `names` is not exactly one name → `400 malformed`. The name is `cfg.reserved`, or is not `cfg.allowed` → `400 rejectedIdentifier` (H12; no order, no authz). `max_orders` reached → `500 serverInternal`. Else **create** authz z (`pending`, name, `expires = now + lifetime`), challenge c (`pending`, attempt 0), order o (`pending`, `created = now`, `expires = now + lifetime`, `[z]`) → `201 Order o`. Never reuses an order (not idempotent). |
| R3 | `GetAccount(a′)` (POST-as-GET) | unknown `a′` → `404 malformed`; principal ≠ `Account a′` → `403 unauthorized` → else `200 Account a′` |
| R4 | `GetOrders(a′)` (POST-as-GET, DECISIONS.md 1) | as R3 → `200 OrderList a′` (the ids of a′'s orders, in creation order) |
| R5 | `GetOrder(o)` (POST-as-GET) | unknown → `404`; not o's owner → `403 unauthorized` (H9: before any status) → `200 Order o` |
| R6 | `GetAuthz(z)` | as R5 → `200 Authz z` |
| R7 | `GetChallenge(c)` | as R5 → `200 Challenge c` |
| R8 | `RespondChallenge(c)` (payload: any JSON object, members ignored) | unknown → `404`; not owner → `403 unauthorized`. Challenge `pending` and its authz `pending` → challenge `processing`, `attempt + 1`; **effect** `ValidateChallenge(c, attempt+1)` → `200 Challenge c`. Otherwise (already `processing`, `valid` or `invalid`, or authz no longer `pending`) → `200 Challenge c`, no change. |
| R9 | `GetCert(k)` (POST-as-GET) | unknown → `404`; not the owner of k's order → `403 unauthorized` → `200 Cert k` (the store's DER; the store is the only source) |
| R10 | `Finalize(o, csr_der)` with `csr : Option (Result Csr CsrError)` | unknown o → `404`; not o's owner → `403 unauthorized` (H9). o not `ready` → `403 orderNotReady`, no change (H10; `pending`, `processing`, `valid`, `invalid`). `csr` absent → `500 serverInternal`, no change. `Err k` → `400 badCSR(k)`, o stays `ready`. `Ok c` with `c.der ≠ csr_der` → `badCSR(DerMismatch)`; `c.names ≠ o.names` → `badCSR(NameMismatch)`; `c.public ∈ known_keys s` → `badCSR(KeyProhibited)` (re-checked against current state); any authz of o not `valid` or `now ≥ expires` → `403 orderNotReady`. Outstanding operations at `max_outstanding` → `500 serverInternal`, o stays `ready`. Else: fresh `op`; store `Op{order o, account, request = PolicyRequest{op, account, o, c, profile}, payload_der = csr_der, finalized_at = now, stage PolicyPending, counters 0}`; o `processing`, `o.op = op`; append `c.public` to `csr_keys`; **effect** `EvaluatePolicy(op)` → `NoReply` (the finalize reply comes from the transition that resolves `op`). |
| R11 | any other operation, or a principal of the wrong kind for the route | `400 malformed`, no change |

**C. `ChallengeResult(c, attempt, v)`.**

| Guard | Change, outcome |
|---|---|
| c exists, `processing`, `attempt` = its attempt, its authz `pending` | `Valid`: challenge `valid` (`validated = now`), authz `valid`; the order, if `pending` and all its authzs `valid`, → `ready`. `Invalid`: challenge `invalid` (`error unauthorized`), authz `invalid`, the order, if `pending`, `invalid`. → `Applied`, no effect |
| otherwise (unknown, stale attempt, not `processing`, authz expired or invalid) | `Stale`, no change |

**P. Policy and operations.** "op is at stage S" means op exists and `op.stage = S`. The **finalize
reply** for op (`F:` below) is the outcome of the row that resolves it.

| # | Input | Guard | Change | Effect | Outcome |
|---|---|---|---|---|---|
| P1 | `PolicyResult(op, Approve p)` | op at `PolicyPending`; **`cfg.policy` gives `Approve` on op's stored request** (I-D); `next_serial Intermediate < serial_limit`; `tbs_window now issuer` is `some (nb, na)` | allocate `serial = next_serial Intermediate`, increment it, append `(Intermediate, serial, Acme op)` to `issued`; `reservation = {op, order, account, Intermediate, serial, csr, profile, tbs = Tbs(Intermediate, serial, csr.public, csr.names, nb, na)}` from the **stored** request; `decision = Approve`; `emitted = 1`; append `Token{op, tbs}`; stage `Signing` | `Sign(Token{op, tbs})` | `NoReply` |
| P1a | same | as P1 but the serial counter is exhausted | stage `NoSerial`, order `invalid` (`error serverInternal`), `decision = Approve` | — | `F: 500 serverInternal` |
| P1b | same | as P1 but `tbs_window` is `none` (notBefore ≥ notAfter) | serial allocated and burned as in P1, stage `NoSerial`, order `invalid` | — | `F: 500 serverInternal` |
| P2 | `PolicyResult(op, Deny)` | op at `PolicyPending`; `cfg.policy` gives `Deny` | `decision = Deny`; stage `Denied`; order `invalid` with `error unauthorized` ("issuance policy denied") | — | `F: 403 unauthorized` |
| P3 | `PolicyLost(op)` (`before_reservation`) | op at `PolicyPending` | stage `Lost`; order `invalid` (`error serverInternal`); no serial | — | `F: 500 serverInternal` |
| P4 | `SignExecuted(op)` | op at `Signing`; `Invoked(op) ∈ history` | `acks = 1`; stage `Executed` | — | `Applied` |
| P5 | `SignNotExecuted(op)` (`after_reservation`) | op at `Signing`; `NotInvoked(op) ∈ history` | stage `NotExecuted`; order `invalid` (`error serverInternal`); the serial stays burned | — | `F: 500 serverInternal` |
| P6 | `SignCompleted(op, Signed(sig, e))` | op at `Executed`; record `e` exists, `e.op = op`, `e.ok`, `e.tbs = reservation.tbs`, `e.sig = sig` | `signatures = 1`; **commit in the same transition**: append `Stored{order, Cert(tbs, sig)}` as `k`, `commits = 1`, order `valid`, `order.cert = k`; stage `Committed` | — | `F: 200 Order o` (status `valid`, `certificate` k) |
| P7 | `SignCompleted(op, Failed err)` | op at `Executed`; a record for op with `ok = false` exists | stage `Failed`; order `invalid` (`error serverInternal`) | — | `F: 500 serverInternal` |
| P8 | `SignCompleted(op, Uncertain)` (`after_signing`) | op at `Executed` | stage `Uncertain`; order stays `processing` (H4; never expires) | — | `F: 500 serverInternal` |
| P9 | `Reconcile(op, FoundSignature(sig, e))` (operator, never HTTP) | op at `Uncertain`; `e` as in P6 | as P6: `signatures = 1`, commit, order `valid`, stage `Committed` | — | `Applied` |
| P10 | `Reconcile(op, NotSigned)` | op at `Uncertain`; `NotInvoked(op) ∈ history` (unsatisfiable while `Invoked(op)` is recorded: the token was used once) | stage `NotExecuted`; order `invalid` | — | `Applied` |
| P0 | any P input | its guard fails (unknown op, wrong stage, a decision that is not the configured policy's, a record of another op, another TBS or signature, a repeated or reordered input) | none | — | `Stale reason` |

**S. The signer (environment, §A.3).** `SignerRun(op, r)` and `SignerDrop(op)`: enabled only with
an outstanding token for op; otherwise no-ops. They never change A's part of the state.

**Unreachable by construction, and why.** A second `Sign` for an order: `Sign` is emitted only by
P1, from `PolicyPending`, which only R10 creates, from `ready`, which no transition re-enters
after `processing`. A finalize reply before its commit: P6 and P9 are the only rows that make an
order `valid`, and they commit in the same transition. A `NotSigned` after execution: P10's guard.

**How phase 1's dispatcher drives one finalize** (one dispatch, ACME.md): R10 → `EvaluatePolicy`
→ P1 or P2 → `Sign` → signer `SignerRun` → P4 → P6. Injection points are fault inputs between
transitions: `before_reservation` = P3 in place of P1; `after_reservation` = `SignerDrop` then P5;
`after_signing` = `SignerRun(Produced)` then P4 then P8 (counters 1/1/1/0/0); `response_delivery`
= P6 then a lost reply (A's state unaffected; T5-lost recovery is R5 then R9);
`challenge_validation` = R8 then C with `Invalid`; `before_authenticate` and
`after_nonce_invalidate` reach no transition (F).

### A.5 The laws (crate `cat_acme_laws`)

Each is a theorem `∀ cfg keys inputs. bootstrap … ≡ some s0 → P (run cfg s0 inputs)` (or a step
lemma, where marked), where `inputs` is any finite list of `(input, now)`. The proofs go through
one inductive invariant `Inv` with `Inv s0` and `Inv s → Inv (step s i t)`.

| # | Statement in the twin |
|---|---|
| H1 | for every op: `commits ≤ signatures ≤ successes ≤ actions ≤ emitted ≤ 1`, and `acks ≤ actions` |
| H2 | `issued` has no duplicate `(issuer, serial)`; every `Sign` effect is emitted by a step that appended a fresh `Acme op` serial; every token is removed at most once and no token is ever re-added for an op |
| H3 | (step lemma) every C or P input whose guard fails leaves `expire now s` unchanged and gives `Stale` |
| H4 | an op at `Uncertain` has `emitted = 1` and stays the only op of its order; `NotInvoked(op) ∈ history → Invoked(op) ∉ history`; P10 is never enabled at a reachable state |
| H5 | an order `valid` ⇒ its op has `commits = 1` and `store[order.cert] = Stored{order, Cert(r.tbs, e.sig)}` for its reservation r and an ok record e of that op; (step lemma) a `F: 200` outcome ⇒ the same in the post-state |
| H6 | (two-state) for each step: every stored entry is unchanged; a `valid` order stays `valid` with the same `cert`; reservation, serial, decision and counters, once set, are unchanged |
| H7 | an op with `emitted = 1` has: `decision = Approve`; `request.csr.der = payload_der`; `request.csr.names = order.names`; `request.csr.public ∉ known_keys s`; its account owns its order; every authz of the order `valid` with `finalized_at < expires`; `reservation` built from `request` |
| H8 | under `cfg.policy = DenyAll`, every op has `emitted = 0` (no premise on the inputs); an order `invalid` by denial has an op with `decision = Deny` |
| H9 | (step lemma) a reply naming resource x is produced only when the principal owns x |
| H10 | (step lemma) R10 on an order that is not `ready` gives `orderNotReady` and the state `expire now s`; a `badCSR` leaves the order `ready` and the state `expire now s` |
| H11 | issuer keys and leaf keys pairwise distinct; account keys pairwise distinct and disjoint from issuer, leaf and CSR keys; CSR keys disjoint from account, issuer and leaf keys |
| H12 | no order, authz, policy request, reservation or token names `cfg.reserved`; every order names exactly `[cfg.allowed]` |
| RETRY | (A's side of `badNonce` retry) a refused request reaches no transition (F's theorem), and for A: `step cfg (expire t1 s) i t2 ≡ step cfg s i t2` for `t1 ≤ t2` — the retry evaluated at its own time has the same lifecycle effect as a first request at that time |

### A.6 The Rattle transition (crate `cat_acme`)

- `AcmeState` holds `Vec`s indexed by the newtypes, with an `impl Model` whose value is the
  twin's `State`. `pub fn transition(s: &mut AcmeState, cfg: &Config, input: Input, now: u64)
  -> (Vec<Effect>, Outcome)`, `#[total]`, with
  `ensures { (s.new, result.0, result.1) ≡ specs.step cfg.now s.old input now }`.
- `SignAuthorization` (the token) is a linear Rattle type (no `Drop`, no `Clone`, private
  constructor): only `transition` makes one, and the driver's stand-in signer consumes it by
  move. The twin's `tokens` is its model.
- **Order of work**: first the operation sub-machine (P0–P10 over one `Op` and the signer
  history), proved against the twin's `op_step`; then the request rows; then expiry.
- Every `u64` addition is guarded (serials, attempts, `now + lifetime`; at `u64` overflow the
  row fails closed as `500 serverInternal`, the same outcome as the twin's `serial_limit` row,
  with `now + lifetime` overflow refused before creation).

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

In the twin and in the implementation separately. Each recorded as bug | where | caught by.

1. a second `Sign` on a repeated finalize (R10 accepts `processing`) → H1 / refinement;
2. a completion accepted for a different `OperationId` (P6 drops `e.op = op`) → H1, H5;
3. the reply before the commit (P6 replies, P-next commits) → H5 step lemma;
4. `Deny` still emits `Sign` → H8;
5. bootstrap and ACME serials colliding (`next_serial Intermediate` starts at 1) → H2;
6. `Reconcile(NotSigned)` accepted after `SignExecuted` (P10 guard on `Uncertain` only) → H4;
7. a `VerifiedCsr` whose DER is not the finalize payload's (R10 drops the `der` check) → H7;
8. plus: ownership checked after status (R5 discloses first) → H9; expiry not applied first → RETRY/H10; a reserved name accepted → H12.

The model is in a checkout that only this lead's workers build. Plants are applied in that
checkout with nothing else building it and restored by `git checkout`, with `git status` clean
before and after (the house style of rattle-composite-mldsa). A separate worktree would need a
third Bazel output base, over the lead's budget of two (CONVENTIONS.md, "Output bases").

### A.9 Claims table (README, `acme/`)

Rows: each H, RETRY, the refinement, each trace; statuses exactly CONVENTIONS.md's. What stays
assumed and is listed as such: `VerifiedCsr`'s meaning (B), `AuthenticatedRequest`'s binding (C,
F), the signer protocol and token linearity in F's process (F), the policy's output being the
configured one (F's binding), `encode_tbs` injectivity (B), and the dispatcher's sequencing.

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

In this session F2 is the lowest priority: the build manifest and schema v2 start only once A1–A4
are committed or handed to workers.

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
