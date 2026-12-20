# Specification review

## A. The twin (`acme/twin`, crate `cat_acme_twin`) — worker T

The twin is AnTT only, written from PLAN.md §A.2–§A.4 (commit 9efd9e9), ACME.md, INTERFACES.md
I2/I4 and RFC 8555, never from `cat_acme`. Files: `specs/State.antt` (vocabulary and state),
`specs/Op.antt` (the operation sub-machine and the signer; frozen at `c692dcf` for worker R),
`specs/Acme.antt` (expiry, requests, challenge results, `step`, `run`, `bootstrap`, `counters`),
`specs/OpKats.antt` and `specs/Kats.antt` (known answers by evaluation). The laws are in
`acme/laws` (crate `cat_acme_laws`, `specs/Laws.antt` states every H).

### A.1 Row → definition → source

| Row | Twin definition | Source |
|---|---|---|
| X expiry | `Acme.expire` = `expire_orders` ∘ `expire_authzs`, each order/authz judged on the pre-expiry state (`expire_order`, `expire_authz`, `authz_due`, `any_due`); applied first by `Acme.step` | ACME.md "Statuses"; I4 "Expiry"; RFC 8555 §7.1.3 `expires`, §7.1.6 |
| R1 newAccount | `Acme.new_account` (via `key_request … NewAccount`) | RFC 8555 §7.3, §7.3.1 (existing key → 200, fields ignored); ACME.md row 14; I4 H11 |
| R2 newOrder | `Acme.new_order`, `create_order`, `one_name` | RFC 8555 §7.4 (201), §6.7 `rejectedIdentifier`; ACME.md "newOrder is not idempotent"; H12 |
| R3 account | `account_request … (GetAccount b)` | RFC 8555 §7.3, §6.3 POST-as-GET; ACME.md row 13 |
| R4 orders list | `account_request … (GetOrders b)` → `OrderListR` | RFC 8555 §7.1.2.1; DECISIONS.md 1 |
| R5–R7, R9 | `owned_get` with `order_at`, `owner_of_authz`, `owner_of_challenge`, `owner_of_cert` | RFC 8555 §6.3, §7.4.2; ACME.md row 13; H9 |
| R8 challenge response | `Acme.respond` (behind the owner check in `account_request`) | RFC 8555 §7.5.1 (any JSON object; repeated response returns current state); ACME.md row 12 |
| R10 finalize | `Acme.finalize` → `finalize_csr` → `accept_finalize`; `known_keys`, `all_authzs_valid`, `outstanding` | RFC 8555 §7.4 (`orderNotReady`, `badCSR`); I4 "Finalize", "The policy request"; I2 `verify_csr` prohibited set; H10 |
| R11 | `account_request … OtherOperation`, `key_request` for non-newAccount routes | PLAN §A.4 R11 |
| C | `Acme.challenge_result`, `challenge_applies`, `order_after_valid`, `order_after_invalid` | RFC 8555 §7.1.6, §7.5.1; ACME.md "challenge_validation" |
| P1, P1a, P1b | `Op.policy_result` → `Op.approve` (`allocate`, `reservation_of`, `leaf_tbs`, `tbs_window`, `p1_state`, `token_of`) | I4 "Policy results", "Approval", "The signing effect"; I2 `prepare_leaf` window `(now − 60, min (now + 86400) not_after)` |
| P2 | `Op.deny` | I4 H8; ACME.md "Issuance policy denies" |
| P3 | `Op.policy_lost` | ACME.md injection `before_reservation` |
| P4 | `Op.sign_executed` (guard `Op.invoked`) | I4 "What A's transition sees"; A-CR1 |
| P5 | `Op.sign_not_executed` (guard `Op.not_invoked`) | I4; ACME.md `after_reservation` |
| P6 | `Op.sign_completed … Signed` → `commit_if` → `commit` (guard `entry_matches`/`record_matches`) | I4 "Commit"; H5 |
| P7 | `Op.sign_completed … SignFailed` (guard `failed_record`) | ACME.md "Signing fails definitely" |
| P8 | `Op.sign_completed … SignUncertain` | ACME.md `after_signing`; H4 |
| P9 | `Op.reconcile … FoundSignature` → `commit_if` | I4 "Reconcile(op, FoundSignature(e))" |
| P10 | `Op.reconcile … NotSigned` (guard `not_invoked`) | I4 "Reconcile(op, NotSigned)" |
| P0 | `Op.with_op` (unknown → `Stale NoSuchId`, wrong stage → `Stale WrongStage`), every other failed guard → `Stale Mismatch` | PLAN §A.4 P0; I4 H3 |
| S | `Op.signer_step` (`SignerRun`, `SignerDrop`, `token_for`, `without`, `run_record`) | PLAN §A.3 "The signer as environment"; I4 "The signer", "Dropping a token" |
| Counters | `Op.actions`, `Op.successes` (from history and records); `Op` fields `emitted`, `acks`, `signatures`, `commits`; `Acme.counters` | PLAN §A.3; I4 "Counters"; A-CR1 |
| Bootstrap | `Acme.bootstrap`, `bootstrap_state` | PLAN §A.3; I4 H11, H2 |
| `run` | `Acme.run` over `List Event` (`Event { input; now }`) | PLAN §A.5 |

### A.2 Decisions the table left open

1. **Representations.** Identifiers are one-field records (`ix`, `Serial.value`). `Tbs`, `Cert`,
   `Csr` are records (a record is the free product: equal exactly when every field is).
   `next_serial` is a record `{root, intermediate}`, `issuer_keys` a record `{root, intermediate}`.
   History and records grow at the end (`++ [x]`); a record index (`EntryId`) is stable.
2. **Config gains `issuer_not_after`**, the intermediate's notAfter, which `tbs_window` needs
   (I2's `prepare_leaf` reads `issuer.not_after`). `phase1 policy allowed reserved not_after`
   fixes the other constants. `now − 60` truncates at 0.
3. **Outcomes.** `Outcome = Reply HttpReply | NoReply | Applied | Stale StaleReason`, `HttpReply =
   Ok200 Resource | Created201 Resource | Fail status Problem`. The table's `F:` replies are `Reply`
   outcomes of the P row that resolves the operation; they are not tagged apart from request
   replies (H5's reply lemma is stated for `OpIn` inputs). An unknown resource is
   `Fail 404 malformed` on every route (R3 says `404 malformed`; R5–R9 say `404`).
   Stale reasons: `NoSuchId`, `WrongStage`, `Mismatch`, `NoToken` (signer input with no token).
4. **Principals of the wrong kind (R3 vs R11).** `NewAccountKey` on newOrder gives R2's
   `400 accountDoesNotExist`; on every other route but newAccount, R11's `400 malformed` (before
   R3–R10's 404/403). `ByAccount` on newAccount is R1's `400 malformed`. `NewAccount` takes its key
   from the principal (the `jwk`); it has no payload of its own.
5. **Effects.** `EvaluatePolicy(op)` carries the OperationId (the request is stored by it);
   `ValidateChallenge(c, attempt)` carries no key authorization (F computes it). Both as PLAN §A.4.
6. **Order errors.** P1a, P1b, P3, P5, P7 and P10 set `error serverInternal`; P2 sets
   `unauthorized`; expiry and a failed challenge set **no** order error (the challenge carries
   `unauthorized`). So "invalid by denial" (H8) is `order.error = Some unauthorized`. If F renders
   the challenge's error into the order, H8's second half must keep using the order's own field.
7. **R10.** "any authz of o not valid or now ≥ expires" reads each authorization's own `expires`
   (`all_authzs_valid`). Outstanding operations are those at `PolicyPending`, `Signing`, `Executed`
   or `Uncertain`. `known_keys` is account keys ++ issuer keys ++ leaf keys (I2's prohibited set,
   without CSR keys: two orders may use one CSR key; H11 does not forbid it).
8. **C.** "all its authzs valid" is judged after this authorization becomes valid.
   `validated = now`; `Invalid` sets the challenge's `error unauthorized`.
9. **P1.** The stored decision is the input's `Approve p` (one profile in phase 1). The policy's
   decision is `decide cfg.policy` (I-D: the configured one; F's binding).
10. **Signer.** `SignerRun`/`SignerDrop` remove every token of op (`without`); the record's `op` is
    the input's op. A disabled signer input is `Stale NoToken`.
11. **Expiry** is one simultaneous step on the pre-expiry state: an order expires at its own
    `expires` if `pending`/`ready`, or if `pending` with a due authorization. It is idempotent and
    monotone (`Retry.expire-twice`).
12. **Commit** when the order is missing leaves orders unchanged; unreachable (Link `InvL`).

### A.3 Defects found in the table

No counterexample to any H was found: every law of §A.5 is proved as stated or stronger, with no
change to the table's semantics. Points that a reader of the table could take two ways are listed
in A.2 (4: R3/R11 on a `jwk` principal; 3: `404` problem type; 6: P10's order error). The proofs
needed these facts, which the table implies but does not state; they are now proved invariants:
an order that is `pending` or `ready` has no operation (`InvL`); a `PolicyPending` operation has no
decision, no reservation and `emitted = 0` (`q6`, `q7`); a `Deny` decision is only at `Denied`
(`q8`); an operation's CSR key is the CSR-key list's entry at its index (`InvK`).
