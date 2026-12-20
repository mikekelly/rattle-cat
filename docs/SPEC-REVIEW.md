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
| X expiry | `Acme.expire` = `expire_orders`, `expire_authzs`, `expire_challenges` (rev 2: a pending or processing challenge of a due authorization becomes `invalid`), each judged on the pre-expiry state; applied first by `Acme.step` to A's inputs only (`prepare`: the signer's inputs are not timed, rev 2) | ACME.md "Statuses"; I4 "Expiry"; RFC 8555 §7.1.3 `expires`, §7.1.6 |
| R1 newAccount | `Acme.new_account` (via `key_request … NewAccount`) | RFC 8555 §7.3, §7.3.1 (existing key → 200, fields ignored); ACME.md row 14; I4 H11 |
| R2 newOrder | `Acme.new_order`, `create_order`, `one_name` | RFC 8555 §7.4 (201), §6.7 `rejectedIdentifier`; ACME.md "newOrder is not idempotent"; H12 |
| R3 account | `account_request … (GetAccount b)` | RFC 8555 §7.3, §6.3 POST-as-GET; ACME.md row 13 |
| R4 orders list | `account_request … (GetOrders b)` → `OrderListR` | RFC 8555 §7.1.2.1; DECISIONS.md 1 |
| R5–R7, R9 | `owned_get` with `order_at`, `owner_of_authz`, `owner_of_challenge`, `owner_of_cert` | RFC 8555 §6.3, §7.4.2; ACME.md row 13; H9 |
| R8 challenge response | `Acme.respond` (behind the owner check in `account_request`) | RFC 8555 §7.5.1 (any JSON object; repeated response returns current state); ACME.md row 12 |
| R10 finalize | `Acme.finalize` → `finalize_csr` → `accept_finalize`; `known_keys`, `all_authzs_valid`, `outstanding` | RFC 8555 §7.4 (`orderNotReady`, `badCSR`); I4 "Finalize", "The policy request"; I2 `verify_csr` prohibited set; H10 |
| R11 | `account_request … OtherOperation`, `key_request` for non-newAccount routes | PLAN §A.4 R11 |
| C | `Acme.challenge_result`, `challenge_applies`, `order_after_valid`, `order_after_invalid` | RFC 8555 §7.1.6, §7.5.1; ACME.md "challenge_validation" |
| P1, P1a, P1b | `Op.policy_result` → `Op.approve` (`allocate`, `reservation_of`, `leaf_tbs`, `tbs_window`, `p1_state`, `token_of`). P1a (serial exhausted, checked first) → `NoSerial`; P1b (no window) → `PrepFailed` (rev 2): approval recorded, serial burned, no reservation or token, order error `serverInternal` | I4 "Policy results", "Approval", "The signing effect"; I2 `prepare_leaf` window `(now − 60, min (now + 86400) not_after)`; Astra S1 |
| P2 | `Op.deny` | I4 H8; ACME.md "Issuance policy denies" |
| P3 | `Op.policy_lost` | ACME.md injection `before_reservation` |
| P4 | `Op.sign_executed` (guard `Op.invoked`) | I4 "What A's transition sees"; A-CR1 |
| P5 | `Op.sign_not_executed` (guard `Op.not_invoked`) | I4; ACME.md `after_reservation` |
| P6 | `Op.sign_completed … Signed` → `commit_if` → `commit` (guard `entry_matches`/`record_matches`) | I4 "Commit"; H5 |
| P7 | `Op.sign_completed … SignFailed` (guard `failed_record`) | ACME.md "Signing fails definitely" |
| P8 | `Op.sign_completed … SignUncertain`, guard `ok_record` (rev 2: an `ok` production record of op with the reservation's TBS, else `Stale Mismatch`) | ACME.md `after_signing`; H4; Astra B1 |
| P9 | `Op.reconcile … FoundSignature` → `commit_if` | I4 "Reconcile(op, FoundSignature(e))" |
| P10 | `Op.reconcile … NotSigned` (guard `not_invoked`) | I4 "Reconcile(op, NotSigned)" |
| P0 | `Op.with_op` (unknown → `Stale NoSuchId`, wrong stage → `Stale WrongStage`), every other failed guard → `Stale Mismatch` | PLAN §A.4 P0; I4 H3 |
| S | `Op.signer_step` (rev 3: `SignerRun t r`, `SignerDrop t` carry the whole token; enabled only when exactly that token, op and TBS, is outstanding: `token_is`, `has_token`; it alone is removed: `drop_token`; `run_record`) | PLAN §A.3 "The signer as environment"; I4 "The signer", "Dropping a token" |
| Counters | `Op.actions`, `Op.successes` (from history and records); `Op` fields `emitted`, `acks`, `signatures`, `commits`; `Acme.counters` | PLAN §A.3; I4 "Counters"; A-CR1 |
| Bootstrap | `Acme.bootstrap cfg root inter leaf ider`, `bootstrap_state`; `ider` is the intermediate's DER, kept as `State.intermediate_der` (rev 2) | PLAN §A.3; I4 H11, H2; Astra B2 |
| Cert chain | `Acme.chain s k = [Leaf store[k].cert, IssuerDer intermediate_der]` (rev 2) | ACME.md "Resources"; Astra B2 |
| Effects | `EvaluatePolicy(PolicyRequest)` carries the stored request itself; `ValidateChallenge(c, attempt, token, account key)`; the challenge token comes with newOrder from F and is stored in the challenge (rev 2) | I4 effects; PROFILE ACME profile; Astra B2 |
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
5. **Effects (rev 2, Astra B2).** `EvaluatePolicy` carries the stored `PolicyRequest`;
   `ValidateChallenge` carries the challenge, the attempt, the challenge token (supplied by F with
   newOrder: F's obligation, 32 random bytes) and the account key, from which F computes the key
   authorization.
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
10. **Signer (rev 3).** `SignerRun t r` and `SignerDrop t` carry the whole token they consume
    and are enabled only when exactly that token (operation and TBS: `token_is`, `has_token`) is
    outstanding; they remove exactly that token (`drop_token`, every copy of it, of which there
    is at most one); the record's and history entry's operation is `t.op`. Without the exact
    token the input is a no-op, `Stale NoToken` (`Rev3.disabled-run`, `Rev3.disabled-drop`).
11. **Expiry** is one simultaneous step on the pre-expiry state: an order expires at its own
    `expires` if `pending`/`ready`, or if `pending` with a due authorization; a pending or
    processing challenge of a due authorization becomes `invalid` (rev 2). It is idempotent and
    monotone (`Retry.expire-twice`). The signer's inputs apply no expiry (rev 2); RETRY is stated
    for A's inputs.
12. **Commit** when the order is missing leaves orders unchanged; unreachable (Link `InvL`).

### A.3 Defects found in the table

No counterexample to any H was found: every law of §A.5 is proved as stated or stronger, with no
change to the table's semantics. Points that a reader of the table could take two ways are listed
in A.2 (4: R3/R11 on a `jwk` principal; 3: `404` problem type; 6: P10's order error). The proofs
needed these facts, which the table implies but does not state; they are now proved invariants:
an order that is `pending` or `ready` has no operation (`InvL`); a `PolicyPending` operation has no
decision, no reservation and `emitted = 0` (`q6`, `q7`); a `Deny` decision is only at `Denied`
(`q8`); an operation's CSR key is the CSR-key list's entry at its index (`InvK`).

### A.4 Revision 2 (after Astra's plan review, `781aef2` "Op.antt rev 2")

B1 (P8 guard), S1 (P1b `PrepFailed`, P1a first), B2 (effect contents, challenge token, chain),
S2.1 (untimed signer inputs), S2.2 (challenge expiry). Traces: `b1_*`, `p1a_stage`, `p1b_stage`,
`deadline_*`, `signer_untimed`, `success_chain` (twin `Kats.antt`); S5 traces in
`acme/laws/specs/Traces.antt`.

### A.4b Revision 3 (after Astra's re-review A-R2, `f748bec` "Op.antt rev 3")

- **S3, token association.** `SignerRun`/`SignerDrop` carry the `Token {op, tbs}` they consume; a
  held authorization for another TBS (or another state) is a no-op (`signer_other_tbs_*`,
  `Rev3.disabled-run`, `Rev3.disabled-drop`).
- **B4 / B-CR1, preparation domain.** `Op.prep_ok`: `prepare_leaf` refuses when `now < 60`, when
  `now ≥ 2524608000` (2050-01-01T00:00:00Z) or when the window is empty; then P1b (`PrepFailed`).
  P1a (serial exhausted) keeps its priority. Known answers `prep_too_early*`, `prep_too_late`,
  `prep_last_second`.
- **B-CR4.** `CsrError` gains `CsrLogFull`; R10 with `Err CsrLogFull` gives `500 serverInternal`,
  the order stays `ready`, no badCSR (`Acme.log_full`; `log_full_*`).
- **Overflow rows** (`0d07d08`): R2 `now + lifetime ≥ 2^64` and R8 `attempt + 1 ≥ 2^64` give
  `500 serverInternal`, nothing changed but expiry, placed after the ownership, name and capacity
  guards (`Rev3.overflow-new-order-500`, `Rev3.overflow-respond-500`).

### A.5 Injection point × operation (ACME.md "Failure injection points"; Astra A-R2 B6, A-R3 B3)

One row per operation (R1–R10, and the two F-only routes), one column per injection point. Each
cell is "n/a" with its reason, the witness (twin known answer, law, or checked-driver trace in
`tests/acme_traces.py`), or an Open F obligation. Driver traces marked "(worker R)" are being added
with this revision.

| Operation | before_authenticate | after_nonce_invalidate | before_reservation | after_reservation | after_signing | response_delivery | challenge_validation |
|---|---|---|---|---|---|---|---|
| R1 newAccount | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | twin `lost_new_account_retry` (retry finds the same account, 200); driver: newAccount loss observation (worker R) | n/a: no challenge validation on this route |
| R2 newOrder | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | twin `lost_new_order_retry` (not idempotent: a second order); driver: newOrder loss observation (worker R) | n/a: no challenge validation on this route |
| R3 account (POST-as-GET) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | a read: `Acme.account_request` answers from the expired state and changes nothing else, so the retry at its own time gets the reply a first request would (`Retry.RETRY`); twin `refuse_other_account` | n/a: no challenge validation on this route |
| R4 orders list | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | a read, as R3; twin `get_orders_owner`, `get_orders_other`; driver `get-orders` (worker R) | n/a: no challenge validation on this route |
| R5 order | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | twin `lost_reply_order` (R5 after a lost finalize reply); driver `lost_reply` | n/a: no challenge validation on this route |
| R6 authorization | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | a read, as R3; twin `refuse_other_authz` (ownership) | n/a: no challenge validation on this route |
| R7 challenge (read) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | a read, as R3; twin `refuse_other_challenge` | n/a: no challenge validation on this route |
| R8 challenge response | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | twin `lost_challenge_ack_retry`, `lost_challenge_ack_no_effect` (the retry is 200, no new validation); driver: challenge-ack loss observation (worker R) | twin `challenge_validation_order`, `challenge_validation_authz`, `challenge_effect`, `challenge_wrong_attempt`, `challenge_wrong_attempt_state`, `deadline_*`; laws `Steps.H3-challenge`; driver `challenge_validation`, live wrong-attempt challenge result (worker R), `deadline` |
| R9 certificate | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | n/a: no operation is created or signed by this route | twin `lost_reply_cert`, `success_chain`; driver `lost_reply` | n/a: no challenge validation on this route |
| R10 finalize | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | Open, F obligation: no A transition (no event in `es`, so the twin's state is unchanged by `run`); F proves the refusal reaches no transition, the lifecycle is unchanged, the nonce is invalidated, and the retry with the fresh nonce is evaluated as a first request at its own time (A's side: `Retry.RETRY`, `Retry.signer-untimed`) | twin `lost`, `before_reservation_*`; driver `before_reservation` | twin `dropped`, `after_reservation_*`; driver `after_reservation`; law `H2-tokens` | twin `uncertain_*`, `b1_*`; laws `H4-uncertain-record`, `H4-resolution`, `H4-P10-stale`, `H4-suffix`; driver `uncertain`, `b1_false_uncertainty` | twin `lost_reply_*` (then R5, R9, never another finalize); driver `lost_reply` (repeated finalize is `overlapping_finalize`); laws `H5-reply`, `H6` | n/a: no challenge validation on this route |
| GET /directory (F only) | n/a: unauthenticated GET, no JWS | n/a: no nonce consumed | n/a | n/a | n/a | Open, F obligation: a stateless GET; the retry renders the same directory | n/a |
| HEAD/GET newNonce (F only) | n/a: unauthenticated | n/a: issues a nonce, consumes none | n/a | n/a | n/a | Open, F obligation: the lost nonce is never used; the retry issues a fresh one | n/a |

### A.6 Sign events (A-R3 S1)

`H1-sign-events`: over any input sequence from bootstrap, at most one step emits a `Sign` for any one operation (`signs_for … ≤ 1`; per order by `op-unique` and `H1-order`), and the number of emitting steps is at most the number of operations created (`signs … ≤ length ops`, through `esum-step`: each emitting step raises the sum of the emitted counters by exactly one at the emitting operation and no step lowers it). `H7-from-sign` and `H9-deferred-all` export the creation-index equality `length (run s0 (take k es)).ops ≡ op index`.

### A.7 Leaf preparation completeness (Astra A-R3 B4): B's obligation, Open

The twin's `tbs_window cfg now` (`Op.prep_ok`) is the specification of when the leaf can be
prepared. B's `prepare_leaf(csr, issuer, serial, now, profile)` must agree with it exactly, under
these premises: (1) `issuer` is the valid bootstrap `IssuerInfo` of the intermediate (its name, SKI,
`not_after` and `IssuerId` those of bootstrap); (2) the issuer's expiry is representable
(`not_after ≤ 2524607999`, the last UTCTime second); (3) `serial` was allocated by A for that issuer
(Intermediate) and is positive and below 2^63; (4) `csr` is a `VerifiedCsr` (B's ghost `ok`);
(5) `profile` is the approved leaf profile. Then `prepare_leaf` returns `Ok p` exactly when
`tbs_window cfg now ≡ Some w`, and `p.tbs ≡ encode_tbs (leaf_tbs csr serial w)`; it returns `Err`
exactly when `tbs_window cfg now ≡ None`. Frozen I2 states the success equation and the
empty-window refusal only; the converse is B's obligation, **Open**. The twin's `late_cfg` fixture
(notAfter 9000000000) is abstract-only; `boundary_sign` is the representable boundary (a window
ending exactly at the issuer's notAfter 2524607999).
