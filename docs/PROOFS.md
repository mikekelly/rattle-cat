# Proof records

## A. The ACME twin and its laws (worker T)

Crates: `acme/twin` (`cat_acme_twin`, the specification) and `acme/laws` (`cat_acme_laws`, the
theorems). Verdict: `~/code/rattle-http/tools/slice-lock 8-15 -- bash -c 'bazel build
//acme/twin:cat_acme_twin //acme/laws:cat_acme_laws 9>&-'` exits 0. No axiom, no `unproved`, no
`proved = False`, no raised step limit, no `prove!`. Every law over runs has the premise
`bootstrap cfg root inter leaf ider ≡ Some s0` and holds for every configuration and every finite
list `es` of `(input, now)` events, the signer's inputs among them. H1's `sign_actions` is A-CR1's
(count of `Invoked(op)`): **H1 is conditional on A-CR1's approval** (Astra B4).

### A.1 Theorems (`acme/laws/specs/Laws.antt` unless noted)

| Law | Theorems |
|---|---|
| H1 | `H1` (per operation), `H1-counters` (every OperationId), `H1-order` (per order: every op of order j is its op; the order's counters satisfy the chain), `op-unique` |
| H2 | `H2-unique`, `H2-sign-fresh`, `H2-reservation` (the emitting step creates the reservation: Intermediate, the token's serial and TBS, the stored request's CSR), `H2-tokens` |
| H3 | `Steps.H3-stale-no-op`, `Steps.H3-only-outstanding`, `Steps.H3-challenge` |
| H4 | `H4-uncertain`, `H4-uncertain-record` (exactly one ok record with the reservation's TBS, signatures 0, commits 0, order processing), `H4-resolution` (only FoundSignature with that record resolves, and commits), `H4-no-sign`, `H4-once`, `H4-no-not-signed`, `H4-P10-stale` |
| H5 | `H5`, `H5-exact` (the record is unique), `H5-reply` |
| H6 | `H6` (two-state: places kept, op facts kept, valid stays valid with its cert), `H6-monotone` |
| H7 | `H7` (state form), `H7-history` (the accepted finalize at position k with its pre-state facts, the accepted Approve at k' > k that emitted the Sign), `Accept.accepted-finalize` |
| H8 | `H8-no-sign` (DenyAll, no premise on inputs), `H8-denial`, `H8-denial-history` and `H8-deny-history` (both directions over es) |
| H9 | `Steps.H9-owner-only`, `Steps.H9-before-status`, `Accept.H9-errors`, `Accept.H9-new-account`, `Accept.H9-deferred`, `H9-deferred-owner` |
| H10 | `Steps.H10-not-ready`, `Steps.H10-bad-csr` (ownership-qualified, no effects) |
| H11 | `H11`, `H11-append-only` |
| H12 | `H12`, `Accept.H12-refused` |
| RETRY | `Retry.RETRY` (A inputs), `Retry.expire-twice`, `Retry.expire-idem`, `Retry.signer-untimed` |

Known answers: `acme/twin/specs/Kats.antt`, `OpKats.antt`, `acme/laws/specs/Traces.antt`.

### A.2 Planted bugs (`tests/mutations.py`, run in a disposable worktree)

See the table below; "caught by" lists the declarations the build refused (known answers of the
twin first, then the laws with the twin's known-answer modules removed).
