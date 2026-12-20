"""The planted bugs of A's twin (rattle-cat docs/PLAN.md §A.8, corrected after Astra's review S4),
as exact patches: applies bug N to the working tree.

    python3 -I tests/mutations.py N           # plant bug N
    python3 -I tests/mutations.py --check     # every patch matches exactly once, nothing written

Plant only in a disposable checkout (CONVENTIONS.md, "Twins, mutation and planted bugs"; Astra
S7), never in the main one: `git -C ~/code/rattle-cat worktree add <dir> HEAD`, plant there, build
`//acme/twin:cat_acme_twin //acme/laws:cat_acme_laws` through slice-lock, record which theorem
fails first, then `git checkout -- acme` there; expunge and remove the worktree at the end.
Each replacement must match exactly once, or nothing is written. The results are in
docs/PROOFS.md, section A.
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OP = "acme/twin/specs/Op.antt"
ACME = "acme/twin/specs/Acme.antt"

BUGS = {
    1: ("A second Sign for an order: finalize accepted whatever the order's status, so a second "
        "operation is created on the same order and can be driven through approval",
        [(ACME, "      (cond (not (order_is_ready x.status)) (refuse s 403 orderNotReady)\n      (elim csr [",
                "      (cond false (refuse s 403 orderNotReady)\n      (elim csr [")]),
    2: ("A completion accepted with another operation's record: the binding of the record to the "
        "operation, its TBS and the signature is bypassed (any ok record)",
        [(OP, "  | Some r ↦ cond (entry_matches s e o r.tbs sig) (commit s o p r sig, [], out) (stale s Mismatch) ]",
              "  | Some r ↦ cond (elim (get_elem? s.records e.ix) [ None ↦ false | Some x ↦ x.ok ]) "
              "(commit s o p r sig, [], out) (stale s Mismatch) ]")]),
    3: ("The finalize reply before the commit: P6 checks the record, replies 200 and only accepts the "
        "signature; the commit would come later",
        [(OP, "  Signed sig e ↦ commit_if s o p sig e (Reply (Ok200 (OrderR p.order)))",
              "  Signed sig e ↦ elim p.reservation [ None ↦ stale s Mismatch | Some r ↦ "
              "cond (entry_matches s e o r.tbs sig) "
              "(put_op s o (record p { signatures = 1 }), [], Reply (Ok200 (OrderR p.order))) (stale s Mismatch) ]")]),
    4: ("Deny still emits a Sign (P2 counts a Sign effect)",
        [(OP, "(record p { stage = Denied; decision = Some Deny })",
              "(record p { stage = Denied; decision = Some Deny; emitted = 1 })")]),
    5: ("Bootstrap and ACME serials collide: the next intermediate serial starts at 1",
        [(ACME, "intermediate = record { value = 2 } };", "intermediate = record { value = 1 } };")]),
    6: ("Reconcile(NotSigned) accepted after execution: P10 without its NotInvoked guard",
        [(OP, "  | NotSigned ↦\n    cond (not_invoked o s.history)\n",
              "  | NotSigned ↦\n    cond true\n")]),
    7: ("A VerifiedCsr whose DER is not the finalize payload's accepted (R10 drops the DER check)",
        [(ACME, "  cond (not (bytes_eqb c.der der)) (refuse s 400 (badCSR DerMismatch))",
                "  cond false (refuse s 400 (badCSR DerMismatch))")]),
    8: ("orderNotReady disclosed to a non-owner: R10 checks the status before ownership",
        [(ACME, "      cond (not (same_account a x.account)) (refuse s 403 unauthorized)\n"
                "      (cond (not (order_is_ready x.status)) (refuse s 403 orderNotReady)\n",
                "      cond (not (order_is_ready x.status)) (refuse s 403 orderNotReady)\n"
                "      (cond (not (same_account a x.account)) (refuse s 403 unauthorized)\n")]),
    9: ("A reserved name accepted by newOrder (R2 without the reserved-name check)",
        [(ACME, "      cond (bytes_eqb n cfg.reserved || not (bytes_eqb n cfg.allowed))",
                "      cond (not (bytes_eqb n cfg.allowed))")]),
}


def patched(n):
    _, patches = BUGS[n]
    texts = {}
    for path, old, new in patches:
        text = texts.get(path) or (ROOT / path).read_text()
        if text.count(old) != 1:
            raise SystemExit(f"bug {n}: the text to replace occurs {text.count(old)} times in {path}")
        texts[path] = text.replace(old, new)
    return texts


def main():
    if sys.argv[1:] == ["--check"]:
        for n in BUGS:
            patched(n)
        print(f"all {len(BUGS)} patches match exactly once")
        return
    if len(sys.argv) != 2 or not sys.argv[1].isdigit() or int(sys.argv[1]) not in BUGS:
        raise SystemExit(f"usage: mutations.py N | --check, N one of {sorted(BUGS)}")
    n = int(sys.argv[1])
    for path, text in patched(n).items():
        (ROOT / path).write_text(text)
    print(f"planted bug {n}: {BUGS[n][0]}")


if __name__ == "__main__":
    main()
