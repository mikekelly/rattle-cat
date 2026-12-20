"""F-M1: F's bootstrap and one signer execution, checked by OpenSSL 3.5.5.

    python3 -I tests/signer_chain.py [bazel-bin/app/signer/check/signer_check] [--keep DIR]

The proved driver (app/signer/check) runs `cat_signer::bootstrap` with FixtureEntropy at T0 (the
root's self-certificate and the intermediate signed by `issue_by_root`, the `cat.test` leaf by
`issue_by_intermediate`), drives A's `transition` to a `SignAuthorization` for `example.test` with
P's CSR (B's `build_csr`, verified by B's `verify_csr`), prepares the leaf with B's `prepare_leaf`
at `Signer::take_serial`, and runs `Signer::execute` once; then A's `SignExecuted` and
`SignCompleted(Signed(sig, entry))`. This test checks, with OpenSSL 3.5.5 only:

- the bootstrap chain: `openssl verify -CAfile root.pem -untrusted inter.pem boot.pem`
  (ML-DSA-87 root and intermediate, ML-DSA-65 `cat.test` leaf), and the serials Root 1, Root 2,
  Intermediate 1 of A's bootstrap state;
- P's CSR: `openssl req -verify`;
- the issued leaf: `openssl verify -CAfile root.pem -untrusted inter.pem issued.pem`, serial
  Intermediate 2 (A's next_serial after bootstrap), SAN `example.test`, and the CSR's key;
- A's outcomes for finalize, policy, the signer's record, SignExecuted and SignCompleted, and one
  stored certificate;
- refusals: the issued leaf with one signature octet changed, and the issued leaf against the
  intermediate alone as anchor (`-partial_chain` off), do not verify.

Exits 0 only if every check passes.
"""

import base64
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT = os.path.join(ROOT, "bazel-bin", "app", "signer", "check", "signer_check")
failures = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def openssl(*args):
    return subprocess.run(["openssl"] + list(args), capture_output=True, check=False, timeout=60)


def pem(der, label="CERTIFICATE"):
    b = base64.b64encode(der).decode()
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (
        label, "\n".join(b[i:i + 64] for i in range(0, len(b), 64)), label)


def text_of(path):
    return openssl("x509", "-in", path, "-noout", "-text").stdout.decode()


def serial_of(path):
    return openssl("x509", "-in", path, "-noout", "-serial").stdout.decode().strip()


def main():
    args = sys.argv[1:]
    keep = None
    if "--keep" in args:
        i = args.index("--keep")
        keep = args[i + 1]
        del args[i:i + 2]
    binary = args[0] if args else DEFAULT
    d = keep or tempfile.mkdtemp(prefix="cat-signer-")
    os.makedirs(d, exist_ok=True)
    path = lambda n: os.path.join(d, n)

    check(openssl("version").stdout.decode().startswith("OpenSSL 3.5.5 "), "OpenSSL 3.5.5")
    t0 = int(time.time())
    p = subprocess.run([binary], input=("%d\n" % t0).encode(), capture_output=True, timeout=120)
    lines = p.stdout.decode().splitlines()
    check(p.returncode == 0, "driver exits 0")
    fields = {}
    for ln in lines:
        k, _, v = ln.partition(" ")
        fields[k] = v
    want = ("root", "inter", "boot", "csr", "issued", "serial", "outcomes", "stored")
    check(all(k in fields for k in want), "driver prints " + ", ".join(want))
    if failures:
        print("\n".join(lines[:5]))
        return 1
    der = {k: bytes.fromhex(fields[k]) for k in ("root", "inter", "boot", "csr", "issued")}
    for k in ("root", "inter", "boot", "issued"):
        with open(path(k + ".pem"), "w") as f:
            f.write(pem(der[k]))
    with open(path("csr.pem"), "w") as f:
        f.write(pem(der["csr"], "CERTIFICATE REQUEST"))
    at = str(t0 + 100)

    def verify(leaf, anchor="root.pem", untrusted="inter.pem"):
        a = ["verify", "-attime", at, "-CAfile", path(anchor)]
        if untrusted:
            a += ["-untrusted", path(untrusted)]
        return openssl(*(a + [path(leaf)]))

    v = verify("boot.pem")
    check(v.returncode == 0 and b": OK" in v.stdout, "bootstrap chain verifies: root -> intermediate -> cat.test")
    v = verify("issued.pem")
    check(v.returncode == 0 and b": OK" in v.stdout, "issued leaf verifies: root -> intermediate -> example.test")
    rt, it, bt, lt = (text_of(path(k + ".pem")) for k in ("root", "inter", "boot", "issued"))
    check("ML-DSA-87" in rt and "ML-DSA-87" in it, "root and intermediate keys are ML-DSA-87")
    check("ML-DSA-65" in bt and "ML-DSA-65" in lt, "cat.test and issued leaf keys are ML-DSA-65")
    check(serial_of(path("root.pem")) == "serial=01", "root serial 1 (Root domain)")
    check(serial_of(path("inter.pem")) == "serial=02", "intermediate serial 2 (Root domain)")
    check(serial_of(path("boot.pem")) == "serial=01", "cat.test serial 1 (Intermediate domain)")
    check(serial_of(path("issued.pem")) == "serial=02" and fields["serial"] == "2",
          "issued serial 2 (Intermediate domain, A's next_serial after bootstrap)")
    check("DNS:cat.test" in bt, "bootstrap leaf names cat.test")
    check("DNS:example.test" in lt, "issued leaf names example.test")
    r = openssl("req", "-in", path("csr.pem"), "-noout", "-verify")
    check(r.returncode == 0, "P's CSR self-signature verifies")
    ck = openssl("req", "-in", path("csr.pem"), "-noout", "-pubkey").stdout
    lk = openssl("x509", "-in", path("issued.pem"), "-noout", "-pubkey").stdout
    check(ck != b"" and ck == lk, "issued leaf carries the CSR's key")
    check(fields["outcomes"].split() == ["noreply", "noreply", "applied", "applied", "ok200"],
          "A: finalize, policy (Sign), signer record, SignExecuted, SignCompleted -> 200")
    check(fields["stored"] == "1", "A stores one certificate")
    bad = bytearray(der["issued"])
    bad[-1] ^= 1
    with open(path("bad.pem"), "w") as f:
        f.write(pem(bytes(bad)))
    v = verify("bad.pem")
    check(v.returncode != 0, "issued leaf with one signature octet changed is refused")
    v = verify("issued.pem", anchor="inter.pem", untrusted=None)
    check(v.returncode != 0, "issued leaf with the intermediate alone as trust anchor is refused")
    print("%s: %d failure(s)%s" % ("PASS" if not failures else "FAIL", len(failures),
                                   "; files in " + d if keep else ""))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
