#!/usr/bin/env python3
"""The reproducible mixed-chain recipe (W0-R2 S5): OpenSSL 3.5.5 builds and verifies a chain of
the phase-1 PKI profile's shape, ML-DSA-87 root and intermediate and an ML-DSA-65 leaf signed
with ML-DSA-87 (rattle-http docs/PROFILE.md "PKI profile"), with the profile's extensions.

Usage: python3 -I acceptance/mixed_chain.py [--keep DIR]

It shows that the OpenSSL that the launcher uses can verify exactly this kind of chain under the
launcher's own options, so that the external `verify_chain` and `s_client` checks of a run mean
something: the positive check must pass, and each negative control must fail.

  * positive: `openssl verify -x509_strict -CAfile root -untrusted intermediate
    -verify_hostname example.test -purpose sslserver leaf`, with no default store;
  * another root of the same name (a fresh key) as the only anchor: refused;
  * the wrong host name (cat.test): refused;
  * the algorithms OpenSSL reports for each certificate are the profile's.

The launcher runs it once per invocation (`mixed_chain` check). Every key is fresh and
throw-away, in a private temporary directory that is removed afterwards. This is trusted test
code (THEOREM.md A-LAUNCH); it binds no socket.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

INTER_EXT = ("basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
             "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
LEAF_EXT = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\nsubjectAltName=critical,DNS:example.test\n"
            "authorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=none\n")


def env_for(workdir):
    """OpenSSL with no default trust store and no system configuration."""
    nothing = os.path.join(workdir, "no-default-store")
    return {"PATH": "/usr/bin:/bin", "HOME": workdir, "SSL_CERT_FILE": nothing, "SSL_CERT_DIR": nothing}


def _ossl(env, cwd, *args):
    r = subprocess.run(["openssl", *args], env=env, cwd=cwd, capture_output=True, timeout=60)
    return r.returncode, r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")


def _write(path, text):
    with open(path, "w") as f:
        f.write(text)


def recipe(workdir):
    """Build the chain in workdir and run the checks. Returns a list of problems (empty: pass)."""
    env = env_for(workdir)
    problems = []

    def must(code, out, what):
        if code != 0:
            problems.append(f"{what} failed: {out.strip().splitlines()[-1] if out.strip() else code}")
        return code == 0

    for name, ext in (("inter.ext", INTER_EXT), ("leaf.ext", LEAF_EXT)):
        _write(os.path.join(workdir, name), ext)
    steps = [
        ("root key", ["genpkey", "-algorithm", "ML-DSA-87", "-out", "root.key"]),
        ("other root key", ["genpkey", "-algorithm", "ML-DSA-87", "-out", "other.key"]),
        ("intermediate key", ["genpkey", "-algorithm", "ML-DSA-87", "-out", "inter.key"]),
        ("leaf key", ["genpkey", "-algorithm", "ML-DSA-65", "-out", "leaf.key"]),
        ("root", ["req", "-x509", "-new", "-key", "root.key", "-subj", "/CN=rattle-cat test root 0123456789abcdef",
                  "-days", "1", "-set_serial", "1", "-config", "/dev/null",
                  "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                  "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
                  "-out", "root.pem"]),
        ("other root", ["req", "-x509", "-new", "-key", "other.key",
                        "-subj", "/CN=rattle-cat test root 0123456789abcdef", "-days", "1", "-set_serial", "1",
                        "-config", "/dev/null", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
                        "-out", "other.pem"]),
        ("intermediate", ["x509", "-new", "-force_pubkey", "inter.key",
                          "-subj", "/CN=rattle-cat test intermediate 0123456789abcdef", "-CA", "root.pem",
                          "-CAkey", "root.key", "-set_serial", "2", "-days", "1", "-extfile", "inter.ext",
                          "-out", "inter.pem"]),
        ("leaf", ["x509", "-new", "-force_pubkey", "leaf.key", "-subj", "/", "-CA", "inter.pem", "-CAkey", "inter.key",
                  "-set_serial", "1", "-days", "1", "-extfile", "leaf.ext", "-out", "leaf.pem"]),
    ]
    for what, args in steps:
        if not must(*_ossl(env, workdir, *args), what):
            return problems
    verify = ["verify", "-x509_strict", "-no-CApath", "-no-CAstore", "-purpose", "sslserver"]
    code, out = _ossl(env, workdir, *verify, "-CAfile", "root.pem", "-untrusted", "inter.pem",
                      "-verify_hostname", "example.test", "leaf.pem")
    must(code, out, "positive verify")
    code, _ = _ossl(env, workdir, *verify, "-CAfile", "other.pem", "-untrusted", "inter.pem",
                    "-verify_hostname", "example.test", "leaf.pem")
    if code == 0:
        problems.append("negative control passed: another root of the same name was accepted as the anchor")
    code, _ = _ossl(env, workdir, *verify, "-CAfile", "root.pem", "-untrusted", "inter.pem",
                    "-verify_hostname", "cat.test", "leaf.pem")
    if code == 0:
        problems.append("negative control passed: the wrong host name was accepted")
    for name, key_alg in (("root.pem", "ML-DSA-87"), ("inter.pem", "ML-DSA-87"), ("leaf.pem", "ML-DSA-65")):
        code, out = _ossl(env, workdir, "x509", "-noout", "-text", "-in", name)
        sig = set(re.findall(r"Signature Algorithm: (\S+)", out))
        pub = re.findall(r"Public Key Algorithm: (\S+)", out)
        if code != 0 or sig != {"ML-DSA-87"} or pub != [key_alg]:
            problems.append(f"{name}: algorithms {sorted(sig)} / {pub}, expected ML-DSA-87 / {key_alg}")
    return problems


def run(keep=None):
    workdir = keep or tempfile.mkdtemp(prefix="cat-mixed-chain-")
    os.chmod(workdir, 0o700)
    try:
        return recipe(workdir)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [f"recipe could not run: {type(e).__name__}"]
    finally:
        if keep is None:
            shutil.rmtree(workdir, ignore_errors=True)


def main(argv):
    keep = None
    if argv[1:2] == ["--keep"] and len(argv) == 3:
        keep = argv[2]
        os.makedirs(keep, exist_ok=True)
    elif len(argv) > 1:
        print(__doc__.strip().splitlines()[3], file=sys.stderr)
        return 2
    problems = run(keep)
    for p in problems:
        print(f"mixed chain: {p}")
    print("mixed chain: pass" if not problems else "mixed chain: FAIL")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
