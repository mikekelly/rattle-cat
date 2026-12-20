#!/usr/bin/env python3
"""Generate the three fixture traces (success, deny, lost_reply) as schema-v1 evidence.

Usage: python3 -I fixtures/make_fixtures.py   (rewrites fixtures/*.json)

The traces are the expected shapes of the phase-1 runs (rattle-http docs/THEOREM.md and
docs/ACME.md), written down before any component exists. Every fingerprint is a SHA-256 of a
fixed label, standing in for a real certificate or key, so none can be mistaken for real
evidence. Every boundary is marked "fixture", and the acceptance harness would count it as a
fixture whatever this file said.
"""

import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
HEALTH_BODY_SHA256 = hashlib.sha256(b"rattle-cat ok\n").hexdigest()


def fp(label):
    return hashlib.sha256(b"rattle-cat fixture: " + label.encode()).hexdigest()


PINS = [
    ("rattle_sha3", "74185faa48d67e42f3b32d1404e2fdb7fa183626"),
    ("rattle_sha2", "c8a2f372bf1d2ef11ce38808f30d88265876072d"),
    ("rattle_mlkem", "da3d2c75fd55c10c835331e4d2ad5212e61929d0"),
    ("rattle_x25519", "49998022bca3ce25831544485374f5f0ecf722de"),
    ("rattle_x25519mlkem768", "0d2f618c121f35fc06f8be172bfea60168e63bb7"),
    ("rattle_mldsa", "f36032f396461e2c6e6f765230f46ea36685694d"),
]
DEVIATIONS = ["tls-no-hrr", "tls-no-keyupdate", "tls-single-suite-group-scheme",
              "acme-no-post-as-get-directory-newnonce", "acme-no-es256",
              "acme-no-revoke-keychange-contact", "acme-one-identifier",
              "x509-byte-equal-names", "http-one-request-per-connection"]
PROFILE = {"version": "0x0304", "cipher_suite": "0x1302", "group": "0x11ec",
           "cv_scheme": "0x0905", "cert_sig_scheme": "0x0906", "alpn": "http/1.1"}
ITEMS = [
    ("B1", "ca:verify_jws"), ("B2", "ca:transition"), ("B3", "enroll:build_csr"), ("B3", "ca:verify_csr"),
    ("B4", "ca:bootstrap"), ("B4", "ca:issue_leaf"), ("B5", "enroll:path_ca"),
    ("B5", "enroll:check_enrolled_download"), ("B5", "enroll:check_enrolled_health"), ("B6", "ca:mldsa"),
    ("B6", "enroll:mldsa"), ("B7", "ca:kem_server"), ("B7", "enroll:kem_client"), ("B7", "enroll:kem_origin"),
    ("B8", "ca:record"), ("B8", "enroll:record"), ("B9", "enroll:tls_client_ca"),
    ("B9", "enroll:tls_client_origin"), ("B10", "ca:tls_server"), ("B10", "enroll:tls_server_origin"),
    ("B11", "enroll:http_client"), ("B12", "ca:http_server"), ("B12", "enroll:http_server_origin"),
    ("B13", "ca:authenticate"), ("B13", "ca:dispatch"), ("B13", "ca:signer"), ("B13", "enroll:acme_client"),
    ("B13", "enroll:health"), ("B14", "ca:socket"), ("B14", "enroll:socket"),
]


def run_record(scenario, n):
    return {
        "run_id": f"{n:016x}",
        "scenario": scenario,
        "provider": "fixture",
        "started_utc": "2026-12-20T00:00:00Z",
        "revisions": [{"repo": "rattle-cat", "commit": "0" * 40, "clean": True}],
        "pins": [{"module": m, "commit": c} for m, c in PINS],
        "rattle": {"commit": "3237c1496bb7566637d2bacf51c67d8c984d4e56",
                   "compiler_sha256": "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"},
        "profile": {"id": "rattle-cat-phase1-v1", "deviations": DEVIATIONS},
        "fixture": {"entropy": True, "clock": True},
        "executables": [],
    }


def conns(n, role):
    """Client and server records of the n-th connection (ids stand in for client source ports)."""
    cid = f"c{40000 + n}"
    return [conn(cid, role, "client"), conn(cid, role, "server")]


def conn(cid, role, observer="client"):
    name = "cat.test" if role == "ca" else "example.test"
    leaf = fp("bootstrap leaf der") if role == "ca" else fp("enrolled leaf der")
    c = {"conn_id": cid, "server_role": role, "observer": observer, "source": "fixture",
         "outcome": "completed", "sni": name, **PROFILE, "close_notify_received": True}
    if observer == "client":
        c["identity"] = {"expected": name, "outcome": "validated", "leaf_sha256": leaf,
                         "anchor_spki_sha256": fp("root spki")}
    return c


def credentials(enrolled):
    creds = [
        {"role": "root", "der_sha256": fp("root der"), "spki_sha256": fp("root spki"), "serial_hex": "01",
         "public_key_alg": "ML-DSA-87", "signature_alg": "ML-DSA-87"},
        {"role": "intermediate", "der_sha256": fp("intermediate der"), "spki_sha256": fp("intermediate spki"),
         "serial_hex": "02", "issuer_role": "root", "public_key_alg": "ML-DSA-87", "signature_alg": "ML-DSA-87"},
        {"role": "bootstrap_leaf", "der_sha256": fp("bootstrap leaf der"), "spki_sha256": fp("bootstrap leaf spki"),
         "serial_hex": "01", "issuer_role": "intermediate", "public_key_alg": "ML-DSA-65",
         "signature_alg": "ML-DSA-87", "dns_names": ["cat.test"]},
    ]
    if enrolled:
        creds.append({"role": "enrolled_leaf", "der_sha256": fp("enrolled leaf der"),
                      "spki_sha256": fp("enrolled leaf spki"), "serial_hex": "02", "issuer_role": "intermediate",
                      "public_key_alg": "ML-DSA-65", "signature_alg": "ML-DSA-87", "dns_names": ["example.test"]})
    return creds


def observations(wheres):
    return [{"where": w, "der_sha256": fp("enrolled leaf der"), "spki_sha256": fp("enrolled leaf spki")}
            for w in wheres]


ACME_PREFIX = [
    ("GET", "/directory", 200, {}),
    ("HEAD", "/acme/new-nonce", 200, {}),
    ("POST", "/acme/new-account", 201, {}),
    ("POST", "/acme/new-order", 201, {}),
    ("POST", "/acme/authz/{id}", 200, {"post_as_get": True}),
    ("POST", "/acme/chall/{id}", 200, {"post_as_get": False}),
    ("POST", "/acme/order/{id}", 200, {"post_as_get": True}),
]

TRANSITIONS_PREFIX = [
    ("account", "a1", "none", "valid", "new_account"),
    ("order", "o1", "none", "pending", "new_order"),
    ("authz", "z1", "none", "pending", "new_order"),
    ("challenge", "h1", "none", "pending", "new_order"),
    ("challenge", "h1", "pending", "processing", "challenge_ack"),
    ("challenge", "h1", "processing", "valid", "challenge_valid"),
    ("authz", "z1", "pending", "valid", "authz_valid"),
    ("order", "o1", "pending", "ready", "authz_valid"),
    ("order", "o1", "ready", "processing", "finalize"),
]
TRANSITIONS_ISSUE = [
    ("reservation", "r1", "none", "signing", "reserve"),
    ("reservation", "r1", "signing", "committed", "commit"),
    ("order", "o1", "processing", "valid", "commit"),
]
TRANSITIONS_DENY = [("order", "o1", "processing", "invalid", "policy_deny")]


def transitions(rows):
    return [{"seq": i, "resource": r, "id": x, "from": a, "to": b, "cause": c}
            for i, (r, x, a, b, c) in enumerate(rows, start=1)]


def http(rows):
    out = []
    for i, (method, route, status, extra) in enumerate(rows, start=1):
        h = {"seq": i, "conn_id": f"c{40000 + i}", "method": method, "route": route, "status": status,
             "version": "HTTP/1.1", "delivered": True}
        h.update(extra)
        out.append(h)
    return out


def issuers(acme_signs):
    return [{"role": "root", "serials_allocated": 2, "bootstrap_sign_actions": 2, "acme_sign_actions": 0},
            {"role": "intermediate", "serials_allocated": 1 + acme_signs, "bootstrap_sign_actions": 1,
             "acme_sign_actions": acme_signs}]


def base(scenario, n):
    return {
        "schema_version": 1,
        "run": run_record(scenario, n),
        "boundaries": [{"id": b, "item": i, "crossed_by": "fixture"} for b, i in ITEMS],
        "enrollment": {"account_spki_sha256": fp("account spki"),
                       "generated_leaf_spki_sha256": fp("enrolled leaf spki")},
        "external_checks": [],
    }


def success():
    ev = base("success", 1)
    rows = ACME_PREFIX + [("POST", "/acme/order/{id}/finalize", 200, {"post_as_get": False}),
                          ("POST", "/acme/cert/{id}", 200, {"post_as_get": True}),
                          ("GET", "/health", 200, {})]
    ev["http"] = http(rows)
    ev["connections"] = [c for i in range(1, 10) for c in conns(i, "ca")] + conns(10, "origin")
    ev["credentials"] = credentials(True)
    ev["fingerprint_observations"] = observations(
        ["ca_commit", "acme_download", "origin_config", "health_client_validated"])
    ev["acme"] = {
        "transitions": transitions(TRANSITIONS_PREFIX + TRANSITIONS_ISSUE),
        "orders": [{"id": "o1", "identifiers": ["example.test"], "final_status": "valid", "policy": "approve",
                    "sign_effects_emitted": 1, "sign_actions": 1, "sign_successes": 1, "signatures": 1,
                    "commits": 1, "cert_der_sha256": fp("enrolled leaf der")}],
        "issuers": issuers(1),
        "injections": [],
    }
    ev["health"] = {"conn_id": "c40010", "status": 200, "body_sha256": HEALTH_BODY_SHA256, "accepted": True}
    ev["claims"] = [{"id": "T5", "status": "open"}]
    ev["outcome"] = {"case": "success", "result": "pass", "codes": ["completed", "health_accepted"]}
    return ev


def deny():
    ev = base("deny", 2)
    rows = ACME_PREFIX + [("POST", "/acme/order/{id}/finalize", 403,
                           {"post_as_get": False, "problem": "unauthorized"})]
    ev["http"] = http(rows)
    ev["connections"] = [c for i in range(1, 9) for c in conns(i, "ca")]
    ev["credentials"] = credentials(False)
    ev["fingerprint_observations"] = []
    ev["acme"] = {
        "transitions": transitions(TRANSITIONS_PREFIX + TRANSITIONS_DENY),
        "orders": [{"id": "o1", "identifiers": ["example.test"], "final_status": "invalid", "policy": "deny",
                    "sign_effects_emitted": 0, "sign_actions": 0, "sign_successes": 0, "signatures": 0,
                    "commits": 0}],
        "issuers": issuers(0),
        "injections": [],
    }
    ev["health"] = None
    ev["claims"] = [{"id": "T5-deny", "status": "open"}]
    ev["outcome"] = {"case": "deny", "result": "pass", "codes": ["denied_by_policy"]}
    return ev


def lost_reply():
    ev = base("lost_reply", 3)
    rows = ACME_PREFIX + [("POST", "/acme/order/{id}/finalize", 200, {"post_as_get": False}),
                          ("HEAD", "/acme/new-nonce", 200, {}),
                          ("POST", "/acme/order/{id}", 200, {"post_as_get": True}),
                          ("POST", "/acme/cert/{id}", 200, {"post_as_get": True})]
    ev["http"] = http(rows)
    ev["http"][7]["delivered"] = False          # the finalize reply, lost after commit
    ev["connections"] = [c for i in range(1, 12) for c in conns(i, "ca")]
    ev["credentials"] = credentials(True)
    ev["fingerprint_observations"] = observations(["ca_commit", "acme_download"])
    ev["acme"] = {
        "transitions": transitions(TRANSITIONS_PREFIX + TRANSITIONS_ISSUE),
        "orders": [{"id": "o1", "identifiers": ["example.test"], "final_status": "valid", "policy": "approve",
                    "sign_effects_emitted": 1, "sign_actions": 1, "sign_successes": 1, "signatures": 1,
                    "commits": 1, "cert_der_sha256": fp("enrolled leaf der")}],
        "issuers": issuers(1),
        "injections": [{"point": "response_delivery", "operation": "finalize"}],
    }
    ev["health"] = None
    ev["claims"] = [{"id": "T5-lost", "status": "open"}]
    ev["outcome"] = {"case": "lost_reply", "result": "pass", "codes": ["finalize_reply_lost", "recovered_by_polling"]}
    return ev


def main():
    for name, make in (("success", success), ("deny", deny), ("lost_reply", lost_reply)):
        path = os.path.join(HERE, f"{name}.json")
        with open(path, "w") as f:
            json.dump(make(), f, indent=1, sort_keys=True)
            f.write("\n")
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
