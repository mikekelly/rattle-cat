#!/usr/bin/env python3
"""Generate the three fixture traces (success, deny, lost_reply) as schema-v2 evidence.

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
DEVIATIONS = ([f"D-T{i}" for i in range(1, 10)] + [f"D-A{i}" for i in range(1, 7)]
              + [f"D-X{i}" for i in range(1, 6)] + [f"D-H{i}" for i in range(1, 6)] + ["D-P1", "D-J1"])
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
        "profile": {"id": "rattle-cat-phase1", "revision": 5, "deviations": DEVIATIONS},
        "fixture": {"entropy": True, "clock": True},
        "executables": [],
    }


def conn_id(n):
    """Ids stand in for client source ports."""
    return f"c{40000 + n}"


SERVER_PORT = {"ca": 41000, "origin": 42000}


def tuple_of(cid, role):
    """The connection's addresses and ports: the client's port is the connection's name."""
    return {"client_ip": "127.0.0.1", "client_port": int(cid[1:]), "server_ip": "127.0.0.1",
            "server_port": SERVER_PORT[role]}


def connection(cid, role):
    """Both observers' records of one completed connection closed in order: handshake facts and closure."""
    name = "cat.test" if role == "ca" else "example.test"
    leaf = fp("bootstrap leaf der") if role == "ca" else fp("enrolled leaf der")
    hs, cl = [], []
    for observer in ("client", "server"):
        h = {"conn_id": cid, "server_role": role, "observer": observer, "source": "fixture",
             "tuple": tuple_of(cid, role), "sni": name, **PROFILE}
        if observer == "client":
            h["peer"] = {"expected": name, "leaf_sha256": leaf, "anchor_spki_sha256": fp("root spki")}
        hs.append(h)
        cl.append({"conn_id": cid, "server_role": role, "observer": observer, "source": "fixture",
                   "tuple": tuple_of(cid, role), "ending": "orderly", "close_notify_sent": True,
                   "close_notify_received": True, "after_handshake": True})
    return hs, cl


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


NONE = {"kind": "none"}
ACCOUNT, ORDER, AUTHZ, CHALL, CERT = ({"kind": "account", "id": "a1"}, {"kind": "order", "id": "o1"},
                                      {"kind": "authz", "id": "z1"}, {"kind": "challenge", "id": "h1"},
                                      {"kind": "cert", "id": "k1"})
# (operation, method, route, status, post_as_get or None, resource)
ACME_PREFIX = [
    ("directory", "GET", "/directory", 200, None, NONE),
    ("new_nonce", "HEAD", "/acme/new-nonce", 200, None, NONE),
    ("new_account", "POST", "/acme/new-account", 201, None, ACCOUNT),
    ("new_order", "POST", "/acme/new-order", 201, None, ORDER),
    ("get_authz", "POST", "/acme/authz/{id}", 200, True, AUTHZ),
    ("challenge_ack", "POST", "/acme/chall/{id}", 200, False, CHALL),
    ("get_order", "POST", "/acme/order/{id}", 200, True, ORDER),
]
FINALIZE = ("finalize", "POST", "/acme/order/{id}/finalize", 200, False, ORDER)
DOWNLOAD = ("get_cert", "POST", "/acme/cert/{id}", 200, True, CERT)
HEALTH = ("health", "GET", "/health", 200, None, NONE)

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


def exchanges(ev, rows, problems=None, dropped=()):
    """One connection per exchange. The client's delivery records (in its order) and each server's
    response records (in that server's order); `dropped` lists the client sequence numbers whose
    response the server produced and dropped (`response_delivery`), never delivered."""
    problems = problems or {}
    ev["http_deliveries"], ev["http_responses"], ev["handshakes"], ev["closures"] = [], [], [], []
    server_seq = {"ca": 0, "origin": 0}
    for i, (operation, method, route, status, pag, resource) in enumerate(rows, start=1):
        role = "origin" if operation == "health" else "ca"
        cid = conn_id(i)
        hs, cl = connection(cid, role)
        ev["handshakes"] += hs
        ev["closures"] += cl
        common = {"seq": i, "conn_id": cid, "server_role": role, "operation": operation, "method": method,
                  "route": route, "resource": dict(resource), "version": "HTTP/1.1"}
        if pag is not None:
            common["post_as_get"] = pag
        server_seq[role] += 1
        response = dict(common, seq=server_seq[role], status=status, disposition="sent")
        delivery = dict(common, outcome="received", status=status)
        if i in problems:
            response["problem"] = delivery["problem"] = problems[i]
        if role == "origin":
            response["body_sha256"] = HEALTH_BODY_SHA256        # what the origin produced
        if i in dropped:
            response.update(disposition="dropped", injection="response_delivery")
            delivery = dict(common, outcome="no_response")
            # The CA closed the connection unwritten (injected loss, D-T9 (a)); the client's closure
            # is orderly.
            ev["closures"][-1]["ending"] = "injected_loss"
        ev["http_responses"].append(response)
        ev["http_deliveries"].append(delivery)


def issuers(acme_signs):
    return [{"role": "root", "serials_allocated": 2, "bootstrap_sign_actions": 2, "acme_sign_actions": 0},
            {"role": "intermediate", "serials_allocated": 1 + acme_signs, "bootstrap_sign_actions": 1,
             "acme_sign_actions": acme_signs}]


def order(issued, status, policy):
    o = {"id": "o1", "identifiers": ["example.test"], "final_status": status, "policy": policy,
         "account_id": "a1", "authz_id": "z1", "challenge_id": "h1"}
    n = 1 if issued else 0
    o.update(sign_effects_emitted=n, sign_actions=n, sign_successes=n, signatures=n, commits=n)
    if issued:
        o.update(reservation_id="r1", cert_id="k1", cert_der_sha256=fp("enrolled leaf der"))
    return o


def claims(theorem, implications):
    return [{"id": theorem, "status": "open"}] + [{"id": i, "status": "open"} for i in implications]


def chain(leaf):
    return [{"der_sha256": fp(leaf), "public_key_alg": "ML-DSA-65", "signature_alg": "ML-DSA-87"},
            {"der_sha256": fp("intermediate der"), "public_key_alg": "ML-DSA-87", "signature_alg": "ML-DSA-87"}]


EXTERNAL_CONN = {"cat.test": "c41001", "example.test": "c41002"}


def external_connections(ev, targets):
    """The server driver's records of the launcher's own s_client connections (S5): server side
    only, since the client is OpenSSL; the server sent close_notify (an orderly closure, PROFILE
    D-T9) and here received none."""
    for t in targets:
        if t not in EXTERNAL_CONN:
            continue
        role = "ca" if t == "cat.test" else "origin"
        hs, cl = connection(EXTERNAL_CONN[t], role)
        ev["handshakes"].append(hs[1])
        ev["closures"].append(dict(cl[1], close_notify_received=False))


def external(targets):
    """What the launcher's OpenSSL checks would record. A fixture's are never counted as run."""
    out = [{"implementation": "openssl-3.5.5", "check": "version", "target": "openssl", "outcome": "pass"},
           {"implementation": "openssl-3.5.5", "check": "mixed_chain", "target": "openssl", "outcome": "pass"}]
    negotiated = {"version": "0x0304", "cipher_suite": "0x1302", "group": "0x11ec", "cv_scheme": "0x0905",
                  "alpn": "http/1.1"}
    for t in targets:
        if t == "enrolled_chain":
            observed = {"verified_name": "example.test", "anchor_der_sha256": fp("root der"),
                        "anchor_spki_sha256": fp("root spki"), "chain": chain("enrolled leaf der")}
            out.append({"implementation": "openssl-3.5.5", "check": "verify_chain", "target": t, "outcome": "pass",
                        "observed": observed})
        else:
            leaf = "bootstrap leaf der" if t == "cat.test" else "enrolled leaf der"
            observed = dict(negotiated, verified_name=t, anchor_der_sha256=fp("root der"),
                            anchor_spki_sha256=fp("root spki"), conn_id=EXTERNAL_CONN[t],
                            tuple=tuple_of(EXTERNAL_CONN[t], "ca" if t == "cat.test" else "origin"), chain=chain(leaf))
            out.append({"implementation": "openssl-3.5.5", "check": "s_client", "target": t, "outcome": "pass",
                        "observed": observed})
    return out


def base(scenario, n):
    return {
        "schema_version": 2,
        "run": run_record(scenario, n),
        "boundaries": [{"id": b, "item": i, "crossed_by": "fixture"} for b, i in ITEMS],
        "enrollment": {"account_spki_sha256": fp("account spki"),
                       "generated_leaf_spki_sha256": fp("enrolled leaf spki")},
        "failures": [],
    }


def success():
    ev = base("success", 1)
    exchanges(ev, ACME_PREFIX + [FINALIZE, DOWNLOAD, HEALTH])
    ev["credentials"] = credentials(True)
    ev["fingerprint_observations"] = observations(
        ["ca_commit", "acme_download", "origin_config", "health_client_validated"])
    ev["acme"] = {
        "transitions": transitions(TRANSITIONS_PREFIX + TRANSITIONS_ISSUE),
        "orders": [order(True, "valid", "approve")],
        "issuers": issuers(1),
        "injections": [],
    }
    ev["health"] = {"conn_id": conn_id(10), "status": 200, "body_sha256": HEALTH_BODY_SHA256, "accepted": True}
    ev["claims"] = claims("T5", [f"I-{i}" for i in range(1, 10)] + ["I-R"])
    ev["external_checks"] = external(["cat.test", "example.test", "enrolled_chain"])
    external_connections(ev, ["cat.test", "example.test", "enrolled_chain"])
    ev["outcome"] = {"case": "success", "result": "pass", "codes": ["completed", "health_accepted"]}
    return ev


def deny():
    ev = base("deny", 2)
    exchanges(ev, ACME_PREFIX + [FINALIZE[:3] + (403,) + FINALIZE[4:]], problems={8: "unauthorized"})
    ev["credentials"] = credentials(False)
    ev["fingerprint_observations"] = []
    ev["acme"] = {
        "transitions": transitions(TRANSITIONS_PREFIX + TRANSITIONS_DENY),
        "orders": [order(False, "invalid", "deny")],
        "issuers": issuers(0),
        "injections": [],
    }
    ev["health"] = None
    ev["claims"] = claims("T5-deny", ["I-D", "I-5", "I-8"])
    ev["external_checks"] = external(["cat.test"])
    external_connections(ev, ["cat.test"])
    ev["outcome"] = {"case": "deny", "result": "pass", "codes": ["denied_by_policy"]}
    return ev


def lost_reply():
    ev = base("lost_reply", 3)
    recovery = [("new_nonce", "HEAD", "/acme/new-nonce", 200, None, NONE),
                ("get_order", "POST", "/acme/order/{id}", 200, True, ORDER), DOWNLOAD]
    exchanges(ev, ACME_PREFIX + [FINALIZE] + recovery, dropped={8})     # the finalize reply, lost after commit
    ev["credentials"] = credentials(True)
    ev["fingerprint_observations"] = observations(["ca_commit", "acme_download"])
    ev["acme"] = {
        "transitions": transitions(TRANSITIONS_PREFIX + TRANSITIONS_ISSUE),
        "orders": [order(True, "valid", "approve")],
        "issuers": issuers(1),
        "injections": [{"point": "response_delivery", "operation": "finalize"}],
    }
    ev["health"] = None
    ev["claims"] = claims("T5-lost", ["I-L", "I-4", "I-5", "I-6", "I-8"])
    ev["external_checks"] = external(["cat.test", "enrolled_chain"])
    external_connections(ev, ["cat.test", "enrolled_chain"])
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
