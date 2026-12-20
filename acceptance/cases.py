"""The three phase-1 acceptance cases, as checks over run evidence (schema v1).

Each case states what one run must show (rattle-http docs/THEOREM.md: T5, T5-deny, T5-lost;
docs/ACME.md) and which boundaries it must cross with checked code. The checks read only
evidence. Whether that evidence came from checked code is decided by run.py from where the
evidence came from, never from what the evidence says about itself.
"""

import hashlib

# rattle-http docs/THEOREM.md, "Boundaries".
BOUNDARIES = {
    "B1": "jose.verify",
    "B2": "acme.model",
    "B3": "pki.csr",
    "B4": "pki.issue",
    "B5": "pki.path",
    "B6": "sig.mldsa",
    "B7": "kem.hybrid",
    "B8": "tls.record",
    "B9": "tls.client",
    "B10": "tls.server",
    "B11": "http1.client",
    "B12": "http1.server",
    "B13": "cat.app",
    "B14": "transport.loopback",
}

# The body that the second server returns for GET /health, and that the client checks.
HEALTH_BODY = b"rattle-cat ok\n"
HEALTH_BODY_SHA256 = hashlib.sha256(HEALTH_BODY).hexdigest()

PROFILE = {
    "version": "0x0304",
    "cipher_suite": "0x1302",
    "group": "0x11ec",
    "cv_scheme": "0x0905",
    "cert_sig_scheme": "0x0906",
    "alpn": "http/1.1",
}


class Findings:
    def __init__(self):
        self.failures = []

    def require(self, cond, code, detail=""):
        if not cond:
            self.failures.append(f"{code}: {detail}" if detail else code)

    @property
    def ok(self):
        return not self.failures


def _orders_for(ev, name):
    return [o for o in ev["acme"]["orders"] if o["identifiers"] == [name]]


def _profile_connections(ev, f):
    """Every completed connection must be exactly the profile (no fallback, ever)."""
    for c in ev["connections"]:
        if c["outcome"] != "completed":
            continue
        for key, want in PROFILE.items():
            got = c.get(key)
            f.require(got is not None and got.lower() == want, "connection_outside_profile",
                      f"{c['conn_id']}.{key} = {got!r}, profile requires {want!r}")
        ident = c.get("identity")
        if c["observer"] == "client":
            f.require(ident is not None and ident["outcome"] == "validated",
                      "client_connection_without_validated_identity", c["conn_id"])
            f.require(ident is not None and ident["expected"] == c.get("sni"),
                      "identity_not_the_sni", c["conn_id"])


def _authenticated_identities(ev):
    return {c["identity"]["expected"] for c in ev["connections"]
            if c["outcome"] == "completed" and c["observer"] == "client"
            and c.get("identity", {}).get("outcome") == "validated"}


def _http(ev, route, method="POST"):
    return [h for h in sorted(ev["http"], key=lambda h: h["seq"]) if h["route"] == route and h["method"] == method]


def _observations(ev):
    return {o["where"]: o for o in ev["fingerprint_observations"]}


def check_success(ev):
    """T5: an issued credential authenticates a second server, and was issued exactly once."""
    f = Findings()
    f.require(ev["run"]["scenario"] == "success", "wrong_scenario", ev["run"]["scenario"])
    _profile_connections(ev, f)
    f.require(_authenticated_identities(ev) >= {"cat.test", "example.test"},
              "two_server_identities_not_authenticated", str(sorted(_authenticated_identities(ev))))
    orders = _orders_for(ev, "example.test")
    f.require(len(orders) >= 1, "no_order_for_example_test")
    valid = [o for o in orders if o["final_status"] == "valid"]
    f.require(len(valid) == 1, "exactly_one_valid_order", f"{len(valid)} valid orders")
    for o in orders:
        f.require(o["sign_actions"] <= 1 and o["sign_effects_emitted"] <= 1, "h1_more_than_one_signing", o["id"])
        f.require(o["commits"] <= o["signatures"] <= o["sign_actions"] <= o["sign_effects_emitted"],
                  "h5_counter_order", o["id"])
    if valid:
        o = valid[0]
        f.require((o["sign_effects_emitted"], o["sign_actions"], o["signatures"], o["commits"]) == (1, 1, 1, 1),
                  "success_counts_not_1_1_1_1", o["id"])
        f.require(o["policy"] == "approve", "success_without_approve", o["id"])
        obs = _observations(ev)
        for where in ("ca_commit", "acme_download", "origin_config", "health_client_validated"):
            f.require(where in obs, "missing_fingerprint_observation", where)
        ders = {obs[w]["der_sha256"] for w in obs}
        f.require(len(ders) == 1 and o.get("cert_der_sha256") in ders,
                  "enrolled_certificate_differs_between_observations", str(sorted(ders)))
        spkis = {obs[w]["spki_sha256"] for w in obs}
        gen = ev["enrollment"]["generated_leaf_spki_sha256"]
        f.require(spkis == {gen}, "issued_key_is_not_the_generated_key")
        f.require(ev["enrollment"]["account_spki_sha256"] != gen, "account_key_equals_leaf_key")
        leafs = [c for c in ev["credentials"] if c["role"] == "enrolled_leaf"]
        f.require(len(leafs) == 1 and leafs[0]["der_sha256"] in ders and leafs[0]["dns_names"] == ["example.test"]
                  and leafs[0]["public_key_alg"] == "ML-DSA-65" and leafs[0]["signature_alg"] == "ML-DSA-87"
                  and leafs[0].get("issuer_role") == "intermediate", "enrolled_leaf_credential_wrong")
        health_conns = [c for c in ev["connections"] if ev["health"] and c["conn_id"] == ev["health"]["conn_id"]
                        and c["observer"] == "client"]
        f.require(len(health_conns) == 1 and health_conns[0]["server_role"] == "origin"
                  and health_conns[0].get("identity", {}).get("leaf_sha256") in ders,
                  "health_connection_not_authenticated_by_the_issued_leaf")
    f.require(ev["health"] is not None and ev["health"]["accepted"] and ev["health"]["status"] == 200
              and ev["health"]["body_sha256"] == HEALTH_BODY_SHA256, "health_not_accepted")
    _bootstrap_serials(ev, f)
    return f


def check_deny(ev):
    """T5-deny: a denying policy leaves zero enrolled-leaf signing and nothing to download."""
    f = Findings()
    f.require(ev["run"]["scenario"] == "deny", "wrong_scenario", ev["run"]["scenario"])
    _profile_connections(ev, f)
    orders = _orders_for(ev, "example.test")
    f.require(len(orders) >= 1, "no_order_for_example_test")
    for o in orders:
        f.require(o["policy"] == "deny", "policy_not_deny", o["id"])
        f.require((o["sign_effects_emitted"], o["sign_actions"], o["signatures"], o["commits"]) == (0, 0, 0, 0),
                  "h8_signing_after_deny", o["id"])
        f.require(o["final_status"] == "invalid", "denied_order_not_invalid", o["id"])
        f.require("cert_der_sha256" not in o, "denied_order_has_certificate", o["id"])
    f.require(not any(c["role"] == "enrolled_leaf" for c in ev["credentials"]), "enrolled_leaf_exists_after_deny")
    f.require(not any(h["route"] == "/acme/cert/{id}" and h["status"] == 200 for h in ev["http"]),
              "certificate_downloaded_after_deny")
    fin = _http(ev, "/acme/order/{id}/finalize")
    f.require(any(h["status"] == 403 and h.get("problem") == "unauthorized" for h in fin),
              "finalize_not_refused_unauthorized")
    inter = [i for i in ev["acme"]["issuers"] if i["role"] == "intermediate"]
    f.require(len(inter) == 1 and inter[0]["acme_sign_actions"] == 0, "intermediate_signed_for_acme_after_deny")
    f.require(ev["health"] is None, "second_server_started_after_deny")
    f.require("cat.test" in _authenticated_identities(ev), "ca_identity_not_authenticated")
    return f


def check_lost_reply(ev):
    """T5-lost: the finalize reply is lost after commit; polling recovers the same certificate."""
    f = Findings()
    f.require(ev["run"]["scenario"] == "lost_reply", "wrong_scenario", ev["run"]["scenario"])
    _profile_connections(ev, f)
    f.require({"point": "response_delivery", "operation": "finalize"} in ev["acme"]["injections"],
              "no_response_delivery_injection")
    orders = _orders_for(ev, "example.test")
    valid = [o for o in orders if o["final_status"] == "valid"]
    f.require(len(valid) == 1, "exactly_one_valid_order", f"{len(valid)}")
    if valid:
        o = valid[0]
        f.require((o["sign_effects_emitted"], o["sign_actions"], o["signatures"], o["commits"]) == (1, 1, 1, 1),
                  "lost_reply_counts_not_1_1_1_1", o["id"])
    fin = _http(ev, "/acme/order/{id}/finalize")
    lost = [h for h in fin if not h["delivered"]]
    f.require(len(lost) == 1, "exactly_one_lost_finalize_reply", f"{len(lost)}")
    if lost:
        after = [h for h in ev["http"] if h["seq"] > lost[0]["seq"]]
        f.require(all(not (h["route"] == "/acme/order/{id}/finalize" and h["status"] == 200) for h in after),
                  "second_successful_finalize")
        f.require(all(h["status"] == 403 and h.get("problem") == "orderNotReady"
                      for h in after if h["route"] == "/acme/order/{id}/finalize"),
                  "repeated_finalize_not_order_not_ready")
        f.require(any(h["route"] == "/acme/order/{id}" and h.get("post_as_get") and h["status"] == 200
                      and h["delivered"] for h in after), "no_post_as_get_poll_after_loss")
        f.require(any(h["route"] == "/acme/cert/{id}" and h.get("post_as_get") and h["status"] == 200
                      and h["delivered"] for h in after), "no_certificate_download_after_loss")
    obs = _observations(ev)
    f.require("ca_commit" in obs and "acme_download" in obs
              and obs["ca_commit"]["der_sha256"] == obs["acme_download"]["der_sha256"]
              and (not valid or valid[0].get("cert_der_sha256") == obs["ca_commit"]["der_sha256"]),
              "recovered_certificate_not_identical")
    _bootstrap_serials(ev, f)
    return f


def _bootstrap_serials(ev, f):
    """H2: bootstrap and enrolled leaves share the intermediate's serial domain."""
    leaves = [c for c in ev["credentials"] if c["role"] in ("bootstrap_leaf", "enrolled_leaf")]
    serials = [c["serial_hex"] for c in leaves]
    f.require(len(serials) == len(set(serials)), "h2_serial_reused_across_bootstrap_and_acme", str(serials))


CASES = {
    "success": check_success,
    "deny": check_deny,
    "lost_reply": check_lost_reply,
}

# Phase 1: every case needs every boundary crossed by checked code (THEOREM.md, "Boundaries").
REQUIRED_BOUNDARIES = {case: sorted(BOUNDARIES, key=lambda b: int(b[1:])) for case in CASES}
