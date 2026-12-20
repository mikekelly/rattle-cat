"""The three phase-1 acceptance cases, as checks over run evidence (schema v1).

Each case states what one run must show (rattle-http docs/THEOREM.md: T5, T5-deny, T5-lost;
docs/ACME.md), which boundary items it must cross with checked code, and which external checks
the launcher must have run. The checks read only evidence. Whether an item was crossed by
checked code is decided by run.py from how it obtained the evidence.

The checks correlate events rather than test for their existence. They look at unique and
ordered sequence numbers, at HTTP exchanges tied to authenticated connections of the right
server, at client and server records of the same connection, at lifecycle transitions that
chain, and at the exact credential sets and observation points that each scenario requires.
"""

import hashlib

# rattle-http docs/THEOREM.md, "Boundaries and scenario coverage".
BOUNDARIES = {
    "B1": ("jose.verify", ["ca:verify_jws"]),
    "B2": ("acme.model", ["ca:transition"]),
    "B3": ("pki.csr", ["enroll:build_csr", "ca:verify_csr"]),
    "B4": ("pki.issue", ["ca:bootstrap", "ca:issue_leaf"]),
    "B5": ("pki.path", ["enroll:path_ca", "enroll:check_enrolled_download", "enroll:check_enrolled_health"]),
    "B6": ("sig.mldsa", ["ca:mldsa", "enroll:mldsa"]),
    "B7": ("kem.hybrid", ["ca:kem_server", "enroll:kem_client", "enroll:kem_origin"]),
    "B8": ("tls.record", ["ca:record", "enroll:record"]),
    "B9": ("tls.client", ["enroll:tls_client_ca", "enroll:tls_client_origin"]),
    "B10": ("tls.server", ["ca:tls_server", "enroll:tls_server_origin"]),
    "B11": ("http1.client", ["enroll:http_client"]),
    "B12": ("http1.server", ["ca:http_server", "enroll:http_server_origin"]),
    "B13": ("cat.app", ["ca:authenticate", "ca:dispatch", "ca:signer", "enroll:acme_client", "enroll:health"]),
    "B14": ("transport.loopback", ["ca:socket", "enroll:socket"]),
}
ALL_ITEMS = [i for _, items in BOUNDARIES.values() for i in items]
ITEM_BOUNDARY = {i: b for b, (_, items) in BOUNDARIES.items() for i in items}
ORIGIN_ITEMS = {"enroll:kem_origin", "enroll:tls_client_origin", "enroll:tls_server_origin",
                "enroll:http_server_origin", "enroll:check_enrolled_health", "enroll:health"}
REQUIRED_ITEMS = {
    "success": set(ALL_ITEMS),
    "deny": set(ALL_ITEMS) - ORIGIN_ITEMS - {"ca:issue_leaf", "ca:signer", "enroll:check_enrolled_download"},
    "lost_reply": set(ALL_ITEMS) - ORIGIN_ITEMS,
}
# External checks the launcher itself runs (OpenSSL 3.5.5), per scenario.
REQUIRED_EXTERNAL = {
    "success": {("s_client", "cat.test"), ("s_client", "example.test"), ("verify_chain", "enrolled_chain")},
    "deny": {("s_client", "cat.test")},
    "lost_reply": {("s_client", "cat.test"), ("verify_chain", "enrolled_chain")},
}

HEALTH_BODY = b"rattle-cat ok\n"
HEALTH_BODY_SHA256 = hashlib.sha256(HEALTH_BODY).hexdigest()
PROFILE = {"version": "0x0304", "cipher_suite": "0x1302", "group": "0x11ec",
           "cv_scheme": "0x0905", "cert_sig_scheme": "0x0906", "alpn": "http/1.1"}
DEVIATIONS_V1 = {"tls-no-hrr", "tls-no-keyupdate", "tls-single-suite-group-scheme",
                 "acme-no-post-as-get-directory-newnonce", "acme-no-es256",
                 "acme-no-revoke-keychange-contact", "acme-one-identifier",
                 "x509-byte-equal-names", "http-one-request-per-connection"}
THEOREM = {"success": "T5", "deny": "T5-deny", "lost_reply": "T5-lost"}
CREDENTIAL_ROLES = {
    "success": ["bootstrap_leaf", "enrolled_leaf", "intermediate", "root"],
    "deny": ["bootstrap_leaf", "intermediate", "root"],
    "lost_reply": ["bootstrap_leaf", "enrolled_leaf", "intermediate", "root"],
}
OBSERVATION_POINTS = {
    "success": {"ca_commit", "acme_download", "origin_config", "health_client_validated"},
    "deny": set(),
    "lost_reply": {"ca_commit", "acme_download"},
}
COUNTERS = ("sign_effects_emitted", "sign_actions", "sign_successes", "signatures", "commits")
ALLOWED_TRANSITIONS = {
    "account": {("none", "valid")},
    "order": {("none", "pending"), ("pending", "ready"), ("pending", "invalid"), ("ready", "processing"),
              ("ready", "invalid"), ("processing", "valid"), ("processing", "invalid")},
    "authz": {("none", "pending"), ("pending", "valid"), ("pending", "invalid")},
    "challenge": {("none", "pending"), ("pending", "processing"), ("processing", "valid"),
                  ("processing", "invalid"), ("pending", "invalid")},
    "reservation": {("none", "signing"), ("signing", "committed"), ("signing", "failed"),
                    ("signing", "uncertain"), ("uncertain", "committed"), ("uncertain", "failed")},
}
# Steps whose cause is fixed (A-R3 S5). Expiry invalidates a pending challenge without an
# acknowledgement. The reconcile path commits from `uncertain`; a direct commit is `commit`.
REQUIRED_CAUSES = {
    ("challenge", "pending", "invalid"): {"expiry"},
    ("reservation", "uncertain", "committed"): {"reconcile"},
    ("reservation", "signing", "committed"): {"commit"},
}
# Each case's issued-order transitions, in order, as (resource, from, to, cause) (A-R3 S5). The
# issued order is the one finalized. Besides its sequence, a run has SETUP_TRANSITIONS once each:
# the account before any order, and the issued order's authz and challenge before the challenge is
# acknowledged. It may also have orphan orders (A-R4 S6; docs/ACME.md "newOrder is not
# idempotent"): a lost newOrder reply makes the client create another order, which is never
# finalized and expires. An orphan order, authz or challenge has only ORPHAN_SHAPES, anywhere
# after the account, and the run has as many orphan authzs and challenges as orphan orders.
SETUP_TRANSITIONS = [("account", "none", "valid", "new_account"), ("authz", "none", "pending", "new_order"),
                     ("challenge", "none", "pending", "new_order")]
ORPHAN_SHAPES = ([("none", "pending", "new_order")],
                 [("none", "pending", "new_order"), ("pending", "invalid", "expiry")])
_TO_FINALIZE = [
    ("order", "none", "pending", "new_order"),
    ("challenge", "pending", "processing", "challenge_ack"),
    ("challenge", "processing", "valid", "challenge_valid"),
    ("authz", "pending", "valid", "authz_valid"),
    ("order", "pending", "ready", "authz_valid"),
    ("order", "ready", "processing", "finalize"),
]
_ISSUED = _TO_FINALIZE + [
    ("reservation", "none", "signing", "reserve"),
    ("reservation", "signing", "committed", "commit"),
    ("order", "processing", "valid", "commit"),
]
TRANSITION_SEQUENCES = {
    "success": _ISSUED,
    "deny": _TO_FINALIZE + [("order", "processing", "invalid", "policy_deny")],
    "lost_reply": _ISSUED,
}


class Findings:
    def __init__(self):
        self.failures = []
        self.warnings = []

    def require(self, cond, code, detail=""):
        if not cond:
            self.failures.append(f"{code}: {detail}" if detail else code)

    @property
    def ok(self):
        return not self.failures


def _counters(o):
    return tuple(o[k] for k in COUNTERS)


def _common(ev, case, f):
    run = ev["run"]
    f.require(run["scenario"] == case, "wrong_scenario")
    f.require(ev["outcome"]["case"] == case and ev["outcome"]["result"] == "pass", "outcome_not_pass_for_case")
    f.require(set(run["profile"]["deviations"]) == DEVIATIONS_V1, "deviations_not_profile_v1")
    f.require(any(c["id"] == THEOREM[case] for c in ev["claims"]), "no_claim_for_theorem", THEOREM[case])

    # Connections: one client record and one server record per connection, both in the profile.
    by_id = {}
    for c in ev["connections"]:
        key = (c["conn_id"], c["observer"])
        f.require(key not in by_id, "duplicate_connection_record", c["conn_id"])
        by_id[key] = c
        f.require(c["source"] == ("fixture" if run["provider"] == "fixture" else "handshake"),
                  "connection_source_not_handshake", c["conn_id"])
        if c["outcome"] == "completed":
            for k, want in PROFILE.items():
                got = c.get(k)
                f.require(got is not None and got.lower() == want, "connection_outside_profile",
                          f"{c['conn_id']}.{k}")
    clients = {cid: c for (cid, obs), c in by_id.items() if obs == "client"}
    servers = {cid: c for (cid, obs), c in by_id.items() if obs == "server"}
    for cid, c in clients.items():
        s = servers.get(cid)
        f.require(s is not None, "client_connection_without_server_record", cid)
        if s is not None:
            f.require(s["server_role"] == c["server_role"] and s["outcome"] == c["outcome"]
                      and all(s.get(k) == c.get(k) for k in PROFILE) and s.get("sni") == c.get("sni"),
                      "client_and_server_records_disagree", cid)
        if c["outcome"] == "completed":
            ident = c.get("identity") or {}
            want = "cat.test" if c["server_role"] == "ca" else "example.test"
            f.require(ident.get("outcome") == "validated" and ident.get("expected") == want == c.get("sni"),
                      "client_connection_identity_not_validated", cid)

    # HTTP: unique increasing sequence; each exchange on a completed, authenticated connection to the right server.
    seqs = [h["seq"] for h in ev["http"]]
    f.require(seqs == sorted(seqs) and len(seqs) == len(set(seqs)), "http_sequence_not_unique_increasing")
    for h in ev["http"]:
        c = clients.get(h["conn_id"])
        want = "origin" if h["route"] == "/health" else "ca"
        f.require(c is not None and c["outcome"] == "completed" and c["server_role"] == want,
                  "http_exchange_not_on_authenticated_connection", f"seq {h['seq']}")
    conns_used = [h["conn_id"] for h in ev["http"]]
    f.require(len(conns_used) == len(set(conns_used)), "more_than_one_request_per_connection")

    # Transitions: unique increasing sequence, and per resource a chain of allowed steps.
    tseq = [t["seq"] for t in ev["acme"]["transitions"]]
    f.require(tseq == sorted(tseq) and len(tseq) == len(set(tseq)), "transition_sequence_not_unique_increasing")
    state = {}
    for t in sorted(ev["acme"]["transitions"], key=lambda t: t["seq"]):
        key = (t["resource"], t["id"])
        prev = state.get(key, "none")
        f.require(t["from"] == prev and (t["from"], t["to"]) in ALLOWED_TRANSITIONS[t["resource"]],
                  "transition_does_not_chain", f"{t['resource']} {t['id']} {t['from']}->{t['to']}")
        causes = REQUIRED_CAUSES.get((t["resource"], t["from"], t["to"]))
        f.require(causes is None or t["cause"] in causes, "transition_cause_wrong",
                  f"{t['resource']} {t['id']} {t['from']}->{t['to']} {t['cause']}")
        state[key] = t["to"]
    _sequence(ev, case, f)
    for o in ev["acme"]["orders"]:
        f.require(state.get(("order", o["id"])) == o["final_status"], "order_status_disagrees_with_transitions", o["id"])
        c = _counters(o)
        f.require(all(c[i] >= c[i + 1] for i in range(len(c) - 1)) and c[0] <= 1, "h1_counters", o["id"])

    # Credentials: exactly the scenario's roles, once each; serials unique per issuer.
    roles = sorted(c["role"] for c in ev["credentials"])
    f.require(roles == CREDENTIAL_ROLES[case], "credential_set_wrong", str(roles))
    by_issuer = {}
    for c in ev["credentials"]:
        issuer = "root" if c["role"] == "root" else c.get("issuer_role", "missing")
        by_issuer.setdefault(issuer, []).append(c["serial_hex"])
    for issuer, serials in by_issuer.items():
        f.require(len(serials) == len(set(serials)), "h2_serial_reused", issuer)
    cred = {c["role"]: c for c in ev["credentials"]}
    root_spki = cred.get("root", {}).get("spki_sha256")
    for c in clients.values():
        if c["outcome"] == "completed":
            f.require((c.get("identity") or {}).get("anchor_spki_sha256") == root_spki,
                      "client_anchor_is_not_the_run_root", c["conn_id"])
    f.require(not any(o["identifiers"] == ["cat.test"] for o in ev["acme"]["orders"]),
              "h12_acme_order_for_reserved_name")
    if "bootstrap_leaf" in cred:
        b = cred["bootstrap_leaf"]
        f.require(b.get("dns_names") == ["cat.test"] and b.get("issuer_role") == "intermediate"
                  and b["public_key_alg"] == "ML-DSA-65" and b["signature_alg"] == "ML-DSA-87",
                  "bootstrap_leaf_wrong")
        for c in clients.values():
            if c["server_role"] == "ca" and c["outcome"] == "completed":
                f.require((c.get("identity") or {}).get("leaf_sha256") == b["der_sha256"],
                          "ca_connection_not_authenticated_by_bootstrap_leaf", c["conn_id"])

    # Observation points: exactly the scenario's, once each, all for one DER and the generated key.
    points = [o["where"] for o in ev["fingerprint_observations"]]
    f.require(len(points) == len(set(points)) and set(points) == OBSERVATION_POINTS[case],
              "observation_points_wrong", str(sorted(points)))
    gen = ev["enrollment"]["generated_leaf_spki_sha256"]
    f.require(ev["enrollment"]["account_spki_sha256"] != gen, "account_key_equals_leaf_key")
    if points:
        ders = {o["der_sha256"] for o in ev["fingerprint_observations"]}
        spkis = {o["spki_sha256"] for o in ev["fingerprint_observations"]}
        f.require(len(ders) == 1, "certificate_differs_between_observations")
        f.require(spkis == {gen}, "issued_key_is_not_the_generated_key")
        if "enrolled_leaf" in cred:
            e = cred["enrolled_leaf"]
            f.require(e["der_sha256"] in ders and e["spki_sha256"] == gen and e.get("dns_names") == ["example.test"]
                      and e["public_key_alg"] == "ML-DSA-65" and e["signature_alg"] == "ML-DSA-87"
                      and e.get("issuer_role") == "intermediate", "enrolled_leaf_credential_wrong")
    return clients


def _sequence(ev, case, f):
    """The issued order's ordered sequence, the setup steps, and orphan orders (A-R3 S5, A-R4 S6)."""
    ts = sorted(ev["acme"]["transitions"], key=lambda t: t["seq"])
    shape = {}
    for t in ts:
        shape.setdefault((t["resource"], t["id"]), []).append((t["from"], t["to"], t["cause"]))
    finalized = {t["id"] for t in ts if t["resource"] == "order" and t["cause"] == "finalize"}
    f.require(len(finalized) <= 1, "more_than_one_finalized_order", str(len(finalized)))
    orphan = {key for key, s in shape.items()
              if key[0] in ("order", "authz", "challenge") and key[1] not in finalized and s in ORPHAN_SHAPES}
    if finalized:
        for (resource, rid) in shape:
            f.require(resource != "order" or rid in finalized or (resource, rid) in orphan,
                      "orphan_order_not_created_or_expired_only", rid)
    # The order records agree with the transitions (A-R5 condition 3): exactly the finalized order
    # carries a policy decision, and an orphan order has no effects and no certificate.
    decided = {o["id"] for o in ev["acme"]["orders"] if o["policy"] != "none"}
    f.require(decided == finalized, "order_policy_disagrees_with_finalize", str(sorted(decided ^ finalized)))
    for o in ev["acme"]["orders"]:
        if ("order", o["id"]) in orphan:
            f.require(_counters(o) == (0, 0, 0, 0, 0) and "cert_der_sha256" not in o, "orphan_order_has_effects", o["id"])
    counts = [sum(1 for k in orphan if k[0] == r) for r in ("order", "authz", "challenge")]
    steps = [((t["resource"], t["from"], t["to"], t["cause"]), (t["resource"], t["id"]) in orphan) for t in ts]
    main = [s for s, o in steps if not o and s not in SETUP_TRANSITIONS]
    f.require(main == TRANSITION_SEQUENCES[case], "issued_order_transition_sequence_wrong")
    setup_at = [i for i, (s, o) in enumerate(steps) if not o and s in SETUP_TRANSITIONS]
    ack = next((i for i, (s, o) in enumerate(steps) if s[3] == "challenge_ack"), len(steps))
    f.require(sorted(steps[i][0] for i in setup_at) == sorted(SETUP_TRANSITIONS) and all(i < ack for i in setup_at)
              and len(set(counts)) == 1, "setup_transitions_wrong")
    account = next((i for i, (s, o) in enumerate(steps) if s == SETUP_TRANSITIONS[0]), len(steps))
    f.require(all(i > account for i, (s, o) in enumerate(steps) if s == ("order", "none", "pending", "new_order")),
              "account_not_created_before_order")


def _has_transition(ev, resource, frm, to, cause=None):
    return any(t["resource"] == resource and t["from"] == frm and t["to"] == to and (cause is None or t["cause"] == cause)
               for t in ev["acme"]["transitions"])


def _issued_transitions(ev, f):
    for resource, frm, to in (("order", "ready", "processing"), ("reservation", "none", "signing"),
                              ("reservation", "signing", "committed"), ("order", "processing", "valid")):
        f.require(_has_transition(ev, resource, frm, to), "missing_lifecycle_transition", f"{resource} {frm}->{to}")


def _orders(ev, f):
    orders = [o for o in ev["acme"]["orders"] if o["identifiers"] == ["example.test"]]
    finalized = [o for o in orders if o["policy"] != "none"]
    if len(orders) > len(finalized) + 1:
        f.warnings.append("orphan_orders")
    return orders


def _route(ev, route, method=None):
    return [h for h in ev["http"] if h["route"] == route and (method is None or h["method"] == method)]


def check_success(ev):
    """T5: an issued credential authenticates a second server, and was issued exactly once."""
    f = Findings()
    clients = _common(ev, "success", f)
    valid = [o for o in _orders(ev, f) if o["final_status"] == "valid"]
    f.require(len(valid) == 1, "exactly_one_valid_order", str(len(valid)))
    if valid:
        o = valid[0]
        f.require(_counters(o) == (1, 1, 1, 1, 1) and o["policy"] == "approve", "success_counts_not_all_one", o["id"])
        obs = {x["where"]: x for x in ev["fingerprint_observations"]}
        f.require(o.get("cert_der_sha256") == obs.get("ca_commit", {}).get("der_sha256"), "order_certificate_not_commit")
    fin = _route(ev, "/acme/order/{id}/finalize", "POST")
    cert = [h for h in _route(ev, "/acme/cert/{id}", "POST") if h["status"] == 200 and h.get("post_as_get")]
    health = _route(ev, "/health", "GET")
    f.require(len(fin) == 1 and fin[0]["status"] == 200 and fin[0]["delivered"], "one_delivered_successful_finalize")
    f.require(len(cert) >= 1 and fin and cert[0]["seq"] > fin[0]["seq"] and all(h["delivered"] for h in cert),
              "download_not_delivered_after_finalize")
    f.require(len(health) == 1 and health[0]["status"] == 200 and health[0]["delivered"] and cert
              and health[0]["seq"] > cert[-1]["seq"], "health_exchange_missing_undelivered_or_out_of_order")
    f.require(len(_route(ev, "/acme/order/{id}/finalize")) == len(fin), "finalize_with_wrong_method")
    _issued_transitions(ev, f)
    h = ev["health"]
    f.require(h is not None and h["accepted"] and h["status"] == 200 and h["body_sha256"] == HEALTH_BODY_SHA256,
              "health_not_accepted")
    if h is not None and health:
        c = clients.get(h["conn_id"])
        obs = {x["where"]: x for x in ev["fingerprint_observations"]}
        f.require(health[0]["conn_id"] == h["conn_id"] and c is not None and c["outcome"] == "completed"
                  and c["server_role"] == "origin"
                  and (c.get("identity") or {}).get("leaf_sha256") == obs.get("health_client_validated", {}).get("der_sha256"),
                  "health_connection_not_authenticated_by_the_issued_leaf")
    return f


def check_deny(ev):
    """T5-deny: a denying policy leaves zero enrolled-leaf signing and nothing to download."""
    f = Findings()
    clients = _common(ev, "deny", f)
    orders = _orders(ev, f)
    finalized = [o for o in orders if o["policy"] != "none"]
    f.require(len(finalized) >= 1, "no_finalized_order")
    for o in finalized:
        f.require(o["policy"] == "deny" and o["final_status"] == "invalid" and "cert_der_sha256" not in o
                  and _counters(o) == (0, 0, 0, 0, 0), "h8_deny_not_zero", o["id"])
    f.require(not any(h["route"] == "/acme/cert/{id}" and h["status"] == 200 for h in ev["http"]),
              "certificate_downloaded_after_deny")
    fin = _route(ev, "/acme/order/{id}/finalize", "POST")
    f.require(any(h["status"] == 403 and h.get("problem") == "unauthorized" for h in fin),
              "finalize_not_refused_unauthorized")
    inter = [i for i in ev["acme"]["issuers"] if i["role"] == "intermediate"]
    f.require(len(inter) == 1 and inter[0]["acme_sign_actions"] == 0, "intermediate_signed_for_acme_after_deny")
    f.require(_has_transition(ev, "order", "processing", "invalid", "policy_deny"), "no_accepted_deny_transition")
    f.require(not any(t["resource"] == "reservation" for t in ev["acme"]["transitions"]), "reservation_after_deny")
    f.require(ev["health"] is None and not _route(ev, "/health"), "health_after_deny")
    f.require(not any(c["server_role"] == "origin" for c in clients.values())
              and not any(c["server_role"] == "origin" for c in ev["connections"]), "origin_started_after_deny")
    return f


def check_lost_reply(ev):
    """T5-lost: the finalize reply is lost after commit; polling recovers the same certificate."""
    f = Findings()
    _common(ev, "lost_reply", f)
    f.require({"point": "response_delivery", "operation": "finalize"} in ev["acme"]["injections"],
              "no_response_delivery_injection")
    valid = [o for o in _orders(ev, f) if o["final_status"] == "valid"]
    f.require(len(valid) == 1 and _counters(valid[0]) == (1, 1, 1, 1, 1) and valid[0]["policy"] == "approve",
              "lost_reply_counts_or_policy_wrong")
    _issued_transitions(ev, f)
    http = sorted(ev["http"], key=lambda h: h["seq"])
    fin = [h for h in http if h["route"] == "/acme/order/{id}/finalize"]
    f.require(len(fin) == 1 and not fin[0]["delivered"] and fin[0]["method"] == "POST",
              "exactly_one_finalize_post_and_it_was_lost")
    # The triggering event (A-R3 S4): the lost finalize is a plain POST (not POST-as-GET) whose
    # server-produced reply was a success, 200 with no problem, that was never delivered; and the
    # order it finalizes was created by one delivered POST newOrder (201) before it.
    f.require(len(fin) == 1 and not fin[0].get("post_as_get", False) and fin[0]["status"] == 200
              and "problem" not in fin[0], "lost_finalize_not_a_successful_plain_post")
    creating = [h for h in http if h["route"] == "/acme/new-order"]
    f.require(len(creating) == 1 and creating[0]["method"] == "POST" and creating[0]["status"] == 201
              and creating[0]["delivered"] and bool(fin) and creating[0]["seq"] < fin[0]["seq"],
              "new_order_not_one_delivered_post_before_finalize")
    # Exact recovery. After the lost finalize, P's requests are exactly: HEAD newNonce, then
    # POST-as-GET of the order, then POST-as-GET of its certificate, each 200 and delivered, and
    # nothing else. The order may be polled again only while it is `processing`. Under
    # `response_delivery` the reply is produced after commit (docs/ACME.md), so the order is already
    # `valid` at every poll and exactly one poll is allowed.
    # Schema v1 carries no resource id on HTTP records, so "the same order" is established by
    # the run having exactly one order: one successful newOrder, one order record, and order
    # transitions for one id. Tying each request to its resource is a schema-v2 item (B6).
    if fin:
        after = [h for h in http if h["seq"] > fin[0]["seq"]]
        expected = [("HEAD", "/acme/new-nonce", None), ("POST", "/acme/order/{id}", True),
                    ("POST", "/acme/cert/{id}", True)]
        f.require(len(after) == len(expected)
                  and all((h["method"], h["route"], h.get("post_as_get")) == e and h["status"] == 200
                          and h["delivered"] for h, e in zip(after, expected)),
                  "recovery_not_fresh_nonce_then_poll_then_download")
    order_ids = {t["id"] for t in ev["acme"]["transitions"] if t["resource"] == "order"}
    new_orders = [h for h in http if h["route"] == "/acme/new-order" and h["status"] == 201]
    f.require(len(ev["acme"]["orders"]) == 1 and len(new_orders) == 1 and len(order_ids) == 1,
              "lost_reply_not_exactly_one_order")
    obs = {o["where"]: o for o in ev["fingerprint_observations"]}
    f.require(valid and obs.get("ca_commit", {}).get("der_sha256") == valid[0].get("cert_der_sha256")
              == obs.get("acme_download", {}).get("der_sha256"), "recovered_certificate_not_identical")
    f.require(ev["health"] is None and not _route(ev, "/health"), "recovery_endpoint_is_download_not_health")
    return f


CASES = {"success": check_success, "deny": check_deny, "lost_reply": check_lost_reply}
