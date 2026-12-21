"""The three phase-1 acceptance cases, as checks over run evidence (schema v3).

Each case states what one run must show (rattle-http docs/THEOREM.md: T5, T5-deny, T5-lost;
docs/ACME.md), which boundary items it must cross with checked code (or, for ADAPTER_ITEMS,
observe through the tested adapter), and which external checks the launcher must have run. The
checks read only evidence. Whether an item was crossed by checked code is decided by run.py from
how it obtained the evidence.

The checks correlate events rather than test for their existence. They look at unique and
ordered sequence numbers; at the server-produced response and the client-observed delivery of
each exchange, correlated by connection, operation and resource (B5); at exchanges tied to
authenticated connections of the right server; at both observers' records of each connection;
at lifecycle transitions that chain, under resource ids that the HTTP records and the order
records name (B6); at the exact credential sets and observation points that each scenario
requires; at the scenario's claims (S4); and at what OpenSSL itself observed (S5).
Schema v1 evidence is not evaluated (evidence/SCHEMA-V3.md).
"""

import hashlib
import json
import os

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
# CR-10 ruling 1(c), narrowed by CR-13 (a): these items' flags come from the tested socket loop
# (app/https/net and the drivers, A-TRANS), not from proved code with a functional contract, so
# they are "observed by tested adapter code" (`tested_adapter`) and never "crossed by checked code".
# The four HTTPS items CR-10 also listed here are now computed by proved functions of `cat_https`
# whose contracts state what they mean (HANDOFF item 8), so they are crossed by checked code:
# HTTPS_PROVED_ITEMS, with the function each comes from.
ADAPTER_ITEMS = {"ca:socket", "enroll:socket"}
HTTPS_PROVED_ITEMS = {
    "ca:http_server": "ServerWrite::responded",
    "enroll:http_server_origin": "ServerWrite::responded",
    "enroll:http_client": "ClientRead::answer",
    "enroll:health": "ClientRead::health",
}
REQUIRED_ITEMS = {
    "success": set(ALL_ITEMS),
    "deny": set(ALL_ITEMS) - ORIGIN_ITEMS - {"ca:issue_leaf", "ca:signer", "enroll:check_enrolled_download"},
    "lost_reply": set(ALL_ITEMS) - ORIGIN_ITEMS,
}
# External checks the launcher itself runs (OpenSSL 3.5.5), per scenario (S5): the version of
# the tool and library, the checked-in mixed-chain recipe, then the scenario's checks.
_ALWAYS = {("version", "openssl"), ("mixed_chain", "openssl")}
REQUIRED_EXTERNAL = {
    "success": _ALWAYS | {("s_client", "cat.test"), ("s_client", "example.test"), ("verify_chain", "enrolled_chain")},
    "deny": _ALWAYS | {("s_client", "cat.test")},
    "lost_reply": _ALWAYS | {("s_client", "cat.test"), ("verify_chain", "enrolled_chain")},
}
EXTERNAL_TARGETS = {"version": {"openssl"}, "mixed_chain": {"openssl"}, "s_client": {"cat.test", "example.test"},
                    "verify_chain": {"enrolled_chain"}}

HEALTH_BODY = b"rattle-cat ok\n"
HEALTH_BODY_SHA256 = hashlib.sha256(HEALTH_BODY).hexdigest()
PROFILE = {"version": "0x0304", "cipher_suite": "0x1302", "group": "0x11ec",
           "cv_scheme": "0x0905", "cert_sig_scheme": "0x0906", "alpn": "http/1.1"}
NEGOTIATED = {k: PROFILE[k] for k in ("version", "cipher_suite", "group", "cv_scheme", "alpn")}
# PROFILE.md "Deviations from the standards" (CR-1, CR-2, CR-7): 27 identifiers, exactly.
DEVIATIONS = ({f"D-T{i}" for i in range(1, 10)} | {f"D-A{i}" for i in range(1, 7)}
              | {f"D-X{i}" for i in range(1, 6)} | {f"D-H{i}" for i in range(1, 6)} | {"D-P1", "D-J1"})
THEOREM = {"success": "T5", "deny": "T5-deny", "lost_reply": "T5-lost"}
# The implications each theorem is assembled from (THEOREM.md "The implications").
REQUIRED_CLAIMS = {
    "success": {"T5", "I-1", "I-2", "I-3", "I-4", "I-5", "I-6", "I-7", "I-8", "I-9", "I-R"},
    "deny": {"T5-deny", "I-D", "I-5", "I-8"},
    "lost_reply": {"T5-lost", "I-L", "I-4", "I-5", "I-6", "I-8"},
}
# The reviews a `reviewed` claim may name (schema v3 `claims[].review`).
REVIEWS = {"astra-final-2026-12-20"}
# Every claim command evidence may carry, exactly (acceptance/claims-matrix.json, docs/CLAIMS.md
# "Claims emitted in integration evidence"; Astra final #13).
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "claims-matrix.json"), "rb") as _f:
    CLAIMS_MATRIX = {c["id"]: c for c in json.loads(_f.read())["claims"]}
# T5's premises (T5-deny and T5-lost "assume the same").
THEOREM_PREMISES = {"A-ENT", "A-CLK", "A-RES", "A-KEY", "A-BOOT", "A-RUN", "H-WRAP-VERIFY", "H-WRAP-SIGN",
                    "H-WRAP-KEYGEN", "H-TAKEONCE", "H-MLDSA-VERIFY", "H-MLDSA-SIGN", "H-MLDSA-KEYGEN", "H-MLKEM"}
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

# rattle-tls docs/PLAN-D2.md §4.5: B's ValidationError kind decides the alert.
# The failure categories D2's proved origin determines (CR-13 (b); cat_https `specs.Category`):
# stage 1 and stage 2 refusals, the client's certificate validation refusal, and `unknown`
# (a message refusal's stage, a local failure, the peer's alert, the transport's EOF). Schema v3's
# other categories (`framing` … `post_handshake`) would need the stage D2 does not export.
FAILURE_CATEGORIES = {"record", "handshake_message", "certificate", "unknown"}
VALIDATION_ALERT = {"malformed": "bad_certificate", "chain_shape": "bad_certificate",
                    "algorithm": "bad_certificate", "extensions": "unsupported_certificate",
                    "ca_constraints": "unsupported_certificate", "wrong_anchor": "unknown_ca",
                    "linkage": "bad_certificate", "bad_signature": "bad_certificate",
                    "expired": "certificate_expired", "wrong_name": "bad_certificate", "log_full": "internal_error"}

# Each operation fixes its method(s), route, POST-as-GET and the kind of resource it touches (B6).
# post_as_get: True for POST-as-GET, False for a plain POST (absent counts as False), None for GET/HEAD.
OPERATIONS = {
    "directory": ({"GET"}, "/directory", None, "none"),
    "new_nonce": ({"HEAD", "GET"}, "/acme/new-nonce", None, "none"),
    "new_account": ({"POST"}, "/acme/new-account", False, "account"),
    "get_account": ({"POST"}, "/acme/acct/{id}", True, "account"),
    "list_orders": ({"POST"}, "/acme/acct/{id}/orders", True, "account"),
    "new_order": ({"POST"}, "/acme/new-order", False, "order"),
    "get_order": ({"POST"}, "/acme/order/{id}", True, "order"),
    "get_authz": ({"POST"}, "/acme/authz/{id}", True, "authz"),
    "challenge_ack": ({"POST"}, "/acme/chall/{id}", False, "challenge"),
    "get_challenge": ({"POST"}, "/acme/chall/{id}", True, "challenge"),
    "finalize": ({"POST"}, "/acme/order/{id}/finalize", False, "order"),
    "get_cert": ({"POST"}, "/acme/cert/{id}", True, "cert"),
    "health": ({"GET"}, "/health", None, "none"),
}
ID_PREFIX = {"account": "a", "order": "o", "authz": "z", "challenge": "h", "reservation": "r", "cert": "k"}
REQUEST_FIELDS = ("server_role", "operation", "method", "route", "resource")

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
# issued order is the one finalized, and every step names that order's own resources: the order,
# the authz and challenge its record names, its reservation (B6). Besides its sequence, a run has
# SETUP_TRANSITIONS once each: its account before any order, and its authz and challenge before
# the challenge is acknowledged. It may also have orphan orders (A-R4 S6; docs/ACME.md "newOrder
# is not idempotent"): a lost newOrder reply makes the client create another order, which is
# never finalized and expires. An orphan order and the authz and challenge its record names have
# only ORPHAN_SHAPES, anywhere after the account.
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


def _ref(kind, rid):
    return {"kind": kind, "id": rid} if rid is not None else {"kind": "none"}


# ---------------------------------------------------------------------------------------------
# Connections (W0-D2-1 item 3): handshake facts for successes only; failures and closures apart.


def _tuple_key(role, t):
    """A connection's identity: its server role and its full tuple (Astra final #12)."""
    return (role, t["client_ip"], t["client_port"], t["server_ip"], t["server_port"])


def _external_connections(ev, f):
    """The launcher's own `openssl s_client` connections (S5), keyed by server role and tuple: each
    s_client check records the tuple it bound (-bind) and dialled, and names the connection as the
    drivers do (conn_id = "c" + client port). Only an s_client check may name a connection, each
    at most once, and a successful check must name one (fail closed on missing identity)."""
    external = {}
    for x in ev["external_checks"]:
        o = x.get("observed") or {}
        named = "conn_id" in o or "tuple" in o
        f.require(not named or x["check"] == "s_client", "external_connection_misnamed", x["check"])
        if x["check"] != "s_client":
            continue
        cid, t = o.get("conn_id"), o.get("tuple")
        if x["outcome"] == "pass":
            f.require(cid is not None and t is not None, "external_check_without_connection_identity", x["target"])
        if t is None:
            continue
        key = _tuple_key("ca" if x["target"] == "cat.test" else "origin", t)
        f.require(cid == f"c{t['client_port']}" and key not in external, "external_connection_misnamed", x["target"])
        external[key] = x
    return external


def _connections(ev, f):
    source = "fixture" if ev["run"]["provider"] == "fixture" else "handshake"
    external = _external_connections(ev, f)
    dropped = {r["conn_id"]: r["operation"] for r in ev["http_responses"]
               if r["disposition"] == "dropped" and r.get("injection") == "response_delivery"}
    hs, terminal, roles, observers, tuples = {}, {}, {}, {}, {}
    for kind in ("handshakes", "failures", "closures"):
        for c in ev[kind]:
            key = (c["conn_id"], c["observer"])
            observers.setdefault(c["conn_id"], set()).add(c["observer"])
            f.require(c["source"] == source, "connection_source_not_handshake", c["conn_id"])
            f.require(roles.setdefault(c["conn_id"], c["server_role"]) == c["server_role"],
                      "connection_server_role_disagrees", c["conn_id"])
            # One connection, one tuple, named by its client port, on every record of both observers.
            f.require(tuples.setdefault(c["conn_id"], c["tuple"]) == c["tuple"]
                      and c["conn_id"] == f"c{c['tuple']['client_port']}", "connection_tuple_disagrees", c["conn_id"])
            if kind == "handshakes":
                f.require(key not in hs, "duplicate_connection_record", c["conn_id"])
                hs[key] = c
            else:
                f.require(key not in terminal, "connection_terminal_records_wrong", c["conn_id"])
                terminal[key] = dict(c, kind=kind)
    # B5, Astra final #12: a bijection between the launcher's s_client connections and the
    # client-less connections. A connection with no Rattle client must be one an s_client check
    # names (same server role and tuple), seen by the server only; a successful check must have
    # its connection's server handshake and terminal record.
    ext_conns = set()
    for cid, seen in observers.items():
        key = _tuple_key(roles[cid], tuples[cid])
        if key in external:
            ext_conns.add(cid)
            f.require(seen == {"server"}, "external_connection_has_a_rattle_client_or_wrong_server", cid)
        else:
            f.require("client" in seen, "connection_without_a_known_client", cid)
    found = {_tuple_key(roles[cid], tuples[cid]) for cid in ext_conns
             if (cid, "server") in hs and (cid, "server") in terminal}
    for key, x in external.items():
        if x["outcome"] == "pass":
            f.require(key in found, "external_check_without_server_records", x["target"])
    for key in set(hs) | set(terminal):
        t = terminal.get(key)
        f.require(t is not None and t["after_handshake"] == (key in hs), "handshake_and_terminal_disagree",
                  f"{key[0]} {key[1]}")
    for (cid, obs), c in hs.items():
        for k, want in PROFILE.items():
            f.require(c[k].lower() == want, "connection_outside_profile", f"{cid}.{k}")
        want = "cat.test" if c["server_role"] == "ca" else "example.test"
        f.require(c["sni"] == want, "connection_sni_not_the_servers_name", cid)
        if obs == "client":
            peer = c.get("peer") or {}
            f.require(peer.get("expected") == want, "client_connection_identity_not_validated", cid)
            s = hs.get((cid, "server"))
            f.require(s is not None, "client_connection_without_server_record", cid)
            if s is not None:
                f.require(all(s[k] == c[k] for k in list(PROFILE) + ["sni", "server_role"]),
                          "client_and_server_records_disagree", cid)
        else:
            f.require("peer" not in c, "server_record_claims_a_validated_peer", cid)
    for (cid, obs), t in terminal.items():
        other = terminal.get((cid, "server" if obs == "client" else "client"))
        if t["kind"] == "failures":
            # CR-13 (b), HANDOFF item 9: the side and the category are D2's proved failure origin
            # (rattle-tls M6), as cat_https's proved `failure_view` reads it (FAILURE_CATEGORIES):
            # this observer decided a refusal of a record (`record`), of handshake content
            # (`handshake_message`) or of a message (`unknown`: its stage is not exported; the
            # client's certificate validation refusal is `certificate`), or a local failure
            # (`unknown`); the peer decided by its fatal alert (category `unknown`, the alert
            # received); the transport ended before completion (`unknown` side, no alert).
            known = t["decided_by"] != "unknown"
            decided_here = t["decided_by"] == obs
            ve = t.get("validation_error")
            f.require(t["category"] in FAILURE_CATEGORIES, "failure_category_not_from_the_origin", cid)
            # A category is stated only for this observer's own refusal, `certificate` exactly for
            # its validation error; this observer's own alert is always one it knows.
            f.require((t["category"] == "unknown" or decided_here)
                      and ((t["category"] == "certificate") == (ve is not None))
                      and (not decided_here or t["alert"] != "unlisted_alert"), "failure_category_inconsistent", cid)
            # The origins' alerts: no side decided only for the transport's EOF (no alert); the
            # peer decided only by an alert it sent (never 0).
            f.require(known or t["alert"] == "no_alert_sent", "failure_undecided_with_an_alert", cid)
            f.require(not known or decided_here or t["alert"] != "no_alert_sent", "failure_peer_decided_without_an_alert", cid)
            f.require(ve is None or (t["category"] == "certificate"
                                     and (not decided_here or t["alert"] == VALIDATION_ALERT[ve])),
                      "failure_alert_not_the_validation_mapping", cid)
            if other is not None and other["kind"] == "failures" and known and other["decided_by"] != "unknown":
                f.require(other["decided_by"] == t["decided_by"], "failure_deciding_endpoint_disagrees", cid)
                if decided_here:
                    f.require(other["alert"] in {t["alert"], "no_alert_sent"}, "failure_alert_disagrees", cid)
        else:
            # Astra final #11, PROFILE rev 6 D-T9: the ending agrees with the close_notify flags
            # (orderly: ours was sent; truncated: the peer ended without one); injected loss only
            # where the server dropped this connection's response under response_delivery; a
            # truncated, timed-out or broken-adapter connection fails the run, wherever it is.
            e = t["ending"]
            f.require((e != "orderly" or t["close_notify_sent"]) and (e != "truncated" or not t["close_notify_received"]),
                      "closure_ending_disagrees_with_flags", cid)
            f.require(e not in ("truncated", "timeout", "broken_adapter"), "connection_ended_abnormally", f"{cid} {e}")
            f.require(e != "injected_loss" or (obs == "server" and cid in dropped),
                      "injected_loss_without_a_dropped_response", cid)
            if cid not in ext_conns:
                # Both ends are Rattle drivers: what one received, the other sent. An external
                # OpenSSL client keeps no record, so its side is not compared.
                f.require(not t["close_notify_received"] or (other is not None and other["kind"] == "closures"
                                                             and other["close_notify_sent"]),
                          "close_notify_received_but_not_sent", cid)
    # Each injected loss matches exactly one recorded response_delivery injection naming its
    # response's operation, and no injection accounts for two losses (orchestrator, CR-9 #11).
    losses = [(cid, dropped.get(cid)) for (cid, obs), t in terminal.items()
              if t["kind"] == "closures" and t["ending"] == "injected_loss"]
    entries = [i for i in ev["acme"]["injections"] if i["point"] == "response_delivery"]
    for cid, op in losses:
        f.require(sum(1 for i in entries if i["operation"] == op) == 1, "injected_loss_not_matched_to_one_injection", cid)
    for i in entries:
        f.require(sum(1 for _, op in losses if op == i["operation"]) <= 1, "injection_matches_more_than_one_loss",
                  i["operation"])
    clients = {cid: c for (cid, obs), c in hs.items() if obs == "client"}
    return clients, hs, terminal


# ---------------------------------------------------------------------------------------------
# HTTP (B5, B6): server-produced responses and client-observed deliveries, joined into exchanges.


def _exchanges(ev, f, clients, hs, terminal):
    deliveries = ev["http_deliveries"]
    seqs = [d["seq"] for d in deliveries]
    f.require(seqs == sorted(seqs) and len(seqs) == len(set(seqs)), "http_sequence_not_unique_increasing")
    by_conn_d, by_conn_r = {}, {}
    for d in deliveries:
        f.require(d["conn_id"] not in by_conn_d, "more_than_one_request_per_connection", d["conn_id"])
        by_conn_d[d["conn_id"]] = d
    for r in ev["http_responses"]:
        f.require(r["conn_id"] not in by_conn_r, "more_than_one_request_per_connection", r["conn_id"])
        by_conn_r[r["conn_id"]] = r
    for role in ("ca", "origin"):
        rs = [r for r in ev["http_responses"] if r["server_role"] == role]
        rseq = [r["seq"] for r in rs]
        f.require(len(rseq) == len(set(rseq)), "http_sequence_not_unique_increasing", role)
        conns = {r["conn_id"] for r in rs}
        server_order = [r["conn_id"] for r in sorted(rs, key=lambda r: r["seq"])]
        client_order = [d["conn_id"] for d in sorted(deliveries, key=lambda d: d["seq"]) if d["conn_id"] in conns]
        f.require(server_order == client_order, "server_and_client_order_disagree", role)
    injections = {(i["point"], i["operation"]) for i in ev["acme"]["injections"]}
    for r in ev["http_responses"]:
        f.require(r["conn_id"] in by_conn_d, "response_without_a_client_request", r["conn_id"])
        dropped = r["disposition"] == "dropped"
        f.require(dropped == ("injection" in r) and (not dropped or r["server_role"] != "ca"
                                                     or (r["injection"], r["operation"]) in injections),
                  "dropped_response_without_its_injection", r["conn_id"])
    exchanges = []
    for d in sorted(deliveries, key=lambda d: d["seq"]):
        r = by_conn_r.get(d["conn_id"])
        received = d["outcome"] == "received"
        f.require(received == ("status" in d) and (received or "problem" not in d),
                  "delivery_status_without_response", f"seq {d['seq']}")
        if r is not None:
            same = all(r[k] == d[k] for k in REQUEST_FIELDS) and bool(r.get("post_as_get")) == bool(d.get("post_as_get"))
            if received:
                same = (same and r["disposition"] == "sent" and r["status"] == d["status"]
                        and r.get("problem") == d.get("problem"))
            else:
                same = same and r["disposition"] == "dropped"
            f.require(same, "delivery_not_correlated_with_response", f"seq {d['seq']}")
        else:
            f.require(not received, "delivery_without_a_server_response", f"seq {d['seq']}")
        x = {"seq": d["seq"], "conn_id": d["conn_id"], "server_role": d["server_role"], "operation": d["operation"],
             "method": d["method"], "route": d["route"], "resource": d["resource"],
             "post_as_get": d.get("post_as_get"),
             "status": r["status"] if r is not None else d.get("status"),
             "problem": r.get("problem") if r is not None else d.get("problem"),
             "delivered": received and r is not None and r["disposition"] == "sent",
             "injection": r.get("injection") if r is not None else None}
        exchanges.append(x)
        methods, route, pag, kind = OPERATIONS[x["operation"]]
        f.require(x["method"] in methods and x["route"] == route
                  and (x["post_as_get"] is None if pag is None else bool(x["post_as_get"]) == pag)
                  and (x["resource"]["kind"] == kind or (x["resource"]["kind"] == "none" and (x["status"] or 0) >= 400)),
                  "operation_does_not_match_request", f"seq {x['seq']}")
        want = "origin" if x["operation"] == "health" else "ca"
        c, s = clients.get(x["conn_id"]), hs.get((x["conn_id"], "server"))
        f.require(x["server_role"] == want and c is not None and c["server_role"] == want and s is not None,
                  "http_exchange_not_on_authenticated_connection", f"seq {x['seq']}")
        # Astra final #11: every normal exchange closes in order on both sides; the one exception
        # is a response the CA dropped under response_delivery: its own closure is the injected
        # loss (D-T9 (a)), and the client's closure is orderly.
        ends = {o: (terminal.get((x["conn_id"], o)) or {}) for o in ("client", "server")}
        ends = {o: t.get("ending") if t.get("kind") == "closures" else None for o, t in ends.items()}
        if x["injection"] == "response_delivery":
            ok = ends["server"] == "injected_loss" and ends["client"] == "orderly"
        else:
            ok = ends["server"] == ends["client"] == "orderly"
        f.require(ok, "exchange_connection_not_closed_in_order", f"seq {x['seq']}")
    return exchanges


def _resources(ev, f, exchanges):
    """Every resource id is of its kind; every referenced resource exists; order records name theirs."""
    known = {}
    for t in ev["acme"]["transitions"]:
        f.require(t["id"][0] == ID_PREFIX[t["resource"]], "transition_id_not_of_its_resource", t["id"])
        known.setdefault(t["resource"], set()).add(t["id"])
    orders = ev["acme"]["orders"]
    record_ids = [o["id"] for o in orders]
    f.require(len(record_ids) == len(set(record_ids)) and set(record_ids) == known.get("order", set()),
              "order_records_disagree_with_transitions")
    owned = {"authz": [], "challenge": [], "reservation": [], "cert": []}
    for o in orders:
        ok = (o["account_id"] in known.get("account", set()) and o["authz_id"] in known.get("authz", set())
              and o["challenge_id"] in known.get("challenge", set())
              and ("cert_id" in o) == ("cert_der_sha256" in o)
              and ("reservation_id" not in o or o["reservation_id"] in known.get("reservation", set())))
        f.require(ok, "order_resource_ids_wrong", o["id"])
        owned["authz"].append(o["authz_id"])
        owned["challenge"].append(o["challenge_id"])
        if "reservation_id" in o:
            owned["reservation"].append(o["reservation_id"])
        if "cert_id" in o:
            owned["cert"].append(o["cert_id"])
    for kind, ids in owned.items():
        f.require(len(ids) == len(set(ids)), "order_resource_ids_wrong", f"{kind} shared by two orders")
        if kind != "cert":
            f.require(known.get(kind, set()) <= set(ids), "resource_without_an_order", kind)
    known["cert"] = set(owned["cert"])
    for x in exchanges:
        ref = x["resource"]
        f.require(ref["kind"] == "none" or ref["id"] in known.get(ref["kind"], set()), "http_resource_unknown",
                  f"seq {x['seq']}")
    return {o["id"]: o for o in orders}


# ---------------------------------------------------------------------------------------------
# Every case


def _common(ev, case, f, profile_revision):
    run = ev["run"]
    # CR-11: the schema bounds the profile revision; its exact value is the revision of the
    # PROFILE.md that the launcher read for this run (run.py `profile_revision`). Command evidence
    # is refused without that reading; a fixture trace is checked only when one is given.
    if run["provider"] == "command" or profile_revision is not None:
        f.require(profile_revision is not None and run["profile"]["revision"] == profile_revision,
                  "profile_revision_not_profiles")
    f.require(run["scenario"] == case, "wrong_scenario")
    f.require(ev["outcome"]["case"] == case and ev["outcome"]["result"] == "pass", "outcome_not_pass_for_case")
    f.require(set(run["profile"]["deviations"]) == DEVIATIONS, "deviations_not_profile_r5")
    _claims(ev, case, f)

    clients, hs, terminal = _connections(ev, f)
    exchanges = _exchanges(ev, f, clients, hs, terminal)
    orders = _resources(ev, f, exchanges)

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
    issued = _sequence(ev, case, f, orders)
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
        f.require((c.get("peer") or {}).get("anchor_spki_sha256") == root_spki,
                  "client_anchor_is_not_the_run_root", c["conn_id"])
    f.require(not any(o["identifiers"] == ["cat.test"] for o in ev["acme"]["orders"]),
              "h12_acme_order_for_reserved_name")
    if "bootstrap_leaf" in cred:
        b = cred["bootstrap_leaf"]
        f.require(b.get("dns_names") == ["cat.test"] and b.get("issuer_role") == "intermediate"
                  and b["public_key_alg"] == "ML-DSA-65" and b["signature_alg"] == "ML-DSA-87",
                  "bootstrap_leaf_wrong")
        for c in clients.values():
            if c["server_role"] == "ca":
                f.require((c.get("peer") or {}).get("leaf_sha256") == b["der_sha256"],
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
    _external(ev, f, cred)
    return clients, exchanges, issued


def _claims(ev, case, f):
    """S4: the scenario's theorem and implications; `open` only in fixture evidence."""
    ids = [c["id"] for c in ev["claims"]]
    f.require(len(ids) == len(set(ids)), "duplicate_claim")
    need = REQUIRED_CLAIMS[case]
    f.require(need <= set(ids), "required_claim_missing", str(sorted(need - set(ids))))
    f.require(any(c["id"] == THEOREM[case] for c in ev["claims"]), "no_claim_for_theorem", THEOREM[case])
    fixture = ev["run"]["provider"] == "fixture"
    if not fixture:
        # Every emitted claim, not only the required ones, equals its matrix row: no extra, missing
        # or stronger claim, same hypotheses (as a set) and review.
        emitted = {c["id"]: c for c in ev["claims"]}
        f.require(set(emitted) <= set(CLAIMS_MATRIX), "claim_not_in_matrix", str(sorted(set(emitted) - set(CLAIMS_MATRIX))))
        f.require(set(CLAIMS_MATRIX) <= set(emitted), "claim_missing_from_matrix", str(sorted(set(CLAIMS_MATRIX) - set(emitted))))
        for cid, c in emitted.items():
            m = CLAIMS_MATRIX.get(cid)
            if m is not None:
                f.require(c["status"] == m["status"] and c.get("review") == m.get("review")
                          and set(c.get("hypotheses", [])) == set(m.get("hypotheses", [])),
                          "claim_differs_from_matrix", cid)
    for c in ev["claims"]:
        # A reviewed claim names its review, and only a reviewed claim names one (CR-8 condition).
        f.require((c["status"] == "reviewed") == ("review" in c), "claim_review_missing_or_misplaced", c["id"])
        if c["id"] not in need:
            continue
        f.require(fixture or c["status"] != "open", "open_claim_in_command_evidence", c["id"])
        if c["id"] == THEOREM[case] and c["status"] != "open":
            f.require(c["status"] != "proved" and THEOREM_PREMISES <= set(c.get("hypotheses", [])),
                      "theorem_claimed_without_its_premises", c["id"])


def _external(ev, f, cred):
    """S5: what OpenSSL observed agrees with the profile, the run's root and the observations."""
    seen = set()
    obs = {o["where"]: o["der_sha256"] for o in ev["fingerprint_observations"]}
    root = cred.get("root", {}).get("der_sha256")
    root_spki = cred.get("root", {}).get("spki_sha256")
    inter = cred.get("intermediate", {}).get("der_sha256")
    for x in ev["external_checks"]:
        key = (x["check"], x["target"])
        f.require(key not in seen, "duplicate_external_check", f"{key[0]} {key[1]}")
        seen.add(key)
        f.require(x["target"] in EXTERNAL_TARGETS[x["check"]], "external_check_target_wrong", f"{key[0]} {key[1]}")
        if x["outcome"] != "pass" or x["check"] not in ("s_client", "verify_chain"):
            continue
        o = x.get("observed") or {}
        if x["check"] == "s_client":
            f.require(all(o.get(k) == v for k, v in NEGOTIATED.items()), "external_negotiation_outside_profile",
                      x["target"])
            want_leaf = cred.get("bootstrap_leaf" if x["target"] == "cat.test" else "enrolled_leaf", {}).get("der_sha256")
            if x["target"] == "example.test":
                f.require(want_leaf is not None and obs.get("health_client_validated") == want_leaf,
                          "external_chain_differs_from_observations", x["target"])
            name = x["target"]
        else:
            want_leaf = cred.get("enrolled_leaf", {}).get("der_sha256")
            f.require(want_leaf is not None and obs.get("acme_download") == want_leaf,
                      "external_chain_differs_from_observations", x["target"])
            name = "example.test"
        chain = o.get("chain") or []
        f.require(len(chain) == 2 and chain[0]["der_sha256"] == want_leaf and chain[1]["der_sha256"] == inter
                  and (chain[0]["public_key_alg"], chain[0]["signature_alg"]) == ("ML-DSA-65", "ML-DSA-87")
                  and (chain[1]["public_key_alg"], chain[1]["signature_alg"]) == ("ML-DSA-87", "ML-DSA-87"),
                  "external_chain_differs_from_observations", x["target"])
        f.require(o.get("anchor_der_sha256") == root and root is not None
                  and o.get("anchor_spki_sha256") == root_spki and root_spki is not None,
                  "external_anchor_not_the_run_root", x["target"])
        f.require(o.get("verified_name") == name, "external_verified_name_wrong", x["target"])


def _sequence(ev, case, f, orders):
    """The issued order's ordered sequence under its own ids, the setup steps, and orphan orders
    (A-R3 S5, A-R4 S6, B6). Returns the issued (finalized) order's record, or None."""
    ts = sorted(ev["acme"]["transitions"], key=lambda t: t["seq"])
    shape = {}
    for t in ts:
        shape.setdefault((t["resource"], t["id"]), []).append((t["from"], t["to"], t["cause"]))
    finalized = {t["id"] for t in ts if t["resource"] == "order" and t["cause"] == "finalize"}
    f.require(len(finalized) <= 1, "more_than_one_finalized_order", str(len(finalized)))
    issued = orders.get(next(iter(finalized))) if len(finalized) == 1 else None
    # Orphans: every order that is not finalized, with the authz and challenge its record names.
    orphan = set()
    for o in orders.values():
        if o["id"] not in finalized:
            orphan |= {("order", o["id"]), ("authz", o["authz_id"]), ("challenge", o["challenge_id"])}
    if finalized:
        for key in orphan:
            f.require(shape.get(key) in ORPHAN_SHAPES, "orphan_order_not_created_or_expired_only", key[1])
        for (resource, rid) in shape:
            f.require(resource != "order" or rid in finalized or ("order", rid) in orphan,
                      "orphan_order_not_created_or_expired_only", rid)
    # The order records agree with the transitions (A-R5 condition 3): exactly the finalized order
    # carries a policy decision, unless its decision was lost (A's P3, `policy_lost`: no decision,
    # policy `none`, and only then); an orphan order has no effects and no certificate.
    lost = {t["id"] for t in ts if t["resource"] == "order" and t["cause"] == "policy_lost"}
    decided = {o["id"] for o in ev["acme"]["orders"] if o["policy"] != "none"}
    f.require(decided == finalized - lost and lost <= finalized, "order_policy_disagrees_with_finalize",
              str(sorted((decided ^ (finalized - lost)) | (lost - finalized))))
    for o in ev["acme"]["orders"]:
        if ("order", o["id"]) in orphan:
            f.require(_counters(o) == (0, 0, 0, 0, 0) and "cert_der_sha256" not in o and "reservation_id" not in o,
                      "orphan_order_has_effects", o["id"])
    counts = [sum(1 for k in orphan if k[0] == r and k in shape) for r in ("order", "authz", "challenge")]
    steps = [((t["resource"], t["from"], t["to"], t["cause"]), (t["resource"], t["id"]) in orphan, t["id"]) for t in ts]
    main = [(s, rid) for s, o, rid in steps if not o and s not in SETUP_TRANSITIONS]
    f.require([s for s, _ in main] == TRANSITION_SEQUENCES[case], "issued_order_transition_sequence_wrong")
    setup_at = [i for i, (s, o, _) in enumerate(steps) if not o and s in SETUP_TRANSITIONS]
    ack = next((i for i, (s, o, _) in enumerate(steps) if s[3] == "challenge_ack"), len(steps))
    f.require(sorted(steps[i][0] for i in setup_at) == sorted(SETUP_TRANSITIONS) and all(i < ack for i in setup_at)
              and len(set(counts)) == 1, "setup_transitions_wrong")
    account = next((i for i, (s, o, _) in enumerate(steps) if s == SETUP_TRANSITIONS[0]), len(steps))
    f.require(all(i > account for i, (s, o, _) in enumerate(steps) if s == ("order", "none", "pending", "new_order")),
              "account_not_created_before_order")
    if issued is not None:
        own = {"order": issued["id"], "authz": issued["authz_id"], "challenge": issued["challenge_id"],
               "reservation": issued.get("reservation_id"), "account": issued["account_id"]}
        named = [(s[0], rid) for s, rid in main] + [(steps[i][0][0], steps[i][2]) for i in setup_at]
        f.require(all(own.get(resource) == rid for resource, rid in named),
                  "issued_order_sequence_names_other_resources")
    return issued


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


def _op(exchanges, operation, method=None):
    return [x for x in exchanges if x["operation"] == operation and (method is None or x["method"] == method)]


def _of(issued, kind):
    """The reference to the issued order's own resource of this kind."""
    if issued is None:
        return {"kind": "missing"}
    return _ref(kind, issued["id"] if kind == "order" else issued.get(f"{kind}_id"))


def check_success(ev, profile_revision=None):
    """T5: an issued credential authenticates a second server, and was issued exactly once."""
    f = Findings()
    clients, ex, issued = _common(ev, "success", f, profile_revision)
    valid = [o for o in _orders(ev, f) if o["final_status"] == "valid"]
    f.require(len(valid) == 1, "exactly_one_valid_order", str(len(valid)))
    if valid:
        o = valid[0]
        f.require(_counters(o) == (1, 1, 1, 1, 1) and o["policy"] == "approve", "success_counts_not_all_one", o["id"])
        obs = {x["where"]: x for x in ev["fingerprint_observations"]}
        f.require(o.get("cert_der_sha256") == obs.get("ca_commit", {}).get("der_sha256"), "order_certificate_not_commit")
    fin = _op(ex, "finalize", "POST")
    cert = [x for x in _op(ex, "get_cert", "POST") if x["status"] == 200 and x.get("post_as_get")]
    health = _op(ex, "health", "GET")
    f.require(len(fin) == 1 and fin[0]["status"] == 200 and fin[0]["delivered"], "one_delivered_successful_finalize")
    f.require(len(cert) >= 1 and fin and cert[0]["seq"] > fin[0]["seq"] and all(x["delivered"] for x in cert),
              "download_not_delivered_after_finalize")
    f.require(len(health) == 1 and health[0]["status"] == 200 and health[0]["delivered"] and cert
              and health[0]["seq"] > cert[-1]["seq"], "health_exchange_missing_undelivered_or_out_of_order")
    f.require(all(x["route"] != "/acme/order/{id}/finalize" or x["method"] == "POST" for x in ex),
              "finalize_with_wrong_method")
    # B6: the finalize and the download are the issued order's.
    f.require(all(x["resource"] == _of(issued, "order") for x in fin), "finalize_not_of_the_finalized_order")
    f.require(all(x["resource"] == _of(issued, "cert") for x in cert), "download_not_of_the_finalized_order")
    _issued_transitions(ev, f)
    h = ev["health"]
    f.require(h is not None and h["accepted"] and h["status"] == 200 and h["body_sha256"] == HEALTH_BODY_SHA256,
              "health_not_accepted")
    if h is not None and health:
        c = clients.get(h["conn_id"])
        obs = {x["where"]: x for x in ev["fingerprint_observations"]}
        f.require(health[0]["conn_id"] == h["conn_id"] and c is not None and c["server_role"] == "origin"
                  and (c.get("peer") or {}).get("leaf_sha256") == obs.get("health_client_validated", {}).get("der_sha256"),
                  "health_connection_not_authenticated_by_the_issued_leaf")
    # Astra final #13: the origin's response is what it produced for the request it dispatched.
    origin = [r for r in ev["http_responses"] if r["server_role"] == "origin"]
    f.require(len(origin) == 1 and origin[0].get("body_sha256") == HEALTH_BODY_SHA256
              and origin[0]["operation"] == "health" and origin[0]["method"] == "GET" and origin[0]["status"] == 200,
              "origin_response_not_the_health_body")
    # B5: enroll reports both sides of the origin connection (run.py checks who reported them).
    f.require(bool(health) and any(r["conn_id"] == health[0]["conn_id"] and r["server_role"] == "origin"
                                   for r in ev["http_responses"])
              and any(c["conn_id"] == health[0]["conn_id"] and c["observer"] == "server" for c in ev["handshakes"]),
              "origin_server_side_not_reported")
    return f


def check_deny(ev, profile_revision=None):
    """T5-deny: a denying policy leaves zero enrolled-leaf signing and nothing to download."""
    f = Findings()
    _, ex, issued = _common(ev, "deny", f, profile_revision)
    orders = _orders(ev, f)
    finalized = [o for o in orders if o["policy"] != "none"]
    f.require(len(finalized) >= 1, "no_finalized_order")
    for o in finalized:
        f.require(o["policy"] == "deny" and o["final_status"] == "invalid" and "cert_der_sha256" not in o
                  and _counters(o) == (0, 0, 0, 0, 0), "h8_deny_not_zero", o["id"])
    # B5: "C never sends a 200 from any certificate resource" is a fact about what C produced.
    f.require(not any(r["route"] == "/acme/cert/{id}" and r["status"] == 200 for r in ev["http_responses"])
              and not any(x["route"] == "/acme/cert/{id}" and x["status"] == 200 for x in ex),
              "certificate_downloaded_after_deny")
    fin = _op(ex, "finalize", "POST")
    refused = [x for x in fin if x["status"] == 403 and x.get("problem") == "unauthorized"]
    f.require(bool(refused), "finalize_not_refused_unauthorized")
    f.require(all(x["delivered"] for x in refused), "denial_not_delivered")
    f.require(all(x["resource"] == _of(issued, "order") for x in refused), "finalize_not_of_the_finalized_order")
    inter = [i for i in ev["acme"]["issuers"] if i["role"] == "intermediate"]
    f.require(len(inter) == 1 and inter[0]["acme_sign_actions"] == 0, "intermediate_signed_for_acme_after_deny")
    f.require(_has_transition(ev, "order", "processing", "invalid", "policy_deny"), "no_accepted_deny_transition")
    f.require(not any(t["resource"] == "reservation" for t in ev["acme"]["transitions"]), "reservation_after_deny")
    f.require(ev["health"] is None and not _op(ex, "health"), "health_after_deny")
    f.require(not any(c["server_role"] == "origin" for k in ("handshakes", "failures", "closures") for c in ev[k])
              and not any(r["server_role"] == "origin" for r in ev["http_responses"] + ev["http_deliveries"]),
              "origin_started_after_deny")
    return f


def check_lost_reply(ev, profile_revision=None):
    """T5-lost: the finalize reply is lost after commit; polling recovers the same certificate."""
    f = Findings()
    _, ex, issued = _common(ev, "lost_reply", f, profile_revision)
    f.require({"point": "response_delivery", "operation": "finalize"} in ev["acme"]["injections"],
              "no_response_delivery_injection")
    valid = [o for o in _orders(ev, f) if o["final_status"] == "valid"]
    f.require(len(valid) == 1 and _counters(valid[0]) == (1, 1, 1, 1, 1) and valid[0]["policy"] == "approve",
              "lost_reply_counts_or_policy_wrong")
    _issued_transitions(ev, f)
    fin = [x for x in ex if x["route"] == "/acme/order/{id}/finalize"]
    f.require(len(fin) == 1 and not fin[0]["delivered"] and fin[0]["method"] == "POST",
              "exactly_one_finalize_post_and_it_was_lost")
    # The triggering event (A-R3 S4, B5): the lost finalize is a plain POST (not POST-as-GET) whose
    # server-produced reply was a success, 200 with no problem, that the CA dropped under the
    # injection and the client never received; it finalized the issued order (B6), which was
    # created by exactly one delivered POST newOrder (201) before it.
    f.require(len(fin) == 1 and not fin[0].get("post_as_get", False) and fin[0]["status"] == 200
              and fin[0]["problem"] is None, "lost_finalize_not_a_successful_plain_post")
    f.require(len(fin) == 1 and fin[0]["resource"] == _of(issued, "order"), "lost_finalize_not_of_the_finalized_order")
    # Astra final #13: the lost finalize's own injection is response_delivery; another entry in
    # acme.injections cannot stand in for it.
    f.require(len(fin) == 1 and fin[0]["injection"] == "response_delivery", "lost_finalize_not_dropped_by_response_delivery")
    creating = [x for x in ex if x["operation"] == "new_order" and x["resource"] == _of(issued, "order")]
    f.require(len(creating) == 1 and creating[0]["method"] == "POST" and creating[0]["status"] == 201
              and creating[0]["delivered"] and bool(fin) and creating[0]["seq"] < fin[0]["seq"],
              "new_order_not_one_delivered_post_before_finalize")
    # Exact recovery. After the lost finalize, P's requests are exactly: HEAD newNonce, then
    # POST-as-GET of the order, then POST-as-GET of its certificate, each 200 and delivered, and
    # nothing else. The order may be polled again only while it is `processing`. Under
    # `response_delivery` the reply is produced after commit (docs/ACME.md), so the order is already
    # `valid` at every poll and exactly one poll is allowed. B6: the polled order is the finalized
    # order and the downloaded certificate is that order's (replacing v1's "exactly one order").
    if fin:
        after = [x for x in ex if x["seq"] > fin[0]["seq"]]
        expected = [("HEAD", "new_nonce", None), ("POST", "get_order", True), ("POST", "get_cert", True)]
        f.require(len(after) == len(expected)
                  and all((x["method"], x["operation"], x["post_as_get"]) == e and x["status"] == 200
                          and x["delivered"] for x, e in zip(after, expected)),
                  "recovery_not_fresh_nonce_then_poll_then_download")
        f.require(len(after) == len(expected) and after[1]["resource"] == _of(issued, "order")
                  and after[2]["resource"] == _of(issued, "cert"), "recovery_not_of_the_finalized_order")
    obs = {o["where"]: o for o in ev["fingerprint_observations"]}
    f.require(valid and obs.get("ca_commit", {}).get("der_sha256") == valid[0].get("cert_der_sha256")
              == obs.get("acme_download", {}).get("der_sha256"), "recovered_certificate_not_identical")
    f.require(ev["health"] is None and not _op(ex, "health"), "recovery_endpoint_is_download_not_health")
    return f


CASES = {"success": check_success, "deny": check_deny, "lost_reply": check_lost_reply}
