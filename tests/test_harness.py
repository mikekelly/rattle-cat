#!/usr/bin/env python3
"""Tests of the acceptance harness: python3 -I tests/test_harness.py

Each test plants one defect in a known-good trace, or runs the launcher on drivers that are
not proved builds, and checks that the harness refuses the result. The harness's own checks
are thus evidence that can fail. The seven counterexamples from Astra's Wave 0 review, which
all passed the first harness, are kept here as regression tests, and every schema-v1 regression
has its schema-v3 counterpart (the fixtures are v3; evidence/SCHEMA-V3.md).
"""

import copy
import io
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The CPU list the stand-in drivers are pinned to (the launcher passes RATTLE_SLICE to `taskset -c`):
# the CPUs this process may run on, so the tests run on any machine.
SLICE = ",".join(str(c) for c in sorted(os.sched_getaffinity(0)))
sys.path.insert(0, os.path.join(ROOT, "acceptance"))
sys.path.insert(0, os.path.join(ROOT, "evidence"))
sys.path.insert(0, os.path.join(ROOT, "fixtures"))

import cases  # noqa: E402
import make_fixtures  # noqa: E402
import manifest  # noqa: E402
import mixed_chain  # noqa: E402
import run  # noqa: E402
import validate  # noqa: E402

OTHER = hashlib.sha256(b"other").hexdigest()


def load(case):
    with open(os.path.join(ROOT, "fixtures", f"{case}.json"), "rb") as f:
        return json.loads(f.read())


# The profile revision the fixtures state, standing in for the launcher's PROFILE.md reading.
FIXTURE_PROFILE_REVISION = 6


def evaluate(case, ev):
    r = run.Run(case, "fixture")
    run.evaluate(r, json.dumps(ev).encode(), FIXTURE_PROFILE_REVISION)
    return r


# ---------------------------------------------------------------------------------------------
# Schema-v3 HTTP helpers. An exchange is a [delivery, response] pair; `put` renumbers the client's
# sequence and each server's own, and adds both observers' connection records for new connections.

_NEXT_CONN = [49000]


def fresh_conn():
    _NEXT_CONN[0] += 1
    return f"c{_NEXT_CONN[0]}"


def pairs(ev):
    rs = {r["conn_id"]: r for r in ev["http_responses"]}
    return [[d, rs.get(d["conn_id"])] for d in sorted(ev["http_deliveries"], key=lambda d: d["seq"])]


def put(ev, ps):
    ev["http_deliveries"], ev["http_responses"] = [], []
    server = {"ca": 0, "origin": 0}
    for i, (d, r) in enumerate(ps, 1):
        d["seq"] = i
        ev["http_deliveries"].append(d)
        if r is not None:
            server[r["server_role"]] += 1
            r["seq"] = server[r["server_role"]]
            ev["http_responses"].append(r)
    have = {c["conn_id"] for c in ev["handshakes"]}
    for d, _ in ps:
        if d["conn_id"] not in have:
            add_connection(ev, d["conn_id"], d["server_role"])
            have.add(d["conn_id"])
    return ev


def add_connection(ev, cid, role):
    hs, cl = make_fixtures.connection(cid, role)
    ev["handshakes"] += hs
    ev["closures"] += cl


def copy_pair(p, **fields):
    """A copy of an exchange on a fresh connection, with fields changed on both records."""
    d, r = copy.deepcopy(p)
    cid = fresh_conn()
    d["conn_id"] = cid
    if r is not None:
        r["conn_id"] = cid
    for k, v in fields.items():
        for rec in (d, r):
            if rec is None:
                continue
            if v is None:
                rec.pop(k, None)
            elif k not in ("status", "problem") or rec is r or d["outcome"] == "received":
                rec[k] = v
    return [d, r]


def both(ev, seq, **fields):
    """Change request or reply fields on both records of the exchange with this client seq."""
    for p in pairs(ev):
        if p[0]["seq"] == seq:
            d, r = p
            for k, v in fields.items():
                for rec in (d, r):
                    if rec is None:
                        continue
                    if v is None:
                        rec.pop(k, None)
                    elif k not in ("status", "problem") or rec is r or d["outcome"] == "received":
                        rec[k] = v
            return ev
    raise KeyError(seq)


def lose(ev, seq):
    """The CA (or origin) produced the reply and dropped it under an injection; the client got none."""
    for d, r in pairs(ev):
        if d["seq"] == seq:
            d["outcome"] = "no_response"
            d.pop("status", None)
            d.pop("problem", None)
            r.update(disposition="dropped", injection="response_delivery")
            for c in ev["closures"]:
                if c["conn_id"] == d["conn_id"] and c["observer"] == "server":
                    c["ending"] = "injected_loss"
            inj = {"point": "response_delivery", "operation": r["operation"]}
            if r["server_role"] == "ca" and inj not in ev["acme"]["injections"]:
                ev["acme"]["injections"].append(inj)
            return ev
    raise KeyError(seq)


def exchange(op, method, route, status, pag, resource, role="ca", problem=None):
    cid = fresh_conn()
    d = {"seq": 0, "conn_id": cid, "server_role": role, "operation": op, "method": method, "route": route,
         "resource": dict(resource), "version": "HTTP/1.1", "outcome": "received", "status": status}
    if pag is not None:
        d["post_as_get"] = pag
    r = dict(d, disposition="sent")
    del r["outcome"]
    if problem:
        d["problem"] = r["problem"] = problem
    return [d, r]


def seq_of(ev, operation, after=0):
    return next(d["seq"] for d in sorted(ev["http_deliveries"], key=lambda d: d["seq"])
                if d["operation"] == operation and d["seq"] > after)


class Fixtures(unittest.TestCase):
    def test_fixtures_have_the_right_shape_and_never_integrate(self):
        for case in cases.CASES:
            r = run.run_fixture(case)
            self.assertTrue(r.trace_ok, (case, r.error, r.trace and r.trace.failures))
            self.assertFalse(r.integration_ok, case)
            self.assertEqual(set(r.crossed.values()), {"fixture"})

    def test_a_fixture_that_claims_checked_items_is_still_a_fixture(self):
        ev = load("success")
        for b in ev["boundaries"]:
            b["crossed_by"] = "checked"
        path = os.path.join(tempfile.mkdtemp(), "success.json")
        with open(path, "w") as f:
            json.dump(ev, f)
        saved = run.FIXTURES
        run.FIXTURES = os.path.dirname(path)
        try:
            r = run.run_fixture("success")
        finally:
            run.FIXTURES = saved
        self.assertTrue(r.trace_ok)
        self.assertFalse(r.integration_ok)
        self.assertEqual(set(r.crossed.values()), {"fixture"})
        self.assertTrue(any("ignored" in p for p in r.integration_problems))

    def test_the_fixtures_are_what_the_generator_writes(self):
        for case, make in (("success", make_fixtures.success), ("deny", make_fixtures.deny),
                           ("lost_reply", make_fixtures.lost_reply)):
            self.assertEqual(load(case), json.loads(json.dumps(make())), case)

    def test_evidence_claiming_another_provider_fails(self):
        r = evaluate("deny", commandize(load("deny")))
        self.assertEqual(r.trace.failures, ["evidence_provider_is_not_the_runs"])


class Schema(unittest.TestCase):
    def invalid(self, ev, fragment="", version=None):
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_bytes(json.dumps(ev).encode(), version=version)
        self.assertIn(fragment, str(cm.exception))
        return str(cm.exception)

    def test_unknown_key_refused(self):
        ev = load("success")
        ev["handshakes"][0]["session_ticket"] = "x"
        self.invalid(ev, "unexpected key")

    def test_key_naming_a_secret_refused(self):
        for key in ("seed", "transcript_hash", "cv_random", "psk_identity", "master_secret", "shared_key"):
            with self.subTest(key=key):
                ev = load("success")
                ev["run"]["fixture"][key] = True
                self.invalid(ev, "excluded material")

    def test_diagnostics_do_not_echo_rejected_values(self):
        ev = load("success")
        secret = "f" * 64
        ev["run"]["run_id"] = secret
        message = self.invalid(ev)
        self.assertNotIn(secret, message)

    def test_boolean_is_not_an_integer(self):
        ev = load("success")
        ev["http_deliveries"][0]["status"] = True
        self.invalid(ev)

    def test_duplicate_keys_refused(self):
        raw = json.dumps(load("deny")).replace('"schema_version": 3', '"schema_version": 3, "schema_version": 3', 1)
        with self.assertRaises(validate.Invalid):
            validate.validate_bytes(raw.encode())

    def test_each_version_path_refuses_the_other(self):
        with open(os.path.join(ROOT, "fixtures", "v1-success.json"), "rb") as f:
            v1 = f.read()
        self.assertEqual(validate.validate_bytes(v1)["schema_version"], 1)          # dispatch reads v1
        self.assertEqual(validate.validate_bytes(v1, version=1)["schema_version"], 1)
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_bytes(v1, version=3)
        self.assertIn("v3 path refuses schema v1", str(cm.exception))
        v3 = json.dumps(load("success")).encode()
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_bytes(v3, version=1)
        self.assertIn("v1 path refuses schema v3", str(cm.exception))
        # Each schema refuses the other's documents on its own, too.
        with self.assertRaises(validate.Invalid):
            validate.check(json.loads(v3), validate.load_schema(1))
        with self.assertRaises(validate.Invalid):
            validate.check(json.loads(v1), validate.load_schema(3))
        for bad in (0, 4, "3", True, None):
            with self.subTest(schema_version=bad):
                ev = load("success")
                ev["schema_version"] = bad
                self.invalid(ev, "not a known schema version")

    def test_retired_v2_is_refused_on_every_path(self):
        # CR-10: v2 (CR-9's evidence) is retired; its archive was validated at rattle-cat 080745a.
        ev = load("success")
        ev["schema_version"] = 2
        for version in (None, 1, 3):
            with self.subTest(version=version):
                with self.assertRaises(validate.Invalid) as cm:
                    validate.validate_bytes(json.dumps(ev).encode(), version=version)
                self.assertIn("schema v2 is retired", str(cm.exception))
                self.assertIn("080745a", str(cm.exception))
        self.assertNotIn(2, validate.SCHEMA_PATHS)

    def test_the_launcher_and_the_cases_refuse_v1_evidence(self):
        with open(os.path.join(ROOT, "fixtures", "v1-success.json"), "rb") as f:
            raw = f.read()
        r = run.Run("success", "fixture")
        run.evaluate(r, raw)
        self.assertIn("v3 path refuses schema v1", r.error)
        self.assertFalse(r.trace_ok)

    def test_validator_command(self):
        cmd = [sys.executable, "-I", os.path.join(ROOT, "evidence", "validate.py")]
        v1, v3 = (os.path.join(ROOT, "fixtures", n) for n in ("v1-success.json", "success.json"))
        self.assertEqual(subprocess.run(cmd + [v1, v3], capture_output=True).returncode, 0)
        self.assertEqual(subprocess.run(cmd + ["--v3", v3], capture_output=True).returncode, 0)
        self.assertEqual(subprocess.run(cmd + ["--v3", v1], capture_output=True).returncode, 1)
        self.assertEqual(subprocess.run(cmd + ["--v1", v3], capture_output=True).returncode, 1)
        retired = subprocess.run(cmd + ["--v2", v3], capture_output=True)
        self.assertEqual(retired.returncode, 2)
        self.assertIn(b"retired", retired.stderr)

    def test_deviation_registry(self):
        ev = load("success")
        self.assertEqual(len(ev["run"]["profile"]["deviations"]), 27)
        self.assertIn("D-J1", ev["run"]["profile"]["deviations"])
        for bad in (["tls-no-hrr"], ["D-T10"], ["D-A7"], ["D-P2"], ["D-J2"]):
            with self.subTest(bad=bad):
                ev = load("success")
                ev["run"]["profile"]["deviations"] = ev["run"]["profile"]["deviations"][:-1] + bad
                self.invalid(ev)
        ev = load("success")
        ev["run"]["profile"]["deviations"].append("D-T1")
        self.invalid(ev, "not unique")
        schema = validate.load_schema(3)
        self.assertEqual(schema["properties"]["run"]["properties"]["profile"]["properties"]["deviations"]["maxItems"], 32)

    def test_alert_enumeration(self):
        alerts = validate.load_schema(3)["properties"]["failures"]["items"]["properties"]["alert"]["enum"]
        self.assertEqual(len(alerts), 19)
        self.assertIn("no_alert_sent", alerts)
        self.assertIn("unsupported_extension", alerts)
        for bad in ("general_error", "close_notify", "user_canceled"):
            with self.subTest(alert=bad):
                ev = load("deny")
                ev["failures"] = [{"conn_id": "c49999", "server_role": "ca", "observer": "client", "source": "fixture",
                                   "tuple": make_fixtures.tuple_of("c49999", "ca"), "decided_by": "client", "category": "certificate", "alert": bad,
                                   "after_handshake": False}]
                self.invalid(ev, "allowed values")

    def test_handshake_facts_carry_no_failure_and_failures_no_handshake_facts(self):
        ev = load("success")
        ev["handshakes"][0]["alert"] = "decode_error"
        self.invalid(ev, "unexpected key")
        ev = load("deny")
        ev["failures"] = [{"conn_id": "c49999", "server_role": "ca", "observer": "client", "source": "fixture",
                           "tuple": make_fixtures.tuple_of("c49999", "ca"),
                           "decided_by": "client", "category": "certificate", "alert": "unknown_ca",
                           "after_handshake": False, "cipher_suite": "0x1302"}]
        self.invalid(ev, "unexpected key")

    def test_hypothesis_registry_and_claim_ids(self):
        ev = load("success")
        ev["claims"][0]["hypotheses"] = ["H-WRAP-SIGN", "H-TAKEONCE", "A-TRANS-PROGRESS", "C-EUF-CMA-MLDSA87",
                                         "R-TLS-HIST", "R-APP"]
        validate.validate_bytes(json.dumps(ev).encode(), version=3)
        # Implications are claim ids, never hypotheses (Astra F-R2 S2): I-R, I-8 and I-9 included.
        for bad in (["H-WRAP-ANY"], ["A-NONE"], ["I-1"], ["I-R"], ["I-8"], ["I-9"], ["T5"]):
            with self.subTest(hypotheses=bad):
                ev["claims"][0]["hypotheses"] = bad
                self.invalid(ev)
        ev = load("success")
        ev["claims"][0]["id"] = "I-10"
        self.invalid(ev)

    def test_record_limits_and_the_evidence_cap(self):
        # PROFILE.md "Size limits": 256 transitions and 256 HTTP records retained; evidence 1 MiB.
        for path in (("acme", "transitions"), ("http_deliveries",), ("http_responses",)):
            with self.subTest(path=path):
                ev = load("success")
                parent = ev
                for k in path[:-1]:
                    parent = parent[k]
                records = parent[path[-1]]
                parent[path[-1]] = (records * (256 // len(records) + 1))[:256]
                validate.validate_bytes(json.dumps(ev).encode(), version=3)          # 256: in bounds
                parent[path[-1]].append(records[0])
                self.invalid(ev, "more than 256 items")
        raw = json.dumps(load("success")).encode()
        padded = raw[:-1] + b" " * ((1 << 20) - len(raw) + 1) + b"}"
        self.assertEqual(len(padded), (1 << 20) + 1)
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_bytes(padded, version=3)
        self.assertIn("larger than", str(cm.exception))
        validate.validate_bytes(padded[:-2] + b"}", version=3)                        # exactly 1 MiB

    def test_csr_error_kinds(self):
        # A's own binding failure (CSR DER differs from the authenticated payload; PLAN.md §R).
        for kind in ("malformed", "unsupported_profile", "name_mismatch", "key_prohibited", "bad_signature",
                     "der_mismatch"):
            with self.subTest(kind=kind):
                ev = load("deny")
                ev["acme"]["orders"][0]["csr_error"] = kind
                validate.validate_bytes(json.dumps(ev).encode(), version=3)
        ev = load("deny")
        ev["acme"]["orders"][0]["csr_error"] = "log_full"
        self.invalid(ev, "allowed values")

    def test_resource_reference_kinds(self):
        for ref in ({"kind": "order", "id": "z1"}, {"kind": "cert", "id": "o1"}, {"kind": "none", "id": "o1"},
                    {"kind": "order"}, {"kind": "reservation", "id": "r1"}):
            with self.subTest(ref=ref):
                ev = load("success")
                ev["http_deliveries"][3]["resource"] = ref
                self.invalid(ev)


class AstraCounterexamples(unittest.TestCase):
    """The seven traces from Astra's W0 review (verdict.md §10). Each must now be refused."""

    def refused(self, case, ev):
        try:
            validate.validate_bytes(json.dumps(ev).encode())
        except validate.Invalid:
            return
        r = evaluate(case, ev)
        self.assertFalse(r.trace_ok, f"{case} counterexample passed")

    def test_1_success_with_empty_http_and_transitions_and_failed_outcome(self):
        ev = load("success")
        ev["http_deliveries"], ev["http_responses"], ev["acme"]["transitions"] = [], [], []
        ev["outcome"]["result"] = "fail"
        self.refused("success", ev)

    def test_2_success_without_ca_credentials_and_with_another_spki(self):
        ev = load("success")
        ev["credentials"] = [c for c in ev["credentials"] if c["role"] == "enrolled_leaf"]
        ev["credentials"][0]["spki_sha256"] = OTHER
        self.refused("success", ev)

    def test_3_deny_with_an_origin_connection(self):
        ev = load("deny")
        add_connection(ev, "c49999", "origin")
        self.refused("deny", ev)

    def test_4_lost_reply_without_connections_or_credentials(self):
        ev = load("lost_reply")
        ev["handshakes"], ev["closures"], ev["credentials"] = [], [], []
        self.refused("lost_reply", ev)

    def test_5_lost_reply_with_get_recovery_out_of_order_and_no_fresh_nonce(self):
        ev = load("lost_reply")
        ps = pairs(ev)
        nonce, order, cert = ps[8:]
        for p in (cert, order):
            for rec in p:
                rec["method"] = "GET"
                rec.pop("post_as_get", None)
        self.refused("lost_reply", put(ev, ps[:8] + [cert, order]))

    def test_6_success_with_empty_revisions_pins_deviations_and_claims(self):
        ev = load("success")
        ev["run"]["revisions"], ev["run"]["pins"], ev["claims"] = [], [], []
        ev["run"]["profile"]["deviations"] = []
        self.refused("success", ev)

    def test_7_success_with_a_256_bit_value_in_a_claim_count(self):
        ev = load("success")
        ev["claims"][0]["tests"] = 2 ** 256
        self.refused("success", ev)


class CaseChecks(unittest.TestCase):
    def failures(self, case, ev):
        r = evaluate(case, ev)
        self.assertIsNone(r.error, r.error)
        return " ".join(r.trace.failures)

    def test_deny_with_a_signing_action_fails(self):
        ev = load("deny")
        ev["acme"]["orders"][0].update(sign_effects_emitted=1, sign_actions=1)
        self.assertIn("h8_deny_not_zero", self.failures("deny", ev))

    def test_success_with_two_signings_fails(self):
        ev = load("success")
        ev["acme"]["orders"][0].update(sign_effects_emitted=2, sign_actions=2)
        self.assertIn("h1_counters", self.failures("success", ev))

    def test_success_with_more_signatures_than_successes_fails(self):
        ev = load("success")
        ev["acme"]["orders"][0]["sign_successes"] = 0
        self.assertIn("h1_counters", self.failures("success", ev))

    def test_origin_serving_another_certificate_fails(self):
        ev = load("success")
        ev["fingerprint_observations"][2]["der_sha256"] = OTHER
        self.assertIn("certificate_differs_between_observations", self.failures("success", ev))

    def test_duplicate_observation_point_fails(self):
        ev = load("success")
        ev["fingerprint_observations"].append(dict(ev["fingerprint_observations"][0]))
        self.assertIn("observation_points_wrong", self.failures("success", ev))

    def test_failed_health_connection_fails(self):
        # v1 set the connection's outcome to failed; v2 and v3 record the failure apart from the facts.
        ev = load("success")
        cid = ev["health"]["conn_id"]
        ev["handshakes"] = [c for c in ev["handshakes"] if c["conn_id"] != cid]
        ev["closures"] = [c for c in ev["closures"] if c["conn_id"] != cid]
        for obs in ("client", "server"):
            ev["failures"].append({"conn_id": cid, "server_role": "origin", "observer": obs, "source": "fixture",
                                   "tuple": make_fixtures.tuple_of(cid, "origin"),
                                   "decided_by": "client",
                                   "category": "certificate" if obs == "client" else "unknown",
                                   "alert": "bad_certificate", "after_handshake": False})
        ev["failures"][0]["validation_error"] = "wrong_name"
        found = self.failures("success", ev)
        self.assertIn("health", found)
        self.assertIn("http_exchange_not_on_authenticated_connection", found)

    def test_classical_group_fails(self):
        ev = load("success")
        ev["handshakes"][3]["group"] = "0x001d"
        self.assertIn("connection_outside_profile", self.failures("success", ev))

    def test_lost_reply_with_a_refused_second_finalize_from_the_client_fails(self):
        ev = load("lost_reply")
        ps = pairs(ev) + [exchange("finalize", "POST", "/acme/order/{id}/finalize", 403, False,
                                   {"kind": "order", "id": "o1"}, problem="orderNotReady")]
        self.assertIn("exactly_one_finalize_post_and_it_was_lost", self.failures("lost_reply", put(ev, ps)))

    def test_transition_that_skips_a_state_fails(self):
        ev = load("success")
        ev["acme"]["transitions"] = [t for t in ev["acme"]["transitions"] if not (t["id"] == "o1" and t["to"] == "ready")]
        self.assertIn("transition_does_not_chain", self.failures("success", ev))

    def test_bootstrap_and_enrolled_serial_collision_fails(self):
        ev = load("success")
        for c in ev["credentials"]:
            if c["role"] == "enrolled_leaf":
                c["serial_hex"] = "01"
        self.assertIn("h2_serial_reused", self.failures("success", ev))


class AstraReReviewExamples(unittest.TestCase):
    """The W0-R2 §3 B6 traces, each of which passed revision 2's checks. Each must now be refused."""

    def refused(self, case, ev, code=None):
        r = evaluate(case, ev)
        self.assertIsNone(r.error, r.error)
        self.assertFalse(r.trace.ok, f"{case}: accepted")
        if code:
            self.assertIn(code, " ".join(r.trace.failures))

    def test_success_with_undelivered_download_or_health(self):
        for op in ("get_cert", "health"):
            with self.subTest(operation=op):
                ev = load("success")
                self.refused("success", lose(ev, seq_of(ev, op)))

    def test_success_without_non_order_transitions(self):
        ev = load("success")
        ev["acme"]["transitions"] = [t for t in ev["acme"]["transitions"] if t["resource"] == "order"]
        self.refused("success", ev, "missing_lifecycle_transition")

    def test_success_with_another_anchor(self):
        ev = load("success")
        for c in ev["handshakes"]:
            if "peer" in c:
                c["peer"]["anchor_spki_sha256"] = OTHER
        self.refused("success", ev, "client_anchor_is_not_the_run_root")

    def test_success_with_root_and_intermediate_sharing_a_serial(self):
        ev = load("success")
        for c in ev["credentials"]:
            if c["role"] in ("root", "intermediate"):
                c["serial_hex"] = "01"
        self.refused("success", ev, "h2_serial_reused")

    def test_lost_reply_with_post_or_undelivered_fresh_nonce(self):
        ev = load("lost_reply")
        self.refused("lost_reply", both(ev, 9, method="POST"), "recovery_not_fresh_nonce_then_poll_then_download")
        ev = load("lost_reply")
        self.refused("lost_reply", lose(ev, 9), "recovery_not_fresh_nonce_then_poll_then_download")

    def test_lost_reply_with_get_finalize_or_denied_valid_order(self):
        ev = load("lost_reply")
        self.refused("lost_reply", both(ev, 8, method="GET"))
        ev = load("lost_reply")
        ev["acme"]["orders"][0]["policy"] = "deny"
        self.refused("lost_reply", ev)

    def test_acme_order_for_the_reserved_bootstrap_name(self):
        ev = load("success")
        o2 = dict(ev["acme"]["orders"][0], id="o2", identifiers=["cat.test"], final_status="pending", policy="none",
                  sign_effects_emitted=0, sign_actions=0, sign_successes=0, signatures=0, commits=0)
        for k in ("cert_der_sha256", "cert_id", "reservation_id"):
            o2.pop(k)
        ev["acme"]["orders"].append(o2)
        ev["acme"]["transitions"].append({"seq": 99, "resource": "order", "id": "o2", "from": "none",
                                          "to": "pending", "cause": "new_order"})
        self.refused("success", ev, "h12_acme_order_for_reserved_name")


PREMISES = sorted(cases.THEOREM_PREMISES)
FAKE_DRIVER = textwrap.dedent('''\
    #!/usr/bin/python3 -I
    # A stand-in driver that follows the launcher protocol and replays a fixture. Not a proved build.
    import json, os, sys, time
    a = dict(zip(sys.argv[1::2], sys.argv[2::2]))
    role, d, token, case = ROLE, a["--run-dir"], a["--token"], a["--case"]
    ev = json.load(open(os.path.join(FIXTURES, case + ".json")))
    items = [b["item"] for b in ev["boundaries"] if b["item"].startswith(role + ":")]
    frag = {"role": role, "token": TOKEN_OVERRIDE or token, "items": items, "fixture": {"entropy": False, "clock": False}}
    for k in ("handshakes", "failures", "closures"):
        for c in ev[k]:
            c["source"] = "handshake"
    ev["claims"] = json.load(open(MATRIX))["claims"]
    used = {h["conn_id"] for h in ev["http_deliveries"]}       # no launcher s_client reaches a stand-in
    for k in ("handshakes", "failures", "closures"):
        ev[k] = [c for c in ev[k] if c["conn_id"] in used]
    def observed_by(c):
        return ("ca" if c["server_role"] == "ca" else "enroll") if c["observer"] == "server" else "enroll"
    for k in ("handshakes", "failures", "closures"):
        frag[k] = [c for c in ev[k] if observed_by(c) == role]
    frag["http_responses"] = [r for r in ev["http_responses"] if (r["server_role"] == "ca") == (role == "ca")]
    if role == "ca":
        open(os.path.join(d, "root.der"), "wb").write(b"not a certificate")
        json.dump({"port": 1}, open(os.path.join(d, "ca.ready"), "w"))
        while not os.path.exists(os.path.join(d, "stop")):
            time.sleep(0.05)
        frag.update(credentials=ev["credentials"], acme=ev["acme"], claims=ev["claims"],
                    fingerprint_observations=[o for o in ev["fingerprint_observations"] if o["where"] == "ca_commit"])
    else:
        if case == "success":
            json.dump({"port": 2}, open(os.path.join(d, "origin.ready"), "w"))
            while not os.path.exists(os.path.join(d, "external.done")):
                time.sleep(0.05)
        frag.update(http_deliveries=ev["http_deliveries"], enrollment=ev["enrollment"], health=ev["health"],
                    outcome=ev["outcome"],
                    fingerprint_observations=[o for o in ev["fingerprint_observations"] if o["where"] != "ca_commit"])
    EXTRA
    json.dump(frag, open(os.path.join(d, role + ".observations.json"), "w"))
    sys.exit(EXIT)
''')


def driver_text(role, script=None, token_override="", exit_code=0, extra="pass"):
    return ((script or FAKE_DRIVER).replace("ROLE", repr(role)).replace("FIXTURES", repr(os.path.join(ROOT, "fixtures")))
            .replace("TOKEN_OVERRIDE", repr(token_override)).replace("EXIT", str(exit_code))
            .replace("MATRIX", repr(os.path.join(ROOT, "acceptance", "claims-matrix.json"))).replace("EXTRA", extra))


def stand_in_run(case, cfg):
    """The test-only path (run._launch): stand-in drivers, none attested, so nothing they report
    counts as checked. The command line has no way to reach it without the pre-launch checks."""
    r = run.Run(case, "command")
    drivers = {role: manifest.verdict_path(cfg, role) for role in ("ca", "enroll")}
    return run._launch(r, case, cfg, drivers, attested=set(), slice_=SLICE, keep=False)


class Launcher(unittest.TestCase):
    """Stand-in drivers outside any build. Without a manifest the launcher refuses them before
    launch; the merge and trace tests drive them through the test-only path, and they never
    integrate."""

    def config(self, token_override="", exit_code=0, extra=None):
        d = tempfile.mkdtemp()
        module = os.path.join(d, "MODULE.bazel")
        with open(module, "w") as f:
            f.write('git_override(\n    module_name = "rattle_mldsa",\n'
                    '    commit = "f36032f396461e2c6e6f765230f46ea36685694d",\n)\n')
        cfg = {"repos": ["rattle-cat"], "external_checks": False, "timeout_s": 60, "module_bazel": module,
               "manifest": os.path.join(d, "no-manifest.json")}     # never the real build's manifest
        for role in ("ca", "enroll"):
            path = os.path.join(d, f"{role}.verdict")
            with open(path, "w") as f:
                f.write(driver_text(role, token_override=token_override, exit_code=exit_code,
                                    extra=(extra or {}).get(role, "pass")))
            os.chmod(path, stat.S_IRWXU)
            cfg[role] = {"verdict": path}
        return cfg

    def setUp(self):
        os.environ["RATTLE_SLICE"] = SLICE

    def tearDown(self):
        os.environ.pop("RATTLE_SLICE", None)

    def test_without_a_manifest_nothing_is_launched(self):
        marker = os.path.join(tempfile.mkdtemp(), "executed")
        cfg = self.config(extra={"ca": f"open({marker!r}, 'w').close()", "enroll": f"open({marker!r}, 'w').close()"})
        for case in cases.CASES:
            r = run.run_command(case, cfg, keep=False)
            self.assertTrue(r.error.startswith("refused before launch"), r.error)
            self.assertIn("manifest_missing", r.error)
            self.assertEqual(set(r.crossed.values()), {"not_crossed"})
            self.assertFalse(os.path.exists(marker))
        r = stand_in_run("deny", cfg)          # control: the marker does show an execution
        self.assertIsNone(r.error, r.error)
        self.assertTrue(os.path.exists(marker))

    def test_unproved_drivers_never_integrate_even_when_the_trace_passes(self):
        for case in cases.CASES:
            r = stand_in_run(case, self.config())
            self.assertTrue(r.trace_ok, (case, r.error, r.trace and r.trace.failures))
            self.assertFalse(r.integration_ok)
            self.assertIn("unattested", set(r.crossed.values()))
            self.assertNotIn("checked", set(r.crossed.values()))
            self.assertTrue(any("external_check_missing" in p for p in r.integration_problems))

    def test_there_is_no_trial_mode(self):
        # Astra F-R2 S3: phase 1 has no public way to run unattested drivers.
        cmd = [sys.executable, "-I", os.path.join(ROOT, "acceptance", "run.py")]
        r = subprocess.run(cmd + ["--provider", "command", "--trial"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("unrecognized arguments", r.stderr)
        self.assertNotIn("trial", run.run_command.__code__.co_varnames)

    def test_outside_slice_lock_nothing_is_launched(self):
        os.environ.pop("RATTLE_SLICE", None)
        marker = os.path.join(tempfile.mkdtemp(), "executed")
        cfg = self.config(extra={"ca": f"open({marker!r}, 'w').close()"})
        r = run.run_command("deny", cfg, keep=False)
        self.assertIn("not_run_under_slice_lock", r.integration_problems)
        self.assertTrue(r.error.startswith("refused before launch"), r.error)
        self.assertFalse(os.path.exists(marker))

    def test_observations_from_another_run_are_ignored(self):
        r = stand_in_run("deny", self.config(token_override="0" * 32))
        self.assertFalse(r.integration_ok)
        self.assertTrue(any("not_from_this_run" in p for p in r.integration_problems))
        self.assertEqual(set(r.crossed.values()), {"not_crossed"})

    def test_a_failing_driver_blocks_integration(self):
        r = stand_in_run("deny", self.config(exit_code=1))
        self.assertTrue(any("driver_exit_status" in p for p in r.integration_problems))
        self.assertFalse(r.integration_ok)

    def test_an_aborted_driver_is_quoted_and_never_integrates(self):
        # The `ca` driver aborts (e.g. a trail overflow, CR-9 #14): no fragment, exit 1. The run
        # fails, and the refusal quotes the last line of the driver's log, bounded and printable.
        abort = ("sys.stderr.write('ca: trail overflow: run aborted\\x07 ' + 'x' * 300 + '\\n'); "
                 "sys.stderr.flush(); sys.exit(1)")
        r = stand_in_run("lost_reply", self.config(extra={"ca": abort}))
        self.assertFalse(r.trace_ok)
        self.assertFalse(r.integration_ok)
        self.assertIn("no_ca_observations", r.integration_problems)
        self.assertIn("driver_exit_status ca=1 enroll=0", r.integration_problems)
        quoted = next(p for p in r.integration_problems if p.startswith("ca_log_last_line "))
        self.assertTrue(quoted.startswith("ca_log_last_line ca: trail overflow: run aborted? xxx"), quoted)
        self.assertEqual(len(quoted), len("ca_log_last_line ") + 160)
        self.assertFalse(any(p.startswith("enroll_log_last_line") for p in r.integration_problems))
        d = tempfile.mkdtemp()
        self.assertEqual(run.last_log_line(os.path.join(d, "missing.log")), "(none)")
        with open(os.path.join(d, "empty.log"), "w") as f:
            f.write("\n\n")
        self.assertEqual(run.last_log_line(os.path.join(d, "empty.log")), "(none)")

    def test_missing_driver_is_not_built(self):
        cfg = self.config()
        cfg["ca"]["verdict"] = "/nonexistent/ca.verdict"
        r = run.run_command("success", cfg, keep=False)
        self.assertTrue(r.error.startswith("not built"))

    def test_fragment_ownership(self):
        """B5: each record comes from the process that can observe it; a misattributed record is not
        merged, and the run cannot integrate."""
        moves = [
            ("enroll", "frag['acme'] = ev['acme']", "fragment_ownership enroll acme"),
            ("ca", "frag['http_deliveries'] = ev['http_deliveries']", "fragment_ownership ca http_deliveries"),
            ("ca", "frag['http_responses'] = ev['http_responses']", "fragment_ownership ca http_responses"),
            ("ca", "frag['handshakes'] = ev['handshakes']", "fragment_ownership ca handshakes"),
            ("ca", "frag['closures'] = [c for c in ev['closures'] if c['server_role'] == 'origin']",
             "fragment_ownership ca closures"),
            ("enroll", "frag['credentials'] = ev['credentials']", "fragment_ownership enroll credentials"),
            ("enroll", "frag['fingerprint_observations'] = ev['fingerprint_observations']",
             "fragment_ownership enroll fingerprint_observations"),
            ("ca", "frag['outcome'] = ev['outcome']", "fragment_ownership ca outcome"),
            ("ca", "frag['health'] = ev['health']", "fragment_ownership ca health"),
            ("enroll", "frag['claims'] = ev['claims']", "fragment_ownership enroll claims"),
            ("ca", "frag['http_responses'] = {}", "fragment_invalid ca http_responses"),
        ]
        for role, code, problem in moves:
            with self.subTest(role=role, code=code):
                r = stand_in_run("success", self.config(extra={role: code}))
                self.assertIn(problem, r.integration_problems)
                self.assertFalse(r.integration_ok)
        # The origin's server side comes from enroll: dropping it there loses it for good.
        r = stand_in_run("success", self.config(extra={"enroll": "frag['http_responses'] = []"}))
        self.assertIn("origin_server_side_not_reported", " ".join(r.trace.failures))

    def test_a_ready_file_is_read_only_once_complete(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "ca.ready")
        for text, want in (("", None), ('{"port": ', None), ('{"port": 0}', None), ('{"port": true}', None),
                           ('{"port": 65536}', None), ('{"port": 41000}', 41000)):
            with self.subTest(text=text):
                with open(path, "w") as f:
                    f.write(text)
                self.assertEqual(run.read_port(path), want)
        self.assertIsNone(run.read_port(os.path.join(d, "missing")))

    def test_started_utc_is_taken_before_launch(self):
        # Astra final #16: not at merge. The stand-in takes over a second before it is ready.
        r = stand_in_run("deny", self.config())
        self.assertIsNotNone(r.merged)
        ev = json.loads(r.merged)
        self.assertEqual(ev["run"]["started_utc"], r.started_utc)
        slow = self.config()
        with open(slow["ca"]["verdict"]) as f:
            text = f.read().replace("json.dump({\"port\": 1}", "time.sleep(1.5); json.dump({\"port\": 1}", 1)
        self.assertIn("time.sleep(1.5)", text)
        with open(slow["ca"]["verdict"], "w") as f:
            f.write(text)
        before = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        r = stand_in_run("deny", slow)
        ev = json.loads(r.merged)
        self.assertGreaterEqual(ev["run"]["started_utc"], before)
        self.assertEqual(ev["run"]["started_utc"], r.started_utc)
        self.assertLess(ev["run"]["started_utc"], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    def test_archive_keeps_evidence_manifest_and_build_log(self):
        # Astra final #16: with each gate result, the validated merged evidence, the manifest
        # checked and the completed build log.
        d = tempfile.mkdtemp()
        cfg = self.config()
        cfg.update(workspace=d, manifest="m.json", build_log="build.log")
        with open(os.path.join(d, "m.json"), "w") as f:
            f.write('{"format": "x"}\n')
        with open(os.path.join(d, "build.log"), "w") as f:
            f.write("INFO: Analyzed 2 targets.\nINFO: Build completed successfully, 9 total actions\n")
        self.assertTrue(run.build_log_complete(os.path.join(d, "build.log")))
        for text in ("INFO: Analyzed 2 targets.\n[1 / 9] Compiling\n", ""):
            with open(os.path.join(d, "partial.log"), "w") as f:
                f.write(text)
            self.assertFalse(run.build_log_complete(os.path.join(d, "partial.log")))
        self.assertFalse(run.build_log_complete(os.path.join(d, "missing.log")))
        runs = [stand_in_run(c, self.config()) for c in ("success", "deny")]
        out = run.archive(runs, cfg, [{"case": r.case} for r in runs], root=os.path.join(d, "archive"))
        self.assertEqual(os.path.basename(out), runs[0].started_utc.replace(":", ""))
        names = sorted(os.listdir(out))
        self.assertEqual(names, ["build.log", "cat-build-manifest.json", "deny.evidence.json", "report.json",
                                 "success.evidence.json"])
        for r in runs:
            with open(os.path.join(out, f"{r.case}.evidence.json"), "rb") as f:
                raw = f.read()
            self.assertEqual(raw, r.merged)
            self.assertEqual(validate.validate_bytes(raw, version=3)["run"]["started_utc"], r.started_utc)

    def test_the_gate_needs_the_completed_build_log_and_archives_its_result(self):
        d = tempfile.mkdtemp()
        cfg = self.config()
        cfg.update(workspace=d, build_log="build.log")
        path = os.path.join(d, "command.json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        with mock.patch.object(run, "COMMAND_CONFIG", path), mock.patch.object(run, "ARCHIVE", os.path.join(d, "a")), \
                mock.patch("sys.stdout", new_callable=io.StringIO):
            code = run.main(["run.py", "--provider", "command", "--case", "deny", "--require-integration"])
        self.assertEqual(code, 1)
        (stamp,) = os.listdir(os.path.join(d, "a"))
        with open(os.path.join(d, "a", stamp, "report.json")) as f:
            rows = json.load(f)
        self.assertIn("build_log_missing_or_incomplete", rows[0]["integration_problems"])
        self.assertEqual(rows[0]["started_utc"].replace(":", ""), stamp)

    def test_fragments_are_closed_bounded_and_without_duplicates(self):
        """Astra F-R2 S2: each record is checked against its schema-v3 definition and its
        category's bound before merging; a duplicate is refused; a fragment is at most 1 MiB."""
        plants = [
            ("ca", "frag['acme']['orders'][0]['note'] = 'x'", "fragment_invalid ca acme"),
            ("ca", "frag['handshakes'][0]['session_ticket'] = 'x'", "fragment_invalid ca handshakes"),
            ("enroll", "frag['http_deliveries'][0]['seq'] = True", "fragment_invalid enroll http_deliveries"),
            ("enroll", "frag['http_deliveries'] = frag['http_deliveries'] * 40", "fragment_invalid enroll http_deliveries"),
            ("enroll", "frag['http_deliveries'].append(dict(frag['http_deliveries'][0]))",
             "fragment_duplicate enroll http_deliveries"),
            ("ca", "frag['credentials'].append(dict(frag['credentials'][0]))", "fragment_duplicate ca credentials"),
            ("ca", "frag['items'] = frag['items'] + ['ca:unknown']", "fragment_invalid ca items"),
            ("ca", "frag['items'] = frag['items'] + frag['items'][:1]", "fragment_invalid ca items"),
            ("enroll", "frag['fixture'] = {'entropy': 0}", "fragment_invalid enroll fixture"),
            ("enroll", "frag['outcome'] = {'case': 'success'}", "fragment_invalid enroll outcome"),
            ("ca", "frag['claims'][0]['hypotheses'] = ['I-R']", "fragment_invalid ca claims"),
            ("enroll", "frag['pad'] = 'x'", "enroll_observations_malformed_or_not_from_this_run"),
            ("enroll", "frag['enrollment'] = dict(frag['enrollment'], pad='x' * (1 << 20))", "enroll_observations_over_1_MiB"),
        ]
        for role, code, problem in plants:
            with self.subTest(role=role, code=code):
                r = stand_in_run("success", self.config(extra={role: code}))
                self.assertIn(problem, r.integration_problems)
                self.assertFalse(r.integration_ok)


def git(path, *args):
    subprocess.run(["git", "-C", path, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


def write(path, text, mode="w"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode) as f:
        f.write(text)


def commit_all(path):
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "x")


STAND_IN_MODULE = """\
module(name = "rattle_cat")

bazel_dep(name = "rattle")
local_path_override(
    module_name = "rattle",
    path = "../rattle/rattle",
)

bazel_dep(name = "rattle_sib")
git_override(
    module_name = "rattle_sib",
    commit = "2222222222222222222222222222222222222222",
    remote = "https://example.invalid/rattle-sib.git",
)

bazel_dep(name = "rattle_http_shared")
git_override(
    module_name = "rattle_http_shared",
    commit = "PROFILE_COMMIT",
    remote = "https://example.invalid/rattle-http.git",
    strip_prefix = "shared",
)

bazel_dep(name = "rattle_mldsa")
git_override(
    module_name = "rattle_mldsa",
    commit = "f36032f396461e2c6e6f765230f46ea36685694d",
    remote = "https://example.invalid/rattle-mldsa.git",
)

bazel_dep(name = "rules_rust", version = "0.74.0")
"""

STAND_IN_APP_BUILD = """\
load("@rattle//bazel:rules.bzl", "rattle_binary")

# A comment that says proved = False, axioms = ["x"] or cc_deps = [] does not count.
rattle_binary(
    name = "ca",
    deps = [
        "//app/lib",
        "@rattle_sib//lib:sib",
        "@rattle//library/std",
    ],
)

rattle_binary(
    name = "enroll",
    deps = ["//app/lib:lib", "@rattle//library/std"],
)
"""

STAND_IN_LIB_BUILD = """\
load("@rattle//bazel:rules.bzl", "rattle_library")

rattle_library(
    name = "{name}",
    deps = ["@rattle//library/std"],
)
"""


class BuildManifest(unittest.TestCase):
    """B4. A stand-in workspace whose layout is the real one after publication: the dependencies
    pinned by git_override and fetched under the output base's `external/`, `bazel-bin` a link into
    the output tree, a Rattle checkout with its compiler, and a rattle-http checkout at the profile's
    pin. Its drivers are stand-ins, so even a fully attested run must never integrate."""

    def setUp(self):
        os.environ["RATTLE_SLICE"] = SLICE
        self.tmp = tempfile.mkdtemp(prefix="cat-manifest-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        code = self.code = os.path.join(self.tmp, "code")
        self.ws = os.path.join(code, "rattle-cat")
        external = os.path.join(self.tmp, "output-base", "external")
        self.sib = os.path.join(external, "rattle_sib+")             # its fetched source
        self.rattle = os.path.join(code, "rattle")
        self.out = os.path.join(self.tmp, "output-base", "execroot", "_main", "bazel-out", "k8-fastbuild", "bin")
        # The launcher reads the profile's revision from the code root's rattle-http (CR-10), at
        # exactly the commit MODULE.bazel pins for rattle_http_shared.
        self.http = os.path.join(code, "rattle-http")
        write(os.path.join(self.http, "docs", "PROFILE.md"),
              "# Phase-1 profile\n\nFrozen by Wave 0, 20 December 2026, **revision 6** (stand-in).\n")
        git(self.http, "init", "-q")
        commit_all(self.http)
        self.http_head = subprocess.run(["git", "-C", self.http, "rev-parse", "HEAD"], capture_output=True,
                                        text=True, check=True).stdout.strip()
        self.module_text = STAND_IN_MODULE.replace("PROFILE_COMMIT", self.http_head)
        write(os.path.join(self.ws, "MODULE.bazel"), self.module_text)
        write(os.path.join(external, "rattle_http_shared+", "README.md"), "stand-in fetched source\n")
        write(os.path.join(external, "rattle_mldsa+", "README.md"), "stand-in fetched source\n")
        write(os.path.join(self.ws, "app", "BUILD.bazel"), STAND_IN_APP_BUILD)
        write(os.path.join(self.ws, "app", "lib", "BUILD.bazel"), STAND_IN_LIB_BUILD.format(name="lib"))
        # As rattle-cat's own .gitignore: the generator imports tests/confinement.py, which leaves
        # a bytecode cache in the workspace it then attests.
        write(os.path.join(self.ws, ".gitignore"), "/bazel-*\n__pycache__/\n*.pyc\n")
        write(os.path.join(self.sib, "lib", "BUILD.bazel"), STAND_IN_LIB_BUILD.format(name="sib"))
        write(os.path.join(self.rattle, "rattle", "build", "rattle"), "a stand-in compiler\n")
        write(os.path.join(self.rattle, ".gitignore"), "/rattle/build/\n")
        write(os.path.join(self.rattle, "README"), "stand-in toolchain checkout\n")
        for repo in (self.ws, self.rattle):
            git(repo, "init", "-q")
            commit_all(repo)
        os.makedirs(self.out)
        os.symlink(self.out, os.path.join(self.ws, "bazel-bin"))
        for role in ("ca", "enroll"):
            self.build(role, FAKE_DRIVER)
        # The stand-in compiler stands for the pinned one; test_the_pin_is_rattles checks the real pin.
        compiler = manifest.sha256_file(os.path.join(self.rattle, "rattle", "build", "rattle"))
        patch = mock.patch.object(manifest, "REQUIRED_COMPILER_SHA256", compiler)
        patch.start()
        self.addCleanup(patch.stop)

    def tearDown(self):
        os.environ.pop("RATTLE_SLICE", None)

    def build(self, role, script):
        """What Bazel leaves for a proved binary: NAME.verdict, and NAME, its published copy."""
        text = driver_text(role, script)
        for path in (os.path.join(self.out, "app", role + ".verdict"), os.path.join(self.out, "app", role)):
            if os.path.exists(path):
                os.chmod(path, stat.S_IRWXU)
            write(path, text)
            os.chmod(path, stat.S_IRUSR | stat.S_IXUSR)

    def config(self):
        return {"workspace": self.ws, "code_root": self.code, "repos": ["rattle-cat"], "scanned_modules": ["rattle_sib"],
                "module_bazel": "rattle-cat/MODULE.bazel", "external_checks": False, "timeout_s": 60,
                "ca": {"verdict": "bazel-bin/app/ca.verdict", "target": "//app:ca"},
                "enroll": {"verdict": "bazel-bin/app/enroll.verdict", "target": "//app:enroll"}}

    def problems(self, cfg=None):
        found, by_role = manifest.check(cfg or self.config())
        return found + [p for r in manifest.ROLES for p in by_role[r]]

    def assert_never_checked(self, cfg, case="deny", roles=("ca", "enroll")):
        r = run.run_command(case, cfg, keep=False)
        self.assertFalse(r.integration_ok)
        for item, kind in r.crossed.items():
            if item.split(":", 1)[0] in roles:
                self.assertNotEqual(kind, "checked", item)
        return r

    def test_missing_manifest(self):
        # B4 decision (Astra F-R2 S3): under the command provider a missing manifest refuses before
        # launch, and no child process starts.
        self.assertIn("manifest_missing", self.problems())
        scripts = {role: self.marked(role) for role in ("ca", "enroll")}
        for role, (script, _) in scripts.items():
            self.build(role, script)
        r = self.assert_never_checked(self.config())
        self.assertIn("manifest_missing", r.integration_problems)
        self.assertTrue(r.error.startswith("refused before launch"), r.error)
        self.assertFalse(any(os.path.exists(m) for _, m in scripts.values()))
        r = self.assert_never_checked(self.config(), case="success")
        self.assertTrue(r.error.startswith("refused before launch"), r.error)
        self.assertFalse(any(os.path.exists(m) for _, m in scripts.values()))

    def no_child(self, expect, case="deny"):
        """Run with marker stand-ins: refused before launch with `expect`, and neither started."""
        scripts = {role: self.marked(role) for role in ("ca", "enroll")}
        r = run.run_command(case, self.config(), keep=False)
        self.assertTrue(r.error.startswith("refused before launch"), r.error)
        self.assertIn(expect, r.integration_problems)
        self.assertEqual(set(r.crossed.values()), {"not_crossed"})
        self.assertFalse(any(os.path.exists(m) for _, m in scripts.values()))

    def test_no_child_starts_for_a_malformed_manifest_a_mismatch_or_a_missing_slice(self):
        for role in ("ca", "enroll"):
            self.build(role, self.marked(role)[0])
        path = os.path.join(self.out, "cat-build-manifest.json")
        facts, _ = manifest.write(self.config())
        # Control: with the manifest and the slice the stand-ins do start.
        r = run.run_command("deny", self.config(), keep=False)
        self.assertIsNone(r.error, r.error)
        self.assertTrue(all(os.path.exists(self.marked(role)[1]) for role in ("ca", "enroll")))
        for role in ("ca", "enroll"):
            os.remove(self.marked(role)[1])
        for raw in ("not json", "[]", json.dumps(dict(facts, format="v0"))):
            with self.subTest(manifest=raw[:12]):
                write(path, raw)
                self.no_child("manifest_unreadable")
        write(path, json.dumps(dict(facts, proof=dict(facts["proof"], violations=["x"]))))
        self.no_child("manifest_mismatch proof")
        manifest.write(self.config())
        os.environ.pop("RATTLE_SLICE")
        self.no_child("not_run_under_slice_lock", case="success")
        os.environ["RATTLE_SLICE"] = ""
        self.no_child("not_run_under_slice_lock")

    def test_consistent_manifest_attests_while_stand_ins_still_never_integrate(self):
        manifest.write(self.config())
        self.assertEqual(self.problems(), [])
        with open(os.path.join(self.out, "cat-build-manifest.json")) as f:
            recorded = json.load(f)
        self.assertEqual(recorded["format"], "rattle-cat-build-manifest-v1")
        self.assertEqual([p["package"] for p in recorded["proof"]["packages"]],
                         ["@rattle_sib//lib", "rattle-cat//app", "rattle-cat//app/lib"])
        self.assertEqual(recorded["proof"]["violations"], [])
        self.assertEqual(recorded["proof"]["unscanned_modules"], [])
        for case in cases.CASES:
            r = run.run_command(case, self.config(), keep=False)
            self.assertTrue(r.trace_ok, (case, r.error, r.trace and r.trace.failures))
            self.assertIn("checked", set(r.crossed.values()))
            # CR-10 1(c): an attested adapter item is observed by tested adapter code, never checked.
            for item in cases.ADAPTER_ITEMS & cases.REQUIRED_ITEMS[case]:
                self.assertEqual(r.crossed[item], "tested_adapter", (case, item))
            # CR-13 (a): an attested HTTPS item is a proved observation, crossed by checked code.
            for item in set(cases.HTTPS_PROVED_ITEMS) & cases.REQUIRED_ITEMS[case]:
                self.assertEqual(r.crossed[item], "checked", (case, item))
            self.assertEqual(r.evidence["run"]["profile"]["revision"], 6)
            self.assertFalse(any(p.startswith("manifest_") or "_manifest_" in p or "not_a_bazel_output" in p
                                 for p in r.integration_problems), r.integration_problems)
            self.assertFalse(r.integration_ok)
            self.assertTrue(any("external_check_missing" in p for p in r.integration_problems))

    def test_executable_digest_mismatch(self):
        manifest.write(self.config())
        self.build("ca", FAKE_DRIVER + "# rebuilt after the manifest\n")
        found = self.problems()
        self.assertIn("ca_manifest_digest_mismatch", found)
        self.assertNotIn("enroll_manifest_digest_mismatch", found)
        r = self.assert_never_checked(self.config())
        self.assertTrue(r.error.startswith("refused before launch"), r.error)

    def marked(self, role):
        """A stand-in that leaves a marker the moment it is executed."""
        marker = os.path.join(self.tmp, f"{role}.executed")
        return FAKE_DRIVER.replace("import json, os, sys, time\n",
                                   f"import json, os, sys, time\nopen({marker!r}, 'w').close()\n", 1), marker

    def test_a_driver_the_manifest_does_not_attest_is_never_executed(self):
        scripts = {role: self.marked(role) for role in ("ca", "enroll")}
        for role, (script, _) in scripts.items():
            self.build(role, script)
        markers = [m for _, m in scripts.values()]
        manifest.write(self.config())
        # Control: an attested stand-in does run, so the marker can show an execution.
        r = run.run_command("deny", self.config(), keep=False)
        self.assertIsNone(r.error, r.error)
        self.assertTrue(all(os.path.exists(m) for m in markers))
        for m in markers:
            os.remove(m)
        self.build("ca", scripts["ca"][0] + "# rebuilt after the manifest\n")
        r = run.run_command("deny", self.config(), keep=False)
        self.assertTrue(r.error.startswith("refused before launch"), r.error)
        self.assertIn("ca_manifest_digest_mismatch", r.integration_problems)
        self.assertEqual(set(r.crossed.values()), {"not_crossed"})
        self.assertFalse(any(os.path.exists(m) for m in markers))
        # A manifest that matches a build which cannot be attested (here a dirty workspace) refuses too.
        write(os.path.join(self.ws, "app", "edit.rs"), "// an uncommitted edit\n")
        manifest.write(self.config())
        r = run.run_command("deny", self.config(), keep=False)
        self.assertTrue(r.error.startswith("refused before launch"), r.error)
        self.assertFalse(any(os.path.exists(m) for m in markers))

    def test_published_copy_differing_from_the_verdict(self):
        path = os.path.join(self.out, "app", "ca")
        os.chmod(path, stat.S_IRWXU)
        write(path, "#!/bin/sh\nexit 0\n")
        manifest.write(self.config())
        self.assertIn("ca_published_executable_differs_from_verdict", self.problems())

    def test_dirty_workspace(self):
        manifest.write(self.config())
        write(os.path.join(self.ws, "app", "edit.rs"), "// an uncommitted edit\n")
        found = self.problems()
        self.assertIn("manifest_mismatch revisions", found)
        self.assertIn("manifest_dirty_or_unknown_revisions", found)
        manifest.write(self.config())
        self.assertEqual([p for p in self.problems() if p.startswith("manifest_mismatch")], [])
        self.assertIn("manifest_dirty_or_unknown_revisions", self.problems())
        self.assert_never_checked(self.config())

    def test_new_commit_after_the_build(self):
        manifest.write(self.config())
        write(os.path.join(self.ws, "app", "edit.rs"), "// committed after the build\n")
        commit_all(self.ws)
        self.assertIn("manifest_mismatch revisions", self.problems())

    def test_fetched_source_changed_after_the_build(self):
        # Publication: the manifest binds each pinned dependency's fetched source tree.
        manifest.write(self.config())
        write(os.path.join(self.sib, "lib", "edit.rs"), "// changed in the fetched tree\n")
        self.assertIn("manifest_mismatch module", self.problems())
        manifest.write(self.config())
        self.assertEqual([p for p in self.problems() if p.startswith("manifest_mismatch")], [])
        shutil.rmtree(self.sib)
        manifest.write(self.config())
        found = self.problems()
        self.assertIn("manifest_fetched_source_missing rattle_sib", found)
        self.assertIn("manifest_proof_violation package_missing @rattle_sib//lib", found)
        self.assert_never_checked(self.config())

    def test_pin_differing_from_the_recorded_one(self):
        manifest.write(self.config())
        write(os.path.join(self.ws, "MODULE.bazel"),
              self.module_text.replace("2222222222222222222222222222222222222222", "3" * 40))
        commit_all(self.ws)
        self.assertIn("manifest_mismatch module", self.problems())
        self.assert_never_checked(self.config())

    def test_unpinned_or_local_dependencies_are_refused(self):
        # Only the toolchain may be a local override; every other module is a git_override with a
        # full commit of an https remote; a bazel_dep with neither override nor version is refused.
        for label, text in [
            ("local_path_override", self.module_text.replace(
                'git_override(\n    module_name = "rattle_sib",\n    commit = "2222222222222222222222222222222222222222",\n'
                '    remote = "https://example.invalid/rattle-sib.git",\n)',
                'local_path_override(\n    module_name = "rattle_sib",\n    path = "../rattle-sib",\n)')),
            ("branch", self.module_text.replace('commit = "2222222222222222222222222222222222222222"', 'branch = "main"')),
            ("short commit", self.module_text.replace("2222222222222222222222222222222222222222", "2222222")),
            ("not https", self.module_text.replace("https://example.invalid/rattle-sib.git", "file:///rattle-sib.git")),
            ("no override", self.module_text + 'bazel_dep(name = "rattle_new")\n'),
        ]:
            with self.subTest(label=label):
                write(os.path.join(self.code, "rattle-sib", "lib", "BUILD.bazel"), STAND_IN_LIB_BUILD.format(name="sib"))
                write(os.path.join(self.ws, "MODULE.bazel"), text)
                commit_all(self.ws)
                manifest.write(self.config())
                found = self.problems()
                name = "rattle_new" if label == "no override" else "rattle_sib"
                self.assertIn(f"manifest_dependency_not_pinned {name}", found)
                self.assert_never_checked(self.config())
        # The toolchain stays local, and only as ../rattle/rattle.
        write(os.path.join(self.ws, "MODULE.bazel"), self.module_text.replace('path = "../rattle/rattle"', 'path = "../rattle"'))
        commit_all(self.ws)
        manifest.write(self.config())
        self.assertIn("manifest_toolchain_override_not_the_pinned_rattle", self.problems())

    def test_profile_checkout_not_at_the_pin(self):
        manifest.write(self.config())
        self.assertEqual(self.problems(), [])
        self.assertTrue(run.profile_pinned(self.config()))
        write(os.path.join(self.http, "docs", "PROFILE.md"),
              "# Phase-1 profile\n\nFrozen by Wave 0, 20 December 2026, **revision 9** (edited).\n")
        self.assertFalse(run.profile_pinned(self.config()))
        r = run.run_command("deny", self.config(), keep=False)
        self.assertIn("profile_not_at_the_pinned_commit", r.integration_problems)
        self.assertTrue(r.error.startswith("refused before launch"), r.error)
        commit_all(self.http)                                            # a commit other than the pin
        self.assertFalse(run.profile_pinned(self.config()))
        self.assertIn("profile_not_at_the_pinned_commit", run.run_command("deny", self.config(), keep=False).integration_problems)

    def test_all_zero_compiler_digest(self):
        os.remove(os.path.join(self.rattle, "rattle", "build", "rattle"))
        facts, _ = manifest.write(self.config())
        self.assertEqual(facts["rattle"]["compiler_sha256"], "0" * 64)
        self.assertIn("manifest_compiler_digest_zero", self.problems())
        self.assert_never_checked(self.config())

    def test_wrong_compiler_digest(self):
        manifest.write(self.config())
        write(os.path.join(self.rattle, "rattle", "build", "rattle"), "another compiler\n")
        found = self.problems()
        self.assertIn("manifest_mismatch rattle", found)
        self.assertIn("manifest_compiler_digest_not_pinned", found)
        manifest.write(self.config())
        self.assertIn("manifest_compiler_digest_not_pinned", self.problems())
        self.assert_never_checked(self.config())

    def test_modified_toolchain_checkout(self):
        manifest.write(self.config())
        write(os.path.join(self.rattle, "README"), "edited\n")
        self.assertIn("manifest_rattle_checkout_dirty_or_unknown", self.problems())

    def test_proof_configuration_violation_in_a_dependency(self):
        build = os.path.join(self.sib, "lib", "BUILD.bazel")
        write(build, STAND_IN_LIB_BUILD.format(name="sib").replace("    deps", "    proved = False,\n    deps"))
        manifest.write(self.config())
        found = self.problems()
        self.assertIn("manifest_proof_violation proved_false @rattle_sib//lib", found)
        self.assertFalse(any(p.startswith("manifest_mismatch") for p in found))
        self.assert_never_checked(self.config())

    def test_every_proof_configuration_violation_is_found(self):
        build = os.path.join(self.ws, "app", "lib", "BUILD.bazel")
        plain = STAND_IN_LIB_BUILD.format(name="lib")
        for kind, edit in [
            ("proved_false", plain.replace("    deps", "    proved = PROVED,\n    deps")),
            ("unproved", plain.replace("    deps", '    unproved = ["lib::slow"],\n    deps')),
            ("unproved", plain.replace("    deps", '    unproved_tests = ["tests::t"],\n    deps')),
            ("axioms", plain.replace("    deps", '    axioms = ["Prim.Axiom.lem"],\n    deps')),
            ("foreign_code", plain.replace("    deps", "    cc_deps = [],\n    deps")),
            ("load_outside_rattle_rules", 'load("//tools:defs.bzl", "rattle_library")\n' + plain),
            ("unresolved_deps", plain.replace('deps = ["@rattle//library/std"]', "deps = DEPS")),
            ("unresolved_deps", plain.replace('deps = ["@rattle//library/std"]',
                                              'deps = ["@rattle//library/std"] + MORE')),
            ("target_not_found", plain.replace('name = "lib"', 'name = "other"')),
        ]:
            with self.subTest(kind=kind, edit=edit):
                write(build, edit)
                found = manifest.collect(self.config())["proof"]["violations"]
                self.assertTrue(any(v.startswith(kind + " ") for v in found), found)
        write(build, plain)
        self.assertEqual(manifest.collect(self.config())["proof"]["violations"], [])
        os.remove(build)
        self.assertIn("package_missing rattle-cat//app/lib", manifest.collect(self.config())["proof"]["violations"])

    def test_driver_must_be_a_rattle_binary(self):
        build = os.path.join(self.ws, "app", "BUILD.bazel")
        write(build, STAND_IN_APP_BUILD.replace('rattle_binary(\n    name = "enroll"', 'sh_binary(\n    name = "enroll"'))
        self.assertIn("driver_not_rattle_binary rattle-cat//app:enroll",
                      manifest.collect(self.config())["proof"]["violations"])

    def test_listed_axioms_beside_the_verdict(self):
        write(os.path.join(self.out, "app", "ca.verdict.axioms"), "Prim.Axiom.lem\n")
        manifest.write(self.config())
        self.assertIn("ca_verdict_lists_axioms", self.problems())

    def test_override_mismatch(self):
        manifest.write(self.config())
        module = os.path.join(self.ws, "MODULE.bazel")
        write(module, self.module_text.replace("f36032f396461e2c6e6f765230f46ea36685694d", "1" * 40))
        commit_all(self.ws)
        found = self.problems()
        self.assertIn("manifest_mismatch module", found)
        self.assert_never_checked(self.config())

    def test_lock_file_after_the_build(self):
        manifest.write(self.config())
        write(os.path.join(self.ws, "MODULE.bazel.lock"), "{}\n")
        self.assertIn("manifest_mismatch module", self.problems())

    def test_copy_outside_the_build(self):
        manifest.write(self.config())
        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.makedirs(elsewhere)
        shutil.copy(os.path.join(self.out, "app", "ca.verdict"), os.path.join(elsewhere, "ca.verdict"))
        cfg = self.config()
        cfg["ca"]["verdict"] = os.path.join(elsewhere, "ca.verdict")
        found = self.problems(cfg)
        self.assertIn("ca_executable_not_a_bazel_output", found)
        self.assertIn("ca_manifest_mismatch", found)
        self.assert_never_checked(cfg, roles=("ca",))

    def test_link_from_the_build_to_a_copy_outside_it_even_with_a_fresh_manifest(self):
        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.makedirs(elsewhere)
        verdict = os.path.join(self.out, "app", "enroll.verdict")
        shutil.copy(verdict, os.path.join(elsewhere, "enroll.verdict"))
        os.chmod(verdict, stat.S_IRWXU)
        os.remove(verdict)
        os.symlink(os.path.join(elsewhere, "enroll.verdict"), verdict)
        manifest.write(self.config())
        self.assertIn("enroll_executable_not_a_bazel_output", self.problems())
        self.assert_never_checked(self.config(), roles=("enroll",))

    def test_a_bazel_looking_path_outside_the_output_tree_is_not_attested(self):
        # The pathname heuristic that this replaces would have accepted this path.
        fake = os.path.join(self.tmp, "x", "bazel-out", "k8-fastbuild", "bin", "app")
        os.makedirs(fake)
        shutil.copy(os.path.join(self.out, "app", "ca.verdict"), os.path.join(fake, "ca.verdict"))
        cfg = self.config()
        cfg["ca"]["verdict"] = os.path.join(fake, "ca.verdict")
        manifest.write(cfg)
        self.assertIn("ca_executable_not_a_bazel_output", self.problems(cfg))

    def test_executable_is_its_targets_verdict(self):
        cfg = self.config()
        cfg["ca"]["target"] = "//app:enroll"
        manifest.write(cfg)
        self.assertIn("ca_executable_is_not_its_targets_verdict", self.problems(cfg))

    def test_forged_or_unreadable_manifests(self):
        path = os.path.join(self.out, "cat-build-manifest.json")
        facts, _ = manifest.write(self.config())
        for name, forged in [("unknown_section", dict(facts, extra=1)),
                             ("drivers", dict(facts, drivers=facts["drivers"][:1])),
                             ("proof", dict(facts, proof=dict(facts["proof"], violations=["x"])))]:
            with self.subTest(name=name):
                write(path, json.dumps(forged))
                self.assertIn(f"manifest_mismatch {name}", self.problems())
        for raw in ("not json", json.dumps(dict(facts, format="v0")), "[]"):
            write(path, raw)
            self.assertIn("manifest_unreadable", self.problems())

    def test_confinement_gates_the_manifest(self):
        """CR-9 (Astra final #5): with "confinement" set, the generator runs tests/confinement.py
        and writes no manifest (removing an earlier one) unless it passes; a check that cannot
        run counts as a failure."""
        cfg = dict(self.config(), confinement=True)
        cfg_path = os.path.join(self.tmp, "command.json")
        write(cfg_path, json.dumps(cfg))
        target = os.path.join(self.out, "cat-build-manifest.json")
        argv = ["manifest.py", "--config", cfg_path]
        quiet = mock.patch("sys.stderr", new_callable=io.StringIO)
        stdout = mock.patch("sys.stdout", new_callable=io.StringIO)
        manifest.write(self.config())                                   # an earlier manifest
        with quiet, stdout:
            self.assertEqual(manifest.main(argv), 1)                      # no tests/confinement.py here
        self.assertFalse(os.path.exists(target))
        self.assertEqual(manifest.confinement_failures(cfg), ["confinement check could not run: FileNotFoundError"])
        conf = os.path.join(self.ws, "tests", "confinement.py")
        for body, code in (("def check(bazel):\n    return ['//app/ca:ca depends on //acme/standin:x']\n", 1),
                           ("def check(bazel):\n    raise RuntimeError('query failed')\n", 1),
                           ("def check(bazel):\n    return None\n", 1),
                           ("def check(bazel):\n    assert bazel == ['bazel']\n    return []\n", 0)):
            with self.subTest(body=body):
                write(conf, body)
                commit_all(self.ws)                                       # a clean checkout, as built
                with quiet, stdout:
                    self.assertEqual(manifest.main(argv), code)
                self.assertEqual(os.path.exists(target), code == 0)
        self.assertEqual(self.problems(), [])                              # and the launcher attests it

    def test_generator_command(self):
        cmd = [sys.executable, "-I", os.path.join(ROOT, "acceptance", "manifest.py"), "--config"]
        cfg_path = os.path.join(self.tmp, "command.json")
        write(cfg_path, json.dumps(self.config()))
        env = {k: v for k, v in os.environ.items() if k != "RATTLE_SLICE"}
        self.assertEqual(subprocess.run(cmd + [cfg_path], env=env, capture_output=True).returncode, 2)
        # In a fresh process the real pin applies, so the stand-in compiler is refused.
        r = subprocess.run(cmd + [cfg_path], env=dict(env, RATTLE_SLICE=SLICE), capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("manifest_compiler_digest_not_pinned", r.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.out, "cat-build-manifest.json")))
        os.chmod(os.path.join(self.out, "app", "ca.verdict"), stat.S_IRWXU)
        os.remove(os.path.join(self.out, "app", "ca.verdict"))
        r = subprocess.run(cmd + [cfg_path], env=dict(env, RATTLE_SLICE=SLICE), capture_output=True)
        self.assertEqual(r.returncode, 3)


class ExactRecovery(unittest.TestCase):
    """Astra's re-review (r2, end of B6): after the lost finalize, P's requests are exactly HEAD
    newNonce, one POST-as-GET of the finalized order, and one POST-as-GET of its certificate."""

    RECOVERY = "recovery_not_fresh_nonce_then_poll_then_download"
    RESOURCE = "recovery_not_of_the_finalized_order"
    CREATED = "new_order_not_one_delivered_post_before_finalize"

    def failures(self, ev):
        r = evaluate("lost_reply", ev)
        self.assertIsNone(r.error, r.error)
        return r.trace.failures

    def codes(self, ev):
        return [x.split(":", 1)[0] for x in self.failures(ev)]

    def test_the_correct_sequence_passes(self):
        ev = load("lost_reply")
        self.assertEqual(self.failures(ev), [])
        tail = [(d["method"], d["route"], d["resource"]) for d, _ in pairs(ev)[8:]]
        self.assertEqual(tail, [("HEAD", "/acme/new-nonce", {"kind": "none"}),
                                ("POST", "/acme/order/{id}", {"kind": "order", "id": "o1"}),
                                ("POST", "/acme/cert/{id}", {"kind": "cert", "id": "k1"})])

    def test_an_extra_intervening_request(self):
        for at, extra in [(9, exchange("get_authz", "POST", "/acme/authz/{id}", 200, True, {"kind": "authz", "id": "z1"})),
                          (10, exchange("directory", "GET", "/directory", 200, None, {"kind": "none"})),
                          (11, exchange("new_nonce", "HEAD", "/acme/new-nonce", 200, None, {"kind": "none"})),
                          (11, exchange("get_order", "POST", "/acme/order/{id}", 200, True, {"kind": "order", "id": "o1"})),
                          (12, exchange("get_cert", "POST", "/acme/cert/{id}", 200, True, {"kind": "cert", "id": "k1"}))]:
            with self.subTest(at=at, operation=extra[0]["operation"]):
                ev = load("lost_reply")
                ps = pairs(ev)
                ps.insert(at - 1, extra)
                self.assertIn(self.RECOVERY, self.codes(put(ev, ps)))

    def test_a_finalize_after_the_loss(self):
        for at in (9, 10, 11, 12):
            with self.subTest(at=at):
                ev = load("lost_reply")
                ps = pairs(ev)
                d, r = copy_pair(ps[7])
                d.update(outcome="received", status=200)
                r.update(disposition="sent")
                r.pop("injection")
                ps.insert(at - 1, [d, r])
                self.assertIn(self.RECOVERY, self.codes(put(ev, ps)))

    def test_an_undelivered_or_failed_recovery_step(self):
        for seq in (9, 10, 11):
            for change in ("lose", {"status": 404}, {"status": 400, "problem": "badNonce"}):
                with self.subTest(seq=seq, change=change):
                    ev = load("lost_reply")
                    ev = lose(ev, seq) if change == "lose" else both(ev, seq, **change)
                    self.assertIn(self.RECOVERY, self.codes(ev))

    def test_the_lost_finalize_must_be_a_successful_plain_post(self):
        # A-R3 S4 (a): each condition violated alone. The status is the CA's (B5): the client saw none.
        for change, code in [({"post_as_get": True}, "lost_finalize_not_a_successful_plain_post"),
                             ({"post_as_get": None}, None),
                             ({"status": 500}, "lost_finalize_not_a_successful_plain_post"),
                             ({"status": 403, "problem": "unauthorized"}, "lost_finalize_not_a_successful_plain_post"),
                             ({"problem": "serverInternal"}, "lost_finalize_not_a_successful_plain_post"),
                             ("delivered", "exactly_one_finalize_post_and_it_was_lost"),
                             ({"method": "GET", "post_as_get": None}, "exactly_one_finalize_post_and_it_was_lost")]:
            with self.subTest(change=change):
                ev = load("lost_reply")
                d, r = pairs(ev)[7]
                self.assertEqual(d["operation"], "finalize")
                if change == "delivered":
                    d.update(outcome="received", status=200)
                    r.update(disposition="sent")
                    r.pop("injection")
                else:
                    both(ev, 8, **change)
                found = self.codes(ev)
                if code is None:      # an absent post_as_get is a plain POST: the control
                    self.assertEqual(found, [])
                else:
                    self.assertIn(code, found)

    def test_the_creating_new_order_is_a_delivered_post_before_the_finalize(self):
        # A-R3 S4 (b): each condition violated alone.
        for change in ("lose", {"status": 200}, {"status": 400, "problem": "badNonce"}, {"method": "GET"}):
            with self.subTest(change=change):
                ev = load("lost_reply")
                self.assertEqual(pairs(ev)[3][0]["operation"], "new_order")
                ev = lose(ev, 4) if change == "lose" else both(ev, 4, **change)
                self.assertIn(self.CREATED, self.codes(ev))
        ev = load("lost_reply")
        ps = pairs(ev)
        ps.append(ps.pop(3))     # the newOrder moved after the lost finalize
        self.assertIn(self.CREATED, self.codes(put(ev, ps)))
        ev = load("lost_reply")
        ps = pairs(ev)
        ps.insert(3, copy_pair(ps[3]))   # a second newOrder that claims to have created the same order
        self.assertIn(self.CREATED, self.codes(put(ev, ps)))

    def test_a_refused_new_order_retry_is_not_an_order(self):
        # The deliberate relaxation of v1's "exactly one newOrder request" (B6): a refused newOrder
        # touched no order, so it is neither the creating request nor an orphan.
        ev = load("lost_reply")
        ps = pairs(ev)
        ps.insert(3, exchange("new_order", "POST", "/acme/new-order", 400, None, {"kind": "none"}, problem="badNonce"))
        self.assertEqual(self.failures(put(ev, ps)), [])

    def test_a_poll_or_download_of_a_different_order(self):
        # v1 could only refuse a second order in the run; v2 names the resource on every exchange.
        ev = load("lost_reply")
        o2 = dict(ev["acme"]["orders"][0], id="o2", policy="none", final_status="pending", sign_actions=0,
                  sign_effects_emitted=0, sign_successes=0, signatures=0, commits=0, authz_id="z2", challenge_id="h2")
        for k in ("cert_der_sha256", "cert_id", "reservation_id"):
            o2.pop(k)
        ev["acme"]["orders"].append(o2)
        self.assertIn("order_records_disagree_with_transitions", self.codes(ev))      # an order with no history
        ev = load("lost_reply")
        ev["acme"]["transitions"].append({"seq": 13, "resource": "order", "id": "o2", "from": "none",
                                          "to": "pending", "cause": "new_order"})
        self.assertIn("order_records_disagree_with_transitions", self.codes(ev))      # a history with no record
        ev = OrphanOrders.with_orphan("lost_reply")
        self.assertEqual(self.failures(ev), [])                                        # an orphan, untouched
        both(ev, seq_of(ev, "get_order", after=seq_of(ev, "finalize")), resource={"kind": "order", "id": "o2"})
        self.assertIn(self.RESOURCE, self.codes(ev))                                   # the recovery polls it
        ev = load("lost_reply")
        both(ev, 11, resource={"kind": "cert", "id": "k2"})
        found = self.codes(ev)
        self.assertIn(self.RESOURCE, found)
        self.assertIn("http_resource_unknown", found)
        ev = load("lost_reply")
        both(ev, 8, resource={"kind": "order", "id": "o2"})
        self.assertIn("lost_finalize_not_of_the_finalized_order", self.codes(ev))


class TransitionSequences(unittest.TestCase):
    """A-R3 S5: each case's issued-order transitions, in order, with their causes; the expiry and
    reconcile steps with their fixed causes; B6: under the issued order's own resource ids."""

    SEQ = "issued_order_transition_sequence_wrong"

    def failures(self, case, ev):
        r = evaluate(case, ev)
        self.assertIsNone(r.error, r.error)
        return [x.split(":", 1)[0] for x in r.trace.failures]

    @staticmethod
    def renumber(ev, transitions):
        for i, t in enumerate(transitions, 1):
            t["seq"] = i
        ev["acme"]["transitions"] = transitions
        return ev

    @staticmethod
    def find(ev, resource, frm, to):
        return next(i for i, t in enumerate(ev["acme"]["transitions"])
                    if (t["resource"], t["from"], t["to"]) == (resource, frm, to))

    def test_the_fixtures_follow_the_sequences(self):
        for case in cases.CASES:
            ev = load(case)
            self.assertEqual(self.failures(case, ev), [])
            steps = [(t["resource"], t["from"], t["to"], t["cause"]) for t in ev["acme"]["transitions"]]
            self.assertEqual([x for x in steps if x not in cases.SETUP_TRANSITIONS], cases.TRANSITION_SEQUENCES[case])

    def test_a_missing_transition(self):
        for case, drop in [("success", ("reservation", "signing", "committed")),
                           ("deny", ("authz", "pending", "valid")),
                           ("lost_reply", ("reservation", "none", "signing"))]:
            with self.subTest(case=case, drop=drop):
                ev = load(case)
                ts = ev["acme"]["transitions"]
                ts.pop(self.find(ev, *drop))
                self.assertIn(self.SEQ, self.failures(case, self.renumber(ev, ts)))

    def test_an_extra_transition(self):
        for case in cases.CASES:
            with self.subTest(case=case):
                ev = load(case)
                ts = ev["acme"]["transitions"]
                ts.append({"seq": 0, "resource": "reservation", "id": "r9", "from": "none", "to": "signing",
                           "cause": "reserve"})
                self.assertIn(self.SEQ, self.failures(case, self.renumber(ev, ts)))
                ev = load(case)
                ts = ev["acme"]["transitions"]
                ts.insert(1, {"seq": 0, "resource": "authz", "id": "z2", "from": "none", "to": "pending",
                              "cause": "new_order"})
                found = self.failures(case, self.renumber(ev, ts))
                self.assertIn("setup_transitions_wrong", found)
                self.assertIn("resource_without_an_order", found)

    def test_a_missing_setup_step(self):
        for case in cases.CASES:
            for drop in cases.SETUP_TRANSITIONS:
                with self.subTest(case=case, drop=drop):
                    ev = load(case)
                    ts = [t for t in ev["acme"]["transitions"]
                          if (t["resource"], t["from"], t["to"], t["cause"]) != drop]
                    self.assertIn("setup_transitions_wrong", self.failures(case, self.renumber(ev, ts)))

    def test_a_reordered_transition(self):
        # Swapping the challenge's validation with the authorization's keeps each resource's chain
        # intact, so only the ordered sequence can refuse it.
        for case in cases.CASES:
            with self.subTest(case=case):
                ev = load(case)
                ts = ev["acme"]["transitions"]
                i, j = self.find(ev, "challenge", "processing", "valid"), self.find(ev, "authz", "pending", "valid")
                ts[i], ts[j] = ts[j], ts[i]
                found = self.failures(case, self.renumber(ev, ts))
                self.assertIn(self.SEQ, found)
                self.assertNotIn("transition_does_not_chain", found)
        ev = load("success")
        ts = ev["acme"]["transitions"]
        i, j = self.find(ev, "reservation", "none", "signing"), self.find(ev, "order", "ready", "processing")
        ts[i], ts[j] = ts[j], ts[i]
        self.assertIn(self.SEQ, self.failures("success", self.renumber(ev, ts)))

    def test_a_wrong_cause(self):
        ev = load("success")
        ev["acme"]["transitions"][self.find(ev, "order", "ready", "processing")]["cause"] = "policy_approve"
        self.assertIn(self.SEQ, self.failures("success", ev))

    def test_challenge_expiry_from_pending(self):
        ev = load("deny")
        ts = ev["acme"]["transitions"]
        ts.append({"seq": 0, "resource": "challenge", "id": "h2", "from": "none", "to": "pending",
                   "cause": "new_order"})
        ts.append({"seq": 0, "resource": "challenge", "id": "h2", "from": "pending", "to": "invalid",
                   "cause": "expiry"})
        found = self.failures("deny", self.renumber(ev, ts))
        self.assertNotIn("transition_does_not_chain", found)
        self.assertNotIn("transition_cause_wrong", found)
        ts[-1]["cause"] = "challenge_invalid"
        self.assertIn("transition_cause_wrong", self.failures("deny", ev))

    def test_reconcile_commits_from_uncertain_only(self):
        ev = load("lost_reply")
        ts = ev["acme"]["transitions"]
        k = self.find(ev, "reservation", "signing", "committed")
        ts[k]["cause"] = "reconcile"
        found = self.failures("lost_reply", ev)
        self.assertIn("transition_cause_wrong", found)
        ev = load("lost_reply")
        ts = ev["acme"]["transitions"]
        k = self.find(ev, "reservation", "signing", "committed")
        ts[k].update({"to": "uncertain", "cause": "sign_uncertain"})
        ts.insert(k + 1, {"seq": 0, "resource": "reservation", "id": ts[k]["id"], "from": "uncertain",
                          "to": "committed", "cause": "reconcile"})
        found = self.failures("lost_reply", self.renumber(ev, ts))
        self.assertNotIn("transition_does_not_chain", found)
        self.assertNotIn("transition_cause_wrong", found)
        self.assertIn(self.SEQ, found)           # T5-lost commits directly: the reconcile path is not this case
        ts[k + 1]["cause"] = "commit"
        self.assertIn("transition_cause_wrong", self.failures("lost_reply", ev))

    def test_the_sequence_names_the_issued_orders_own_resources(self):
        # B6: the right steps under another reservation, authz or challenge than the order's.
        for case, resource, rid in [("success", "reservation", "r2"), ("lost_reply", "reservation", "r2"),
                                    ("deny", "authz", "z2"), ("success", "challenge", "h2")]:
            with self.subTest(case=case, resource=resource):
                ev = load(case)
                for t in ev["acme"]["transitions"]:
                    if t["resource"] == resource:
                        t["id"] = rid
                found = self.failures(case, ev)
                self.assertTrue({"issued_order_sequence_names_other_resources", "order_resource_ids_wrong"} & set(found),
                                found)
        ev = load("success")
        ev["acme"]["orders"][0]["reservation_id"] = "r2"
        ev["acme"]["transitions"] += [{"seq": 30, "resource": "reservation", "id": "r2", "from": "none",
                                       "to": "signing", "cause": "reserve"}]
        self.assertIn("issued_order_sequence_names_other_resources", self.failures("success", ev))

    def test_transition_ids_are_of_their_resource(self):
        ev = load("success")
        for t in ev["acme"]["transitions"]:
            if t["resource"] == "reservation":
                t["id"] = "o9"
        self.assertIn("transition_id_not_of_its_resource", self.failures("success", ev))


class OrphanOrders(unittest.TestCase):
    """A-R4 S6: a lost newOrder reply leaves an orphan order that is never finalized and expires
    (docs/ACME.md, "newOrder is not idempotent"). Orphans are accepted in every case now that
    exchanges name their resources (B6); the issued order's sequence is still exact."""

    def failures(self, case, ev):
        r = evaluate(case, ev)
        self.assertIsNone(r.error, r.error)
        return [x.split(":", 1)[0] for x in r.trace.failures]

    @staticmethod
    def find(ev, resource, frm, to):
        return next(i for i, t in enumerate(ev["acme"]["transitions"])
                    if (t["resource"], t["from"], t["to"]) == (resource, frm, to))

    @staticmethod
    def with_orphan(case, expire=True, extra_steps=(), at=1):
        """The case's fixture plus an orphan: its newOrder (on its own connection, the reply dropped
        under the injection), its creation right after the account (before the issued order), and
        its expiry last."""
        ev = load(case)
        ps = pairs(ev)
        k = next(i for i, (d, _) in enumerate(ps) if d["operation"] == "new_order")
        ps.insert(k, copy_pair(ps[k], resource={"kind": "order", "id": "o2"}))
        put(ev, ps)
        lose(ev, k + 1)
        ts = ev["acme"]["transitions"]
        created = [{"resource": r, "id": i, "from": "none", "to": "pending", "cause": "new_order"}
                   for r, i in (("order", "o2"), ("authz", "z2"), ("challenge", "h2"))]
        ts[at:at] = created + [dict(resource=r, id=i, **{"from": a, "to": b, "cause": c}) for r, i, a, b, c in extra_steps]
        final = "pending"
        if expire:
            ts += [{"resource": r, "id": i, "from": "pending", "to": "invalid", "cause": "expiry"}
                   for r, i in (("order", "o2"), ("authz", "z2"), ("challenge", "h2"))]
            final = "invalid"
        for r, i, a, b, c in extra_steps:
            if r == "order":
                final = b
        for i, t in enumerate(ts, 1):
            t["seq"] = i
        ev["acme"]["orders"].append({"id": "o2", "identifiers": ["example.test"], "policy": "none",
                                     "final_status": final, "account_id": "a1", "authz_id": "z2",
                                     "challenge_id": "h2", "sign_effects_emitted": 0, "sign_actions": 0,
                                     "sign_successes": 0, "signatures": 0, "commits": 0})
        return ev

    def test_an_orphan_created_and_expired_is_accepted(self):
        for case in cases.CASES:
            for expire in (True, False):
                with self.subTest(case=case, expire=expire):
                    self.assertEqual(self.failures(case, self.with_orphan(case, expire=expire)), [])

    def test_an_orphan_created_after_the_issued_order_is_accepted(self):
        ev = self.with_orphan("success", at=6)
        self.assertEqual(self.failures("success", ev), [])

    def test_lost_reply_accepts_an_orphan_but_not_its_poll(self):
        # v1 kept lost_reply to one order because it could not tell the orphan's poll from the
        # issued order's (A-R4 S6); v2 tells them apart by resource id (B6).
        ev = self.with_orphan("lost_reply")
        self.assertEqual(self.failures("lost_reply", ev), [])
        both(ev, seq_of(ev, "get_order", after=seq_of(ev, "finalize")), resource={"kind": "order", "id": "o2"})
        found = self.failures("lost_reply", ev)
        self.assertIn("recovery_not_of_the_finalized_order", found)
        self.assertNotIn("issued_order_transition_sequence_wrong", found)

    def test_an_orphan_that_is_finalized_is_refused(self):
        steps = (("authz", "z2", "pending", "valid", "authz_valid"), ("order", "o2", "pending", "ready", "authz_valid"),
                 ("order", "o2", "ready", "processing", "finalize"))
        for case in ("success", "deny"):
            with self.subTest(case=case):
                found = self.failures(case, self.with_orphan(case, expire=False, extra_steps=steps))
                self.assertIn("more_than_one_finalized_order", found)

    def test_an_orphan_that_progresses_is_refused(self):
        for steps in [(("authz", "z2", "pending", "valid", "authz_valid"),
                       ("order", "o2", "pending", "ready", "authz_valid")),
                      (("order", "o2", "pending", "invalid", "authz_invalid"),)]:
            with self.subTest(steps=steps):
                found = self.failures("success", self.with_orphan("success", expire=False, extra_steps=steps))
                self.assertIn("orphan_order_not_created_or_expired_only", found)

    def test_an_orphan_carrying_a_policy_decision_is_refused(self):
        # A-R5 condition 3: policy and finalize transitions must name the same orders.
        for case in ("success", "deny"):
            for policy in ("deny", "approve"):
                for expire in (True, False):
                    with self.subTest(case=case, policy=policy, expire=expire):
                        ev = self.with_orphan(case, expire=expire)
                        ev["acme"]["orders"][-1]["policy"] = policy
                        self.assertIn("order_policy_disagrees_with_finalize", self.failures(case, ev))
        ev = load("success")
        ev["acme"]["orders"][0]["policy"] = "none"          # the finalized order without its decision
        self.assertIn("order_policy_disagrees_with_finalize", self.failures("success", ev))

    def test_a_lost_policy_decision_leaves_policy_none(self):
        # A's P3 (`before_reservation`): PolicyLost makes the order invalid with no decision, so a
        # finalized order may have policy `none` exactly when its transitions show `policy_lost`.
        code = "order_policy_disagrees_with_finalize"
        ev = load("deny")
        ev["acme"]["transitions"][-1]["cause"] = "policy_lost"
        ev["acme"]["orders"][0]["policy"] = "none"
        self.assertNotIn(code, self.failures("deny", ev))
        ev["acme"]["orders"][0]["policy"] = "deny"                  # a decision beside a lost one
        self.assertIn(code, self.failures("deny", ev))
        ev = load("deny")
        ev["acme"]["orders"][0]["policy"] = "none"                  # no decision, and none lost
        self.assertIn(code, self.failures("deny", ev))
        ev = self.with_orphan("success", expire=False,
                              extra_steps=(("order", "o2", "pending", "invalid", "policy_lost"),))
        self.assertIn(code, self.failures("success", ev))          # lost on an order never finalized
        # P5's cause is vocabulary too (`after_reservation`).
        ev = load("success")
        ev["acme"]["transitions"][-1]["cause"] = "sign_not_executed"
        validate.validate_bytes(json.dumps(ev).encode(), version=3)

    def test_an_orphan_with_effects_is_refused(self):
        for case in ("success", "deny"):
            for key in cases.COUNTERS:
                with self.subTest(case=case, counter=key):
                    ev = self.with_orphan(case)
                    ev["acme"]["orders"][-1].update({k: 1 for k in cases.COUNTERS[:cases.COUNTERS.index(key) + 1]})
                    self.assertIn("orphan_order_has_effects", self.failures(case, ev))
            with self.subTest(case=case, certificate=True):
                ev = self.with_orphan(case)
                ev["acme"]["orders"][-1].update(cert_der_sha256=OTHER, cert_id="k2")
                self.assertIn("orphan_order_has_effects", self.failures(case, ev))

    def test_orphan_resources_must_match_orphan_orders(self):
        ev = self.with_orphan("success")
        ev["acme"]["transitions"] = [t for t in ev["acme"]["transitions"] if t["id"] != "h2"]
        found = self.failures("success", ev)
        self.assertIn("setup_transitions_wrong", found)
        self.assertIn("order_resource_ids_wrong", found)
        # B6: the orphan's record must name its own authz and challenge, not the issued order's.
        ev = self.with_orphan("success")
        ev["acme"]["orders"][-1]["authz_id"] = "z1"
        self.assertIn("order_resource_ids_wrong", self.failures("success", ev))

    def test_the_issued_orders_sequence_is_still_exact_beside_an_orphan(self):
        for case in ("success", "deny"):
            with self.subTest(case=case, defect="reordered"):
                ev = self.with_orphan(case)
                ts = ev["acme"]["transitions"]
                i, j = self.find(ev, "challenge", "processing", "valid"), self.find(ev, "authz", "pending", "valid")
                ts[i]["seq"], ts[j]["seq"] = ts[j]["seq"], ts[i]["seq"]
                ts.sort(key=lambda t: t["seq"])
                self.assertIn("issued_order_transition_sequence_wrong", self.failures(case, ev))
            with self.subTest(case=case, defect="missing"):
                ev = self.with_orphan(case)
                ev["acme"]["transitions"].pop(self.find(ev, "authz", "pending", "valid"))
                self.assertIn("issued_order_transition_sequence_wrong", self.failures(case, ev))
        ev = self.with_orphan("success")
        ev["acme"]["transitions"].pop(self.find(ev, "reservation", "signing", "committed"))
        self.assertIn("issued_order_transition_sequence_wrong", self.failures("success", ev))

    def test_account_created_after_an_order_is_refused(self):
        for case in cases.CASES:
            with self.subTest(case=case):
                ev = load(case)
                ts = ev["acme"]["transitions"]
                ts[0]["seq"], ts[1]["seq"] = ts[1]["seq"], ts[0]["seq"]
                ts.sort(key=lambda t: t["seq"])
                self.assertIn("account_not_created_before_order", self.failures(case, ev))
        ev = self.with_orphan("success", at=0)          # the orphan before the account
        self.assertIn("account_not_created_before_order", self.failures("success", ev))


class Attribution(unittest.TestCase):
    """B5: the server-produced response and the client-observed delivery of each exchange are
    separate records, correlated by connection, operation and resource."""

    def codes(self, case, ev):
        r = evaluate(case, ev)
        self.assertIsNone(r.error, r.error)
        return [x.split(":", 1)[0] for x in r.trace.failures]

    def test_the_client_reports_no_status_for_a_reply_it_never_read(self):
        # W0-R2 B5's own example: in lost_reply the client cannot observe the 200 that was dropped.
        ev = load("lost_reply")
        d, _ = pairs(ev)[7]
        d["status"] = 200
        self.assertIn("delivery_status_without_response", self.codes("lost_reply", ev))

    def test_reply_fields_must_agree(self):
        for field, value in (("status", 500), ("problem", "badNonce")):
            with self.subTest(field=field):
                ev = load("success")
                pairs(ev)[2][1][field] = value                      # the CA's record only
                self.assertIn("delivery_not_correlated_with_response", self.codes("success", ev))

    def test_request_fields_must_agree(self):
        for field, value in (("resource", {"kind": "account", "id": "a2"}), ("operation", "get_account"),
                             ("method", "GET"), ("route", "/acme/acct/{id}"), ("post_as_get", True)):
            with self.subTest(field=field):
                ev = load("success")
                pairs(ev)[2][0][field] = value                      # the client's record only
                self.assertIn("delivery_not_correlated_with_response", self.codes("success", ev))

    def test_dispositions_must_agree(self):
        ev = load("success")
        d, r = pairs(ev)[3]
        r.update(disposition="dropped", injection="response_delivery")
        ev["acme"]["injections"].append({"point": "response_delivery", "operation": "new_order"})
        self.assertIn("delivery_not_correlated_with_response", self.codes("success", ev))   # received a dropped reply
        ev = load("lost_reply")
        _, r = pairs(ev)[7]
        r["disposition"] = "sent"
        r.pop("injection")
        found = self.codes("lost_reply", ev)
        self.assertIn("delivery_not_correlated_with_response", found)                       # a sent reply never arrived

    def test_a_dropped_reply_names_an_injection_the_ca_reports(self):
        ev = load("lost_reply")
        ev["acme"]["injections"] = []
        found = self.codes("lost_reply", ev)
        self.assertIn("dropped_response_without_its_injection", found)
        self.assertIn("no_response_delivery_injection", found)
        ev = load("lost_reply")
        pairs(ev)[7][1].pop("injection")
        self.assertIn("dropped_response_without_its_injection", self.codes("lost_reply", ev))
        ev = load("lost_reply")
        ev["acme"]["injections"] = [{"point": "response_delivery", "operation": "get_order"}]
        self.assertIn("dropped_response_without_its_injection", self.codes("lost_reply", ev))

    def test_the_lost_finalize_names_its_own_injection(self):
        # Astra final #13: another entry in acme.injections cannot stand in for the finalize's own.
        ev = load("lost_reply")
        _, r = pairs(ev)[7]
        r["injection"] = "after_signing"
        ev["acme"]["injections"].append({"point": "after_signing", "operation": "finalize"})
        found = self.codes("lost_reply", ev)
        self.assertIn("lost_finalize_not_dropped_by_response_delivery", found)
        self.assertNotIn("no_response_delivery_injection", found)           # the separate entry is still there

    def test_the_origin_response_is_what_it_produced(self):
        for change in ({"body_sha256": OTHER}, {"body_sha256": None}, {"status": 404}):
            with self.subTest(change=change):
                ev = load("success")
                r = next(r for r in ev["http_responses"] if r["server_role"] == "origin")
                for k, v in change.items():
                    if v is None:
                        r.pop(k)
                    else:
                        r[k] = v
                if "status" in change:
                    next(d for d in ev["http_deliveries"] if d["conn_id"] == r["conn_id"])["status"] = 404
                self.assertIn("origin_response_not_the_health_body", self.codes("success", ev))

    def test_each_side_needs_the_other(self):
        ev = load("success")
        ev["http_responses"].pop(2)
        found = self.codes("success", ev)
        self.assertIn("delivery_without_a_server_response", found)
        ev = load("success")
        ev["http_deliveries"].pop(2)
        self.assertIn("response_without_a_client_request", self.codes("success", ev))

    def test_the_server_order_is_the_client_order(self):
        ev = load("success")
        a, b = pairs(ev)[4][1], pairs(ev)[5][1]
        a["seq"], b["seq"] = b["seq"], a["seq"]
        self.assertIn("server_and_client_order_disagree", self.codes("success", ev))

    def test_operations_fix_method_route_post_as_get_and_resource_kind(self):
        for seq, change in ((1, {"method": "POST"}), (5, {"post_as_get": False}), (6, {"route": "/acme/order/{id}"}),
                            (7, {"resource": {"kind": "authz", "id": "z1"}}), (3, {"resource": {"kind": "none"}}),
                            (10, {"resource": {"kind": "order", "id": "o1"}})):
            with self.subTest(seq=seq, change=change):
                ev = load("success")
                self.assertIn("operation_does_not_match_request", self.codes("success", both(ev, seq, **change)))
        ev = load("deny")
        both(ev, 4, status=400, problem="badNonce", resource={"kind": "none"})     # a refusal touches nothing
        self.assertNotIn("operation_does_not_match_request", self.codes("deny", ev))

    def test_deny_counts_a_certificate_200_the_ca_produced_even_if_dropped(self):
        ev = load("deny")
        ps = pairs(ev) + [exchange("get_cert", "POST", "/acme/cert/{id}", 200, True, {"kind": "none"})]
        put(ev, ps)
        lose(ev, len(ps))
        self.assertIn("certificate_downloaded_after_deny", self.codes("deny", ev))

    def test_success_needs_the_origin_server_side(self):
        ev = load("success")
        cid = ev["health"]["conn_id"]
        ev["http_responses"] = [r for r in ev["http_responses"] if r["server_role"] != "origin"]
        self.assertIn("origin_server_side_not_reported", self.codes("success", ev))
        ev = load("success")
        ev["handshakes"] = [c for c in ev["handshakes"] if not (c["conn_id"] == cid and c["observer"] == "server")]
        self.assertIn("origin_server_side_not_reported", self.codes("success", ev))


class ConnectionRecords(unittest.TestCase):
    """W0-D2-1 item 3: handshake facts for successes only; failures with the deciding endpoint,
    the refusal category and the alert; closures; one terminal record per observer."""

    def codes(self, case, ev):
        r = evaluate(case, ev)
        self.assertIsNone(r.error, r.error)
        return [x.split(":", 1)[0] for x in r.trace.failures]

    @staticmethod
    def failure(cid, observer, decided_by, category, alert, role="ca", **extra):
        return dict({"conn_id": cid, "server_role": role, "observer": observer, "source": "fixture",
                     "tuple": make_fixtures.tuple_of(cid, role), "decided_by": decided_by, "category": category, "alert": alert, "after_handshake": False}, **extra)

    def test_a_refused_handshake_beside_the_run_is_accepted(self):
        # CR-13 (b): the records D2's proved failure origin gives (cat_https `failure_view`). A
        # client that offers no acceptable group: the server refuses the ClientHello (a message:
        # side `server`, category `unknown`), the client receives its alert (the peer decided).
        # A client's certificate validation refusal (`certificate`), received by the server. A
        # record refusal (`record`). A server's local failure (no alert sent) and the client's
        # transport EOF before completion (no side). Also the CR-10 record of a validation
        # refusal's receiver, `unknown` with no alert, stays acceptable (nothing to compare).
        ev = load("deny")
        ev["failures"] = [self.failure("c49990", "server", "server", "unknown", "handshake_failure"),
                          self.failure("c49990", "client", "server", "unknown", "handshake_failure"),
                          self.failure("c49993", "client", "client", "certificate", "unknown_ca",
                                       validation_error="wrong_anchor"),
                          self.failure("c49993", "server", "client", "unknown", "unknown_ca"),
                          self.failure("c49994", "server", "server", "record", "bad_record_mac"),
                          self.failure("c49994", "client", "server", "unknown", "bad_record_mac"),
                          self.failure("c49995", "server", "server", "unknown", "internal_error"),
                          self.failure("c49995", "client", "unknown", "unknown", "no_alert_sent"),
                          self.failure("c49996", "client", "client", "handshake_message", "unexpected_message"),
                          self.failure("c49996", "server", "unknown", "unknown", "no_alert_sent")]
        self.assertEqual(self.codes("deny", ev), [])

    def test_terminal_records(self):
        ev = load("deny")
        ev["closures"].pop(0)
        self.assertIn("handshake_and_terminal_disagree", self.codes("deny", ev))
        ev = load("deny")
        ev["closures"][0]["after_handshake"] = False
        self.assertIn("handshake_and_terminal_disagree", self.codes("deny", ev))
        ev = load("deny")
        c = ev["closures"][0]
        ev["failures"].append(self.failure(c["conn_id"], c["observer"], "unknown", "unknown", "internal_error",
                                           after_handshake=True))
        self.assertIn("connection_terminal_records_wrong", self.codes("deny", ev))
        ev = load("deny")
        ev["failures"].append(self.failure("c49990", "server", "unknown", "unknown", "handshake_failure",
                                           after_handshake=True))
        self.assertIn("handshake_and_terminal_disagree", self.codes("deny", ev))

    def test_failure_categories_and_alerts(self):
        for rec, code in [
            # CR-13 (b): the values D2's proved origin gives. No side only for the transport's EOF
            # (no alert); the peer decided only by its alert; a category only for this observer's
            # own refusal and only one the origin determines; `certificate` exactly with a
            # validation error.
            (self.failure("c49990", "client", "unknown", "unknown", "bad_certificate"), "failure_undecided_with_an_alert"),
            (self.failure("c49990", "client", "server", "unknown", "no_alert_sent"), "failure_peer_decided_without_an_alert"),
            (self.failure("c49990", "client", "server", "record", "bad_record_mac"), "failure_category_inconsistent"),
            (self.failure("c49990", "client", "client", "framing", "decode_error"), "failure_category_not_from_the_origin"),
            (self.failure("c49990", "client", "client", "negotiation", "handshake_failure"), "failure_category_not_from_the_origin"),
            (self.failure("c49990", "client", "unknown", "certificate", "bad_certificate"), "failure_category_inconsistent"),
            (self.failure("c49990", "client", "client", "certificate", "unlisted_alert"), "failure_category_inconsistent"),
            (self.failure("c49990", "client", "client", "certificate", "bad_certificate", validation_error="wrong_anchor"),
             "failure_alert_not_the_validation_mapping"),
            (self.failure("c49990", "client", "client", "certificate", "bad_certificate", validation_error="expired"),
             "failure_alert_not_the_validation_mapping"),
            (self.failure("c49990", "client", "client", "record", "bad_certificate", validation_error="linkage"),
             "failure_alert_not_the_validation_mapping"),
        ]:
            with self.subTest(rec=rec):
                ev = load("deny")
                ev["failures"] = [rec]
                self.assertIn(code, self.codes("deny", ev))

    def test_the_receiver_must_agree_with_the_decider(self):
        # CR-13 (b): both records name the decider; the receiver saw the decider's alert or none.
        ev = load("deny")
        ev["failures"] = [self.failure("c49990", "server", "server", "record", "bad_record_mac"),
                          self.failure("c49990", "client", "client", "unknown", "internal_error")]
        self.assertIn("failure_deciding_endpoint_disagrees", self.codes("deny", ev))
        ev = load("deny")
        ev["failures"] = [self.failure("c49990", "server", "server", "record", "bad_record_mac"),
                          self.failure("c49990", "client", "server", "unknown", "decode_error")]
        self.assertIn("failure_alert_disagrees", self.codes("deny", ev))

    def test_every_validation_kind_maps_to_its_alert(self):
        for kind, alert in cases.VALIDATION_ALERT.items():
            with self.subTest(kind=kind):
                ev = load("deny")
                ev["failures"] = [self.failure("c49990", "client", "client", "certificate", alert, validation_error=kind)]
                self.assertEqual(self.codes("deny", ev), [])

    def test_both_observers_agree_on_a_failure(self):
        # A known side is the observer's own, for its engine's validation error only (CR-10).
        mine = dict(validation_error="wrong_anchor")
        ev = load("deny")
        ev["failures"] = [self.failure("c49990", "server", "server", "certificate", "unknown_ca", **mine),
                          self.failure("c49990", "client", "client", "certificate", "unknown_ca", **mine)]
        self.assertIn("failure_deciding_endpoint_disagrees", self.codes("deny", ev))
        for bad in (self.failure("c49990", "client", "server", "certificate", "unknown_ca", **mine),
                    self.failure("c49990", "client", "client", "certificate", "unknown_ca")):
            with self.subTest(bad=(bad["decided_by"], "validation_error" in bad)):
                ev = load("deny")
                ev["failures"] = [bad]
                self.assertIn("failure_category_inconsistent", self.codes("deny", ev))
        # The receiver's record of the same refusal (CR-13 (b): the peer decided, with the alert
        # received), or no side (the transport's EOF): consistent.
        for other in (self.failure("c49990", "server", "client", "unknown", "unknown_ca"),
                      self.failure("c49990", "server", "unknown", "unknown", "no_alert_sent")):
            with self.subTest(other=other["alert"]):
                ev = load("deny")
                ev["failures"] = [self.failure("c49990", "client", "client", "certificate", "unknown_ca", **mine), other]
                self.assertEqual(self.codes("deny", ev), [])

    def test_the_drivers_failure_shapes_are_valid_and_the_retired_categories_refused(self):
        # CR-10: drivers write (observer, certificate) or (unknown, unknown); local, peer_alert and
        # transport_eof are no longer produced and the schema refuses them.
        for category in ("local", "peer_alert", "transport_eof"):
            with self.subTest(category=category):
                ev = load("deny")
                ev["failures"] = [self.failure("c49990", "client", "unknown", category, "no_alert_sent")]
                with self.assertRaises(validate.Invalid):
                    validate.validate_bytes(json.dumps(ev).encode(), version=3)

    def test_the_launchers_own_connections(self):
        """B5 (orchestrator ruling, 21:50): a connection whose client is the launcher's own
        `openssl s_client` keeps the server driver's records, is attributed to that external
        check by server role and connection tuple (Astra final #12: a bijection), and is exempt
        only from the two-sided close_notify comparison."""
        def ext_conn(ev, target="cat.test"):
            x = next(x for x in ev["external_checks"] if (x["check"], x["target"]) == ("s_client", target))
            return x, x["observed"]["conn_id"]
        for case in cases.CASES:
            with self.subTest(case=case, control="fixture"):
                ev = load(case)
                x, cid = ext_conn(ev)
                rec = next(c for c in ev["closures"] if c["conn_id"] == cid)
                self.assertEqual((rec["observer"], rec["close_notify_sent"], rec["close_notify_received"]),
                                 ("server", True, False))
                self.assertFalse(any(c["conn_id"] == cid and c["observer"] == "client"
                                     for k in ("handshakes", "closures", "failures") for c in ev[k]))
                self.assertEqual(rec["ending"], "orderly")
                self.assertEqual(self.codes(case, ev), [])                  # sent, none received: passes
                rec.update(close_notify_received=True)                        # OpenSSL did send one
                self.assertEqual(self.codes(case, ev), [])
        ev = load("success")
        _, cid = ext_conn(ev, "example.test")
        self.assertTrue(any(c["conn_id"] == cid and c["server_role"] == "origin" for c in ev["handshakes"]))
        # Not matched to a launcher check: the same server-only records are unexplained.
        for change, extra in (("drop", "external_check_without_connection_identity"),
                              ("other_client_port", "external_check_without_server_records"),
                              ("other_server_port", "external_check_without_server_records"),
                              ("verify_chain", "external_connection_misnamed")):
            with self.subTest(change=change):
                ev = load("deny")
                x, cid = ext_conn(ev)
                o = x["observed"]
                if change == "drop":
                    del o["conn_id"], o["tuple"]
                elif change == "other_client_port":
                    o["tuple"]["client_port"], o["conn_id"] = 49998, "c49998"
                elif change == "other_server_port":
                    o["tuple"]["server_port"] = 42000          # same client port, another destination
                else:
                    ev["external_checks"][0]["observed"] = {"conn_id": cid, "tuple": o.pop("tuple")}
                    del o["conn_id"]                            # the version check names it
                found = self.codes("deny", ev)
                self.assertIn("connection_without_a_known_client", found)
                self.assertIn(extra, found)
        # The other direction: a successful check whose connection's server records are missing.
        for kind in ("handshakes", "closures"):
            with self.subTest(removed=kind):
                ev = load("deny")
                _, cid = ext_conn(ev)
                ev[kind] = [c for c in ev[kind] if c["conn_id"] != cid]
                self.assertIn("external_check_without_server_records", self.codes("deny", ev))
        ev = load("deny")
        _, cid = ext_conn(ev)
        for k in ("handshakes", "closures"):
            ev[k] = [c for c in ev[k] if c["conn_id"] != cid]
        self.assertEqual(self.codes("deny", ev), ["external_check_without_server_records"])
        ev = load("deny")
        x, cid = ext_conn(ev)
        x["observed"]["conn_id"] = "c41009"                             # a name that is not its client port
        self.assertIn("external_connection_misnamed", self.codes("deny", ev))
        # A Rattle client record on an external connection, or the wrong server for the target.
        ev = load("deny")
        _, cid = ext_conn(ev)
        add = make_fixtures.connection(cid, "ca")
        ev["handshakes"].append(add[0][0])
        ev["closures"].append(add[1][0])
        self.assertIn("external_connection_has_a_rattle_client_or_wrong_server", self.codes("deny", ev))
        ev = load("success")
        x, cid = ext_conn(ev)
        x["target"] = "example.test"                                     # the right tuple, the wrong server
        x["observed"].update(verified_name="example.test")
        found = self.codes("success", ev)
        self.assertIn("connection_without_a_known_client", found)
        self.assertIn("external_check_without_server_records", found)
        # Rattle to Rattle, the two-sided rule still holds beside the external connection.
        ev = load("deny")
        _, ext = ext_conn(ev)
        cid = next(c["conn_id"] for c in ev["closures"] if c["conn_id"] != ext)
        for c in ev["closures"]:
            if c["conn_id"] == cid and c["observer"] == "server":
                c["close_notify_sent"] = False
        self.assertIn("close_notify_received_but_not_sent", self.codes("deny", ev))

    def test_closure_endings(self):
        """Astra final #11, PROFILE rev 6 D-T9: orderly (our close_notify sent), truncated (the
        peer ended without one), timeout, broken_adapter and injected_loss are told apart; every
        normal exchange closes orderly on both sides; the only exception is the dropped finalize,
        whose CA closure is the injected loss; truncated, timeout and broken_adapter fail a run."""
        ev = load("lost_reply")
        d, r = pairs(ev)[7]
        ends = {c["observer"]: c["ending"] for c in ev["closures"] if c["conn_id"] == d["conn_id"]}
        self.assertEqual((r["injection"], ends), ("response_delivery", {"client": "orderly", "server": "injected_loss"}))
        for ending, flags, codes in [
            ("truncated", {}, ["closure_ending_disagrees_with_flags", "connection_ended_abnormally"]),
            ("truncated", {"close_notify_received": False}, ["connection_ended_abnormally"]),
            ("timeout", {}, ["connection_ended_abnormally"]),
            ("broken_adapter", {}, ["connection_ended_abnormally"]),
            ("orderly", {"close_notify_sent": False}, ["closure_ending_disagrees_with_flags"]),
            ("injected_loss", {}, ["injected_loss_without_a_dropped_response"]),
        ]:
            for observer in ("client", "server"):
                with self.subTest(ending=ending, flags=flags, observer=observer):
                    ev = load("success")
                    cid = pairs(ev)[2][0]["conn_id"]
                    for c in ev["closures"]:
                        if c["conn_id"] == cid and c["observer"] == observer:
                            c.update(ending=ending, **flags)
                    found = self.codes("success", ev)
                    for code in codes:
                        self.assertIn(code, found)
                    if ending != "orderly":
                        self.assertIn("exchange_connection_not_closed_in_order", found)
        # Abnormal endings fail the run beside the exchanges too (an external connection).
        for ending in ("truncated", "timeout", "broken_adapter"):
            with self.subTest(external=ending):
                ev = load("deny")
                cid = ev["external_checks"][2]["observed"]["conn_id"]
                next(c for c in ev["closures"] if c["conn_id"] == cid)["ending"] = ending
                self.assertIn("connection_ended_abnormally", self.codes("deny", ev))
        # The dropped finalize: the CA's closure must be the injected loss, the client's orderly.
        for observer, ending in (("server", "orderly"), ("server", "timeout"), ("client", "injected_loss"),
                                 ("client", "truncated")):
            with self.subTest(dropped=observer, ending=ending):
                ev = load("lost_reply")
                cid = pairs(ev)[7][0]["conn_id"]
                for c in ev["closures"]:
                    if c["conn_id"] == cid and c["observer"] == observer:
                        c.update(ending=ending, close_notify_received=False)
                self.assertIn("exchange_connection_not_closed_in_order", self.codes("lost_reply", ev))

    def test_each_injected_loss_matches_exactly_one_injection(self):
        # Orchestrator (CR-9 #11): an injected_loss ending matches exactly one recorded
        # response_delivery injection naming its response, and no injection matches two losses.
        ev = load("lost_reply")
        self.assertEqual(self.codes("lost_reply", ev), [])                      # the single match passes
        ev = load("lost_reply")
        ev["acme"]["injections"] = [{"point": "after_signing", "operation": "finalize"}]
        self.assertIn("injected_loss_not_matched_to_one_injection", self.codes("lost_reply", ev))   # no match
        ev = load("lost_reply")
        ev["acme"]["injections"].append(dict(ev["acme"]["injections"][0]))
        self.assertIn("injected_loss_not_matched_to_one_injection", self.codes("lost_reply", ev))   # two entries
        ev = load("lost_reply")                                                  # one injection, two losses
        ps = pairs(ev)
        d, r = copy_pair(ps[7])
        ps.insert(8, [d, r])
        put(ev, ps)
        for c in ev["closures"]:
            if c["conn_id"] == d["conn_id"] and c["observer"] == "server":
                c["ending"] = "injected_loss"
        found = self.codes("lost_reply", ev)
        self.assertIn("injection_matches_more_than_one_loss", found)

    def test_tuples(self):
        ev = load("success")
        ev["closures"][0]["tuple"] = dict(ev["closures"][0]["tuple"], server_port=41001)
        self.assertIn("connection_tuple_disagrees", self.codes("success", ev))
        ev = load("success")
        for k in ("handshakes", "closures"):
            for c in ev[k]:
                if c["conn_id"] == "c40001":
                    c["tuple"] = dict(c["tuple"], client_port=40002)      # named for another port
        self.assertIn("connection_tuple_disagrees", self.codes("success", ev))
        for bad in (0, 65536, True):
            with self.subTest(port=bad):
                ev = load("deny")
                ev["handshakes"][0]["tuple"]["client_port"] = bad
                r = evaluate("deny", ev)
                self.assertIsNotNone(r.error)
        ev = load("deny")
        ev["handshakes"][0]["tuple"]["client_ip"] = "127.0.0.2"
        self.assertIsNotNone(evaluate("deny", ev).error)
        ev = load("deny")
        del ev["closures"][0]["tuple"]
        self.assertIn("missing required key 'tuple'", evaluate("deny", ev).error)

    def test_close_notify_received_was_sent(self):
        ev = load("deny")
        cid = ev["closures"][0]["conn_id"]
        for c in ev["closures"]:
            if c["conn_id"] == cid and c["observer"] == "server":
                c["close_notify_sent"] = False
        self.assertIn("close_notify_received_but_not_sent", self.codes("deny", ev))

    def test_an_exchange_needs_an_orderly_close_on_both_sides(self):
        ev = load("success")
        cid = pairs(ev)[2][0]["conn_id"]
        ev["closures"] = [c for c in ev["closures"] if not (c["conn_id"] == cid and c["observer"] == "client")]
        ev["failures"].append(self.failure(cid, "client", "client", "record", "bad_record_mac", after_handshake=True))
        found = self.codes("success", ev)
        self.assertIn("exchange_connection_not_closed_in_order", found)

    def test_only_the_client_validates_a_peer(self):
        ev = load("success")
        s = next(c for c in ev["handshakes"] if c["observer"] == "server")
        s["peer"] = dict(next(c for c in ev["handshakes"] if c["observer"] == "client")["peer"])
        self.assertIn("server_record_claims_a_validated_peer", self.codes("success", ev))

    def test_sni_and_roles_agree(self):
        ev = load("success")
        ev["handshakes"][0]["sni"] = ev["handshakes"][1]["sni"] = "example.test"
        self.assertIn("connection_sni_not_the_servers_name", self.codes("success", ev))
        ev = load("success")
        ev["closures"][0]["server_role"] = "origin"
        self.assertIn("connection_server_role_disagrees", self.codes("success", ev))


def commandize(ev):
    """Fixture evidence restated as a command run's, with non-open claims (S4 tests)."""
    ev["run"]["provider"] = "command"
    for k in ("handshakes", "failures", "closures"):
        for c in ev[k]:
            c["source"] = "handshake"
    ev["claims"] = matrix_claims()
    return ev


def matrix_claims():
    """The claims command evidence carries: acceptance/claims-matrix.json, exactly."""
    with open(os.path.join(ROOT, "acceptance", "claims-matrix.json")) as f:
        return json.load(f)["claims"]


def claim(ev, cid):
    return next(c for c in ev["claims"] if c["id"] == cid)


class Claims(unittest.TestCase):
    """S4: each scenario's theorem and implications are claimed; `open` only in fixture evidence;
    a theorem names its premises."""

    def codes(self, case, ev, provider="command"):
        r = run.Run(case, provider)
        run.evaluate(r, json.dumps(ev).encode(), FIXTURE_PROFILE_REVISION)
        self.assertIsNone(r.error, r.error)
        return [x.split(":", 1)[0] for x in r.trace.failures]

    def test_command_evidence_with_its_claims_passes(self):
        for case in cases.CASES:
            with self.subTest(case=case):
                self.assertEqual(self.codes(case, commandize(load(case))), [])

    def test_open_is_only_for_fixtures(self):
        for case in cases.CASES:
            for cid in sorted(cases.REQUIRED_CLAIMS[case]):
                with self.subTest(case=case, claim=cid):
                    ev = commandize(load(case))
                    claim(ev, cid)["status"] = "open"
                    self.assertIn("open_claim_in_command_evidence", self.codes(case, ev))
        # Astra final #13: every emitted claim is checked, not only the required ones.
        ev = commandize(load("success"))
        claim(ev, "H3")["status"] = "open"                           # a claim the case does not need
        self.assertIn("claim_differs_from_matrix", self.codes("success", ev))

    def test_every_emitted_claim_equals_the_matrix(self):
        with open(os.path.join(ROOT, "acceptance", "claims-matrix.json")) as f:
            m = json.load(f)
        self.assertEqual(len(m["claims"]), 28)
        self.assertEqual(m["readme_commit"], "ce1f1f2")
        # The matrix is the table of docs/CLAIMS.md (the README's until it moved), row by row.
        with open(os.path.join(ROOT, "docs", "CLAIMS.md")) as f:
            readme = f.read()
        sec = readme[readme.index("### Claims emitted in integration evidence"):]
        sec = sec[:sec.index("\n## ")]
        table = {}
        for line in sec.splitlines():
            if not line.startswith("| ") or line.startswith("| Id"):
                continue
            ids, status, review, hyps = [c.strip() for c in line.strip("|").split("|")][:4]
            idl = [f"H{i}" for i in range(1, 13)] if ids == "H1–H12" else [x.strip() for x in ids.split(",")]
            for i in idl:
                table[i] = (status, None if review == "—" else review.strip("`"),
                            set() if hyps == "—" else {h.strip() for h in hyps.split(",")})
        self.assertEqual(table, {c["id"]: (c["status"], c.get("review"), set(c.get("hypotheses", [])))
                                 for c in m["claims"]})
        for case in cases.CASES:
            self.assertEqual(self.codes(case, commandize(load(case))), [])
        for edit, code in [
            (lambda ev: ev["claims"].pop(), "claim_missing_from_matrix"),
            (lambda ev: ev["claims"].append({"id": "I-10" if False else "RETRY", "status": "proved"}), "duplicate_claim"),
            (lambda ev: claim(ev, "I-5").update(status="proved"), "claim_differs_from_matrix"),              # stronger
            (lambda ev: claim(ev, "I-3").update(status="tested_only"), "claim_differs_from_matrix"),         # weaker
            (lambda ev: claim(ev, "I-9")["hypotheses"].remove("R-TLS-HIST"), "claim_differs_from_matrix"),
            (lambda ev: claim(ev, "I-2").update(hypotheses=["H-SHA256"]), "claim_differs_from_matrix"),
            (lambda ev: claim(ev, "T5").pop("review"), "claim_differs_from_matrix"),
            (lambda ev: claim(ev, "H1").update(status="reviewed", review="astra-final-2026-12-20"),
             "claim_differs_from_matrix"),
        ]:
            with self.subTest(code=code):
                ev = commandize(load("lost_reply"))
                edit(ev)
                self.assertIn(code, self.codes("lost_reply", ev))
        with mock.patch.dict(cases.CLAIMS_MATRIX, clear=True):
            self.assertIn("claim_not_in_matrix", self.codes("deny", commandize(load("deny"))))

    def test_every_required_claim(self):
        for case in cases.CASES:
            for cid in sorted(cases.REQUIRED_CLAIMS[case]):
                with self.subTest(case=case, claim=cid):
                    ev = commandize(load(case))
                    ev["claims"] = [c for c in ev["claims"] if c["id"] != cid]
                    self.assertIn("required_claim_missing", self.codes(case, ev))

    def test_the_theorem_names_its_premises(self):
        for case in cases.CASES:
            with self.subTest(case=case, defect="proved"):
                ev = commandize(load(case))
                claim(ev, cases.THEOREM[case])["status"] = "proved"
                self.assertIn("theorem_claimed_without_its_premises", self.codes(case, ev))
            for premise in sorted(cases.THEOREM_PREMISES):
                with self.subTest(case=case, missing=premise):
                    ev = commandize(load(case))
                    claim(ev, cases.THEOREM[case])["hypotheses"].remove(premise)
                    self.assertIn("theorem_claimed_without_its_premises", self.codes(case, ev))

    def test_a_reviewed_claim_names_its_review(self):
        ev = commandize(load("deny"))
        self.assertEqual(claim(ev, "I-8")["status"], "reviewed")
        del claim(ev, "I-8")["review"]
        self.assertIn("claim_review_missing_or_misplaced", self.codes("deny", ev))
        ev = commandize(load("deny"))
        claim(ev, "I-3")["review"] = "astra-final-2026-12-20"          # on a proved_given claim
        self.assertIn("claim_review_missing_or_misplaced", self.codes("deny", ev))
        ev = load("deny")
        ev["claims"][0]["review"] = "astra-final-2026-12-20"          # on an open fixture claim
        self.assertIn("claim_review_missing_or_misplaced", self.codes("deny", ev, provider="fixture"))
        ev = commandize(load("deny"))
        claim(ev, "I-8")["review"] = "astra-w0-r1-r2-theorem-rev3"     # the replaced review id
        r = run.Run("deny", "command")
        run.evaluate(r, json.dumps(ev).encode())
        self.assertIn("allowed values", r.error)

    def test_duplicate_claims(self):
        ev = commandize(load("deny"))
        ev["claims"].append(dict(ev["claims"][1]))
        self.assertIn("duplicate_claim", self.codes("deny", ev))


class ExternalObservations(unittest.TestCase):
    """S5 in the evidence: what OpenSSL observed must agree with the profile, the run's root and
    the fingerprint observations."""

    def codes(self, case, ev):
        r = evaluate(case, ev)
        self.assertIsNone(r.error, r.error)
        return [x.split(":", 1)[0] for x in r.trace.failures]

    @staticmethod
    def record(ev, check, target):
        return next(x for x in ev["external_checks"] if (x["check"], x["target"]) == (check, target))

    def test_mismatches(self):
        for case, check, target, edit, code in [
            ("success", "s_client", "cat.test", lambda o: o["chain"][0].update(der_sha256=OTHER),
             "external_chain_differs_from_observations"),
            ("success", "s_client", "example.test", lambda o: o["chain"][1].update(der_sha256=OTHER),
             "external_chain_differs_from_observations"),
            ("success", "s_client", "example.test", lambda o: o["chain"][0].update(public_key_alg="ML-DSA-87"),
             "external_chain_differs_from_observations"),
            ("lost_reply", "verify_chain", "enrolled_chain", lambda o: o["chain"][0].update(der_sha256=OTHER),
             "external_chain_differs_from_observations"),
            ("lost_reply", "verify_chain", "enrolled_chain", lambda o: o.pop("chain"),
             "external_chain_differs_from_observations"),
            ("deny", "s_client", "cat.test", lambda o: o.update(anchor_der_sha256=OTHER), "external_anchor_not_the_run_root"),
            ("deny", "s_client", "cat.test", lambda o: o.update(anchor_spki_sha256=OTHER), "external_anchor_not_the_run_root"),
            ("lost_reply", "verify_chain", "enrolled_chain", lambda o: o.pop("anchor_spki_sha256"),
             "external_anchor_not_the_run_root"),
            ("deny", "s_client", "cat.test", lambda o: o.update(group="0x001d"), "external_negotiation_outside_profile"),
            ("deny", "s_client", "cat.test", lambda o: o.update(cipher_suite="0x1301"), "external_negotiation_outside_profile"),
            ("deny", "s_client", "cat.test", lambda o: o.update(cv_scheme="0x0906"), "external_negotiation_outside_profile"),
            ("deny", "s_client", "cat.test", lambda o: o.pop("alpn"), "external_negotiation_outside_profile"),
            ("deny", "s_client", "cat.test", lambda o: o.pop("verified_name"), "external_verified_name_wrong"),
            ("success", "verify_chain", "enrolled_chain", lambda o: o.update(verified_name="cat.test"),
             "external_verified_name_wrong"),
        ]:
            with self.subTest(case=case, check=check, target=target, code=code):
                ev = load(case)
                edit(self.record(ev, check, target)["observed"])
                self.assertIn(code, self.codes(case, ev))

    def test_the_download_observation_and_the_external_chain_are_one_certificate(self):
        ev = load("lost_reply")
        for o in ev["fingerprint_observations"]:
            o["der_sha256"] = OTHER
        ev["acme"]["orders"][0]["cert_der_sha256"] = OTHER
        found = self.codes("lost_reply", ev)
        self.assertIn("external_chain_differs_from_observations", found)

    def test_shape(self):
        ev = load("deny")
        ev["external_checks"].append(dict(ev["external_checks"][0]))
        self.assertIn("duplicate_external_check", self.codes("deny", ev))
        ev = load("deny")
        ev["external_checks"][0]["target"] = "cat.test"
        self.assertIn("external_check_target_wrong", self.codes("deny", ev))
        ev = load("deny")
        x = self.record(ev, "s_client", "cat.test")
        x["outcome"] = "fail"
        x["observed"]["group"] = "0x001d"          # a failed check is recorded, not compared
        self.assertEqual(self.codes("deny", ev), [])


class OpenSSLChecks(unittest.TestCase):
    """S5 in the launcher, against the real OpenSSL: the version, the mixed-chain recipe, and
    s_client and verify against a live `openssl s_server` on 127.0.0.1 serving the recipe's chain."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="cat-openssl-test-")
        os.chmod(cls.tmp, 0o700)
        cls.chain_dir = os.path.join(cls.tmp, "chain")
        os.makedirs(cls.chain_dir)
        cls.recipe_problems = mixed_chain.recipe(cls.chain_dir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_dir(self, anchor="root.pem"):
        d = tempfile.mkdtemp(dir=self.tmp)
        code = subprocess.run(["openssl", "x509", "-in", os.path.join(self.chain_dir, anchor), "-outform", "DER",
                               "-out", os.path.join(d, "root.der")], capture_output=True).returncode
        self.assertEqual(code, 0)
        return d

    def der_sha256(self, name):
        with open(os.path.join(self.chain_dir, name)) as f:
            return hashlib.sha256(run.pem_certificates(f.read())[0][1]).hexdigest()

    def server(self, *extra):
        """A one-connection `openssl s_server` on 127.0.0.1 serving the recipe's leaf and intermediate."""
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        p = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", "leaf.pem",
                              "-key", "leaf.key", "-cert_chain", "inter.pem", "-naccept", "1", *extra],
                             cwd=self.chain_dir, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, env=mixed_chain.env_for(self.chain_dir))
        # stdin stays open: s_server ends the connection at EOF on its input.
        self.addCleanup(p.wait)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.stdin.close)
        for line in p.stdout:
            if line.startswith(b"ACCEPT"):
                return port
        self.fail("s_server did not start")

    def checked(self, run_dir, port, name="example.test"):
        r = run.Run("success", "command")
        r.external[("version", "openssl")] = {"outcome": "pass"}
        run.openssl_checks(r, run_dir, [(name, port)], {"external_checks": True})
        return r.external[("s_client", name)]

    def test_version_text(self):
        good = "OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)\n"
        self.assertTrue(run.openssl_version_ok(good))
        for bad in ("OpenSSL 3.5.4 1 Oct 2025 (Library: OpenSSL 3.5.4 1 Oct 2025)\n",
                    "OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.0.13 30 Jan 2024)\n",
                    "OpenSSL 3.5.50 27 Jan 2026 (Library: OpenSSL 3.5.50 27 Jan 2026)\n",
                    "LibreSSL 3.5.5\n", ""):
            with self.subTest(text=bad):
                self.assertFalse(run.openssl_version_ok(bad))

    def test_preflight_on_this_host(self):
        r = run.Run("deny", "command")
        run.preflight(r, {"external_checks": True})
        self.assertEqual(r.passed_external, {("version", "openssl"), ("mixed_chain", "openssl")})

    def test_a_failing_recipe_fails_the_mixed_chain_check(self):
        saved = dict(run._PREFLIGHT)
        run._PREFLIGHT.clear()
        try:
            with mock.patch.object(mixed_chain, "run", return_value=["positive verify failed"]):
                r = run.Run("deny", "command")
                run.preflight(r, {"external_checks": True})
            self.assertEqual(r.external[("mixed_chain", "openssl")]["outcome"], "fail")
            self.assertEqual(r.external[("version", "openssl")]["outcome"], "pass")
        finally:
            run._PREFLIGHT.clear()
            run._PREFLIGHT.update(saved)

    def test_no_check_runs_under_another_openssl(self):
        r = run.Run("success", "command")
        r.external[("version", "openssl")] = {"outcome": "fail"}
        run.openssl_checks(r, self.run_dir(), [("example.test", 1)], {"external_checks": True})
        run.verify_chain(r, self.run_dir(), {"external_checks": True})
        self.assertEqual(set(r.external), {("version", "openssl")})

    def test_the_recipe_and_its_controls(self):
        self.assertEqual(self.recipe_problems, [])
        d = tempfile.mkdtemp(dir=self.tmp)
        with mock.patch.object(mixed_chain, "LEAF_EXT", mixed_chain.LEAF_EXT.replace("DNS:example.test", "DNS:cat.test")):
            self.assertTrue(any("positive verify" in p for p in mixed_chain.recipe(d)))

    def test_s_client_observes_the_profile_and_the_chain(self):
        port = self.server("-alpn", "http/1.1", "-groups", "X25519MLKEM768")
        result = self.checked(self.run_dir(), port)
        self.assertEqual(result["outcome"], "pass", result)
        o = result["observed"]
        self.assertEqual({k: o.get(k) for k in cases.NEGOTIATED}, cases.NEGOTIATED)
        self.assertEqual(o["verified_name"], "example.test")
        self.assertEqual(o["anchor_der_sha256"], self.der_sha256("root.pem"))
        # The SPKI TLV, as rattle-pki's TrustAnchor::spki() returns it, computed independently.
        spki = subprocess.run(["openssl", "pkey", "-in", "root.key", "-pubout", "-outform", "DER"], cwd=self.chain_dir,
                              capture_output=True, env=mixed_chain.env_for(self.chain_dir)).stdout
        self.assertEqual(len(spki), 4 + 13 + 4 + 1 + 2592)          # PROFILE.md: the ML-DSA-87 SPKI, 2,614 octets
        self.assertEqual(o["anchor_spki_sha256"], hashlib.sha256(spki).hexdigest())
        self.assertEqual([c["der_sha256"] for c in o["chain"]], [self.der_sha256("leaf.pem"), self.der_sha256("inter.pem")])
        self.assertEqual([(c["public_key_alg"], c["signature_alg"]) for c in o["chain"]],
                         [("ML-DSA-65", "ML-DSA-87"), ("ML-DSA-87", "ML-DSA-87")])

    def test_the_recipe_reports_an_openssl_that_accepts_everything(self):
        # The negative controls: an OpenSSL that accepted another anchor or name would be reported.
        with mock.patch.object(mixed_chain, "_ossl", return_value=(0, "")):
            found = mixed_chain.recipe(tempfile.mkdtemp(dir=self.tmp))
        self.assertTrue(any("another root" in p for p in found), found)
        self.assertTrue(any("wrong host name" in p for p in found), found)
        self.assertTrue(any("algorithms" in p for p in found), found)

    def test_s_client_output_is_read_line_by_line(self):
        # The parser itself, on real s_client output with one fact changed at a time.
        port = self.server("-alpn", "http/1.1", "-groups", "X25519MLKEM768")
        d = self.run_dir()
        anchor = run.run_anchor(d)
        code, out = run.openssl(d, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "example.test",
                                "-CAfile", anchor[0], "-no-CApath", "-no-CAstore", "-verify_return_error",
                                "-verify_hostname", "example.test", "-groups", "X25519MLKEM768", "-sigalgs",
                                "mldsa65:mldsa87", "-alpn", "http/1.1", "-tls1_3", "-ciphersuites",
                                "TLS_AES_256_GCM_SHA384", "-showcerts", timeout=30)
        self.assertEqual(code, 0, out[-500:])
        self.assertTrue(run.parse_s_client(d, out, "example.test", anchor[1])[0])
        for old, new, key in [("Verified peername: example.test", "Verified peername: cat.test", "verified_name"),
                              ("Verification: OK", "Verification error: x", "verified_name"),
                              ("ALPN protocol: http/1.1", "No ALPN negotiated", "alpn"),
                              ("Negotiated TLS1.3 group: X25519MLKEM768", "Negotiated TLS1.3 group: X25519", "group"),
                              ("Peer signature type: mldsa65", "Peer signature type: mldsa87", "cv_scheme"),
                              ("Cipher is TLS_AES_256_GCM_SHA384", "Cipher is TLS_AES_128_GCM_SHA256", "cipher_suite"),
                              ("Protocol: TLSv1.3", "Protocol: TLSv1.2", "version")]:
            with self.subTest(changed=old):
                self.assertIn(old, out)
                ok, observed = run.parse_s_client(d, out.replace(old, new), "example.test", anchor[1])
                self.assertFalse(ok)
                self.assertNotEqual(observed.get(key), dict(cases.NEGOTIATED, verified_name="example.test")[key])
        cut = out.index("-----BEGIN CERTIFICATE-----", out.index("-----END CERTIFICATE-----"))
        ok, observed = run.parse_s_client(d, out[:cut], "example.test", anchor[1])     # one certificate served
        self.assertFalse(ok)
        self.assertNotIn("chain", observed)

    def test_s_client_names_its_connection_by_its_client_port(self):
        # A plain listener records the peer's port; the check's conn_id must be "c" + that port.
        import socket
        import threading
        lst = socket.socket()
        lst.bind(("127.0.0.1", 0))
        lst.listen(1)
        self.addCleanup(lst.close)
        seen = []

        def accept():
            conn, peer = lst.accept()
            seen.append(peer[1])
            conn.close()
        t = threading.Thread(target=accept)
        t.start()
        result = self.checked(self.run_dir(), lst.getsockname()[1], name="cat.test")
        t.join(10)
        self.assertEqual(result["outcome"], "fail")
        self.assertEqual(result["observed"]["conn_id"], f"c{seen[0]}")
        self.assertEqual(result["observed"]["tuple"], {"client_ip": "127.0.0.1", "client_port": seen[0],
                                                       "server_ip": "127.0.0.1", "server_port": lst.getsockname()[1]})

    def test_s_client_fails_without_alpn_or_with_another_anchor_or_name(self):
        port = self.server("-groups", "X25519MLKEM768")                     # the server selects no ALPN
        result = self.checked(self.run_dir(), port)
        self.assertEqual(result["outcome"], "fail")
        self.assertNotIn("alpn", result["observed"])
        port = self.server("-alpn", "http/1.1", "-groups", "X25519MLKEM768")
        self.assertEqual(self.checked(self.run_dir(anchor="other.pem"), port)["outcome"], "fail")
        port = self.server("-alpn", "http/1.1", "-groups", "X25519MLKEM768")
        self.assertEqual(self.checked(self.run_dir(), port, name="cat.test")["outcome"], "fail")

    def test_the_anchor_file_holds_the_runs_root_only(self):
        d = self.run_dir()
        root = os.path.join(d, "root.pem")
        self.assertIsNotNone(run.run_anchor(d))
        with open(os.path.join(self.chain_dir, "other.pem")) as f, open(root, "a") as g:
            g.write(f.read())
        self.assertIsNone(run.run_anchor(d))

    def test_verify_chain_records_the_downloaded_chain(self):
        d = self.run_dir()
        with open(os.path.join(d, "enrolled-chain.pem"), "w") as out:
            for name in ("leaf.pem", "inter.pem"):
                with open(os.path.join(self.chain_dir, name)) as f:
                    out.write(f.read())
        r = run.Run("lost_reply", "command")
        r.external[("version", "openssl")] = {"outcome": "pass"}
        run.verify_chain(r, d, {"external_checks": True})
        result = r.external[("verify_chain", "enrolled_chain")]
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual([c["der_sha256"] for c in result["observed"]["chain"]],
                         [self.der_sha256("leaf.pem"), self.der_sha256("inter.pem")])
        spki = subprocess.run(["openssl", "pkey", "-in", "root.key", "-pubout", "-outform", "DER"], cwd=self.chain_dir,
                              capture_output=True, env=mixed_chain.env_for(self.chain_dir)).stdout
        self.assertEqual(result["observed"]["anchor_spki_sha256"], hashlib.sha256(spki).hexdigest())
        d2 = self.run_dir(anchor="other.pem")
        shutil.copy(os.path.join(d, "enrolled-chain.pem"), d2)
        run.verify_chain(r, d2, {"external_checks": True})
        self.assertEqual(r.external[("verify_chain", "enrolled_chain")]["outcome"], "fail")


class Guards(unittest.TestCase):
    """Mutation check of cases.py: every check has a plant that names it, so neutralising any
    single check makes a test fail (the sweep is described in docs/REPRODUCING.md)."""

    @staticmethod
    def op(ev, operation):
        return next(d for d, _ in pairs(ev) if d["operation"] == operation)["seq"]

    def plants(self):
        def h(ev, cid, obs):
            return next(c for c in ev["handshakes"] if c["conn_id"] == cid and c["observer"] == obs)
        def obs(ev, where):
            return next(o for o in ev["fingerprint_observations"] if o["where"] == where)
        def cred(ev, role):
            return next(c for c in ev["credentials"] if c["role"] == role)
        return [
            ("success", lambda ev: h(ev, "c40001", "client").update(source="handshake"), "connection_source_not_handshake"),
            ("success", lambda ev: ev["handshakes"].append(dict(ev["handshakes"][0])), "duplicate_connection_record"),
            ("success", lambda ev: h(ev, "c40001", "client")["peer"].update(expected="example.test"),
             "client_connection_identity_not_validated"),
            ("success", lambda ev: ev["handshakes"].remove(h(ev, "c40001", "server")),
             "client_connection_without_server_record"),
            ("success", lambda ev: h(ev, "c40001", "server").update(cert_sig_scheme="0x0905"),
             "client_and_server_records_disagree"),
            ("success", lambda ev: ev["http_deliveries"][1].update(seq=1), "http_sequence_not_unique_increasing"),
            ("success", lambda ev: ev["http_responses"][1].update(seq=1), "http_sequence_not_unique_increasing: ca"),
            ("success", lambda ev: ev["http_deliveries"][1].update(conn_id="c40001"),
             "more_than_one_request_per_connection: c40001"),
            ("success", lambda ev: ev["http_responses"][1].update(conn_id="c40001"),
             "more_than_one_request_per_connection: c40001"),
            ("success", lambda ev: ev["run"].update(scenario="deny"), "wrong_scenario"),
            ("success", lambda ev: ev["outcome"].update(result="fail"), "outcome_not_pass_for_case"),
            ("success", lambda ev: ev["run"]["profile"]["deviations"].pop(), "deviations_not_profile_r5"),
            ("success", lambda ev: ev["acme"]["transitions"][1].update(seq=1), "transition_sequence_not_unique_increasing"),
            ("success", lambda ev: ev["acme"]["orders"][0].update(final_status="processing"),
             "order_status_disagrees_with_transitions"),
            ("success", lambda ev: ev["credentials"].remove(cred(ev, "bootstrap_leaf")), "credential_set_wrong"),
            ("success", lambda ev: cred(ev, "bootstrap_leaf").update(dns_names=["example.test"]), "bootstrap_leaf_wrong"),
            ("success", lambda ev: h(ev, "c40001", "client")["peer"].update(leaf_sha256=OTHER),
             "ca_connection_not_authenticated_by_bootstrap_leaf"),
            ("success", lambda ev: ev["enrollment"].update(account_spki_sha256=ev["enrollment"]["generated_leaf_spki_sha256"]),
             "account_key_equals_leaf_key"),
            ("success", lambda ev: [o.update(spki_sha256=OTHER) for o in ev["fingerprint_observations"]],
             "issued_key_is_not_the_generated_key"),
            ("success", lambda ev: cred(ev, "enrolled_leaf").update(public_key_alg="ML-DSA-87"),
             "enrolled_leaf_credential_wrong"),
            ("success", lambda ev: ev["claims"].pop(0), "no_claim_for_theorem"),
            ("success", lambda ev: obs(ev, "health_client_validated").update(der_sha256=OTHER),
             "external_chain_differs_from_observations: example.test"),
            ("success", lambda ev: ev["acme"]["transitions"].append(
                {"seq": 99, "resource": "order", "id": "o2", "from": "none", "to": "pending", "cause": "new_order"}),
             "orphan_order_not_created_or_expired_only: o2"),
            ("success", lambda ev: ev["acme"]["orders"][0].update(identifiers=["cat.test"]), "exactly_one_valid_order"),
            ("success", lambda ev: ev["acme"]["orders"][0].update({k: 0 for k in cases.COUNTERS}),
             "success_counts_not_all_one"),
            ("success", lambda ev: ev["acme"]["orders"][0].update(cert_der_sha256=OTHER), "order_certificate_not_commit"),
            ("success", lambda ev: both(ev, 8, status=403, problem="unauthorized"), "one_delivered_successful_finalize"),
            ("success", lambda ev: both(ev, 8, method="GET"), "finalize_with_wrong_method"),
            ("success", lambda ev: both(ev, 8, resource={"kind": "order", "id": "o2"}), "finalize_not_of_the_finalized_order"),
            ("success", lambda ev: both(ev, 9, resource={"kind": "cert", "id": "k2"}), "download_not_of_the_finalized_order"),
            ("success", lambda ev: ev["health"].update(accepted=False), "health_not_accepted"),
            ("deny", lambda ev: ev["acme"]["orders"][0].update(policy="none"), "no_finalized_order"),
            ("deny", lambda ev: both(ev, 8, status=400, problem="badCSR"), "finalize_not_refused_unauthorized"),
            ("deny", lambda ev: lose(ev, 8), "denial_not_delivered"),
            ("deny", lambda ev: ev["external_checks"][2]["observed"].update(conn_id="c41009"), "external_connection_misnamed"),
            ("deny", lambda ev: ev["external_checks"][2]["observed"].pop("tuple"),
             "external_check_without_connection_identity"),
            ("deny", lambda ev: ev["claims"][0].update(review="astra-final-2026-12-20"),
             "claim_review_missing_or_misplaced"),
            ("deny", lambda ev: both(ev, 8, resource={"kind": "order", "id": "o2"}), "finalize_not_of_the_finalized_order"),
            ("deny", lambda ev: ev["acme"]["issuers"][1].update(acme_sign_actions=1), "intermediate_signed_for_acme_after_deny"),
            ("deny", lambda ev: ev["acme"]["transitions"][-1].update(cause="expiry"), "no_accepted_deny_transition"),
            ("deny", lambda ev: ev["acme"]["transitions"].append(
                {"seq": 99, "resource": "reservation", "id": "r1", "from": "none", "to": "signing", "cause": "reserve"}),
             "reservation_after_deny"),
            ("deny", lambda ev: ev.update(health=load("success")["health"]), "health_after_deny"),
            ("lost_reply", lambda ev: obs(ev, "acme_download").update(der_sha256=OTHER), "recovered_certificate_not_identical"),
            ("lost_reply", lambda ev: ev.update(health=load("success")["health"]), "recovery_endpoint_is_download_not_health"),
        ]

    def test_every_plant_is_refused_by_its_check(self):
        for case, plant, code in self.plants():
            with self.subTest(case=case, code=code):
                ev = load(case)
                plant(ev)
                r = evaluate(case, ev)
                self.assertIsNone(r.error, r.error)
                self.assertTrue(any(x == code or x.startswith(code + ":") or (":" in code and x.startswith(code))
                                    for x in r.trace.failures), (code, r.trace.failures))


class AdapterItemsAndProfileRevision(unittest.TestCase):
    """CR-10: adapter items are never crossed by checked code; the profile revision comes from
    rattle-http/docs/PROFILE.md and an unreadable profile refuses the run."""

    class Passing(run.Run):
        trace_ok = True

    def passing(self, case, crossed):
        r = self.Passing(case, "command")
        r.crossed = dict(crossed)
        r.external = {k: {"outcome": "pass"} for k in cases.REQUIRED_EXTERNAL[case]}
        return r

    def test_adapter_items(self):
        # CR-10 1(c), narrowed by CR-13 (a): only the socket items are adapter observations; the
        # four HTTPS items are proved observations of `cat_https`, crossed by checked code.
        self.assertEqual(cases.ADAPTER_ITEMS, {"ca:socket", "enroll:socket"})
        self.assertEqual(set(cases.HTTPS_PROVED_ITEMS), {"ca:http_server", "enroll:http_client",
                                                         "enroll:http_server_origin", "enroll:health"})
        self.assertFalse(cases.ADAPTER_ITEMS & set(cases.HTTPS_PROVED_ITEMS))
        self.assertLessEqual(cases.ADAPTER_ITEMS | set(cases.HTTPS_PROVED_ITEMS), set(cases.ALL_ITEMS))
        for item in cases.HTTPS_PROVED_ITEMS:
            self.assertEqual(run.expected_crossing(item), "checked", item)
        for case in cases.CASES:
            want = {i: run.expected_crossing(i) for i in cases.ALL_ITEMS}
            self.assertTrue(self.passing(case, want).integration_ok, case)
            for item in sorted(cases.ADAPTER_ITEMS & cases.REQUIRED_ITEMS[case]):
                for kind in ("checked", "not_crossed", "unattested", "fixture"):
                    with self.subTest(case=case, item=item, kind=kind):
                        # A missing (or mislabelled) adapter item fails integration, and an
                        # adapter item is never counted as checked.
                        r = self.passing(case, dict(want, **{item: kind}))
                        self.assertFalse(r.integration_ok)
                        self.assertIn("required items crossed by checked code: "
                                      f"{len(cases.REQUIRED_ITEMS[case] - cases.ADAPTER_ITEMS)}/"
                                      f"{len(cases.REQUIRED_ITEMS[case] - cases.ADAPTER_ITEMS)}", run.report([r]))
            for item in sorted(cases.REQUIRED_ITEMS[case] - cases.ADAPTER_ITEMS):
                with self.subTest(case=case, item=item):
                    self.assertFalse(self.passing(case, dict(want, **{item: "tested_adapter"})).integration_ok)

    def test_summary_lines(self):
        want = {i: run.expected_crossing(i) for i in cases.ALL_ITEMS}
        text = run.report([self.passing("success", want)])
        self.assertIn("  required items crossed by checked code: 28/28\n", text)
        self.assertIn("  required items observed by tested adapter code: 2/2\n", text)
        text = run.report([run.run_fixture("deny")])
        self.assertIn("required items crossed by checked code: 0/19", text)
        self.assertIn("required items observed by tested adapter code: 0/2", text)
        text = run.report([run.run_fixture("lost_reply")])
        self.assertIn("required items crossed by checked code: 0/22", text)
        self.assertIn("required items observed by tested adapter code: 0/2", text)

    def test_a_fixture_claiming_tested_adapter_is_still_a_fixture(self):
        ev = load("success")
        for b in ev["boundaries"]:
            b["crossed_by"] = "tested_adapter"
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "success.json"), "w") as f:
            json.dump(ev, f)
        with mock.patch.object(run, "FIXTURES", d):
            r = run.run_fixture("success")
        self.assertTrue(r.trace_ok)
        self.assertFalse(r.integration_ok)
        self.assertEqual(set(r.crossed.values()), {"fixture"})

    def test_the_profile_revision_is_parsed_from_the_profile(self):
        live = run.profile_revision({})                          # the code root's rattle-http
        self.assertIsInstance(live, int)
        self.assertGreaterEqual(live, 6)
        for n in (6, 7, 12):
            with self.subTest(revision=n):
                code = tempfile.mkdtemp()
                write(os.path.join(code, "rattle-http", "docs", "PROFILE.md"),
                      f"# Phase-1 profile\n\nFrozen by Wave 0, 20 December 2026, **revision {n}** (CR-x).\n")
                self.assertEqual(run.profile_revision({"code_root": code}), n)
        self.assertEqual(load("success")["run"]["profile"]["revision"], FIXTURE_PROFILE_REVISION)

    def test_evidence_must_state_the_profile_revision_the_launcher_read(self):
        # CR-11: the schema bounds the revision; the cases check its exact value against the
        # PROFILE.md reading. A revision other than the profile's, or command evidence evaluated
        # without a reading, is refused.
        for case in cases.CASES:
            with self.subTest(case=case):
                ev = commandize(load(case))
                for read, refused in ((FIXTURE_PROFILE_REVISION, False), (FIXTURE_PROFILE_REVISION + 1, True), (None, True)):
                    r = run.Run(case, "command")
                    run.evaluate(r, json.dumps(ev).encode(), read)
                    self.assertIsNone(r.error, r.error)
                    codes = [x.split(":", 1)[0] for x in r.trace.failures]
                    self.assertEqual("profile_revision_not_profiles" in codes, refused, (read, codes))
        ev = load("deny")
        for good in (1, 6, 7, 999):
            ev["run"]["profile"]["revision"] = good
            validate.validate_bytes(json.dumps(ev).encode(), version=3)
        for bad in (0, 1000, "6", 6.5, True):
            with self.subTest(bad=bad):
                ev["run"]["profile"]["revision"] = bad
                with self.assertRaises(validate.Invalid):
                    validate.validate_bytes(json.dumps(ev).encode(), version=3)

    def test_r_policy_conditions_exactly_the_deny_claims(self):
        # CR-11: THEOREM makes I-D and T5-deny conditional on R-POLICY, and nothing else.
        with_policy = {c["id"] for c in matrix_claims() if "R-POLICY" in c.get("hypotheses", [])}
        self.assertEqual(with_policy, {"I-D", "T5-deny"})

    def test_an_unreadable_profile_refuses_the_run(self):
        os.environ["RATTLE_SLICE"] = SLICE
        self.addCleanup(os.environ.pop, "RATTLE_SLICE", None)
        for text in (None, "# Phase-1 profile\n\nFrozen by Wave 0, revision six.\n", "revision 6\n"):
            with self.subTest(text=text):
                code = tempfile.mkdtemp()
                if text is not None:
                    write(os.path.join(code, "rattle-http", "docs", "PROFILE.md"), text)
                cfg = Launcher.config(Launcher())
                cfg["code_root"] = code
                self.assertIsNone(run.profile_revision(cfg))
                drivers = {role: manifest.verdict_path(cfg, role) for role in ("ca", "enroll")}
                r = run._launch(run.Run("deny", "command"), "deny", cfg, drivers, attested=set(),
                                slice_=SLICE, keep=False)
                self.assertIn("profile_revision_unreadable", r.integration_problems)
                self.assertTrue(r.error.startswith("refused before launch: profile_revision_unreadable"), r.error)
                self.assertEqual(set(r.crossed.values()), {"not_crossed"})
                self.assertIsNone(r.evidence)


class Pin(unittest.TestCase):
    def test_the_pin_is_rattles(self):
        pinned = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
        self.assertEqual(manifest.REQUIRED_COMPILER_SHA256, pinned)
        self.assertEqual(run.REQUIRED_COMPILER_SHA256, pinned)
        with open(os.path.join(ROOT, "acceptance", "command.json")) as f:
            cfg = json.load(f)
        # Publication: rattle-cat is the one checkout bound by revision; the libraries are git pins
        # whose fetched sources the proof scan reads, and only the toolchain is a local override.
        self.assertEqual(cfg["repos"], ["rattle-cat"])
        self.assertEqual(set(cfg["scanned_modules"]), {"rattle_http_shared", "rattle_pki", "rattle_jose", "rattle_tls",
                                                       "rattle_http1", "rattle_sha2"})
        mod = manifest.module({})
        local = [o["module_name"] for o in mod["overrides"] if o["kind"] == "local_path_override"]
        self.assertEqual(local, ["rattle"])
        pinned = {o["module_name"] for o in mod["overrides"] if o["kind"] == "git_override"
                  and manifest.COMMIT.fullmatch(o.get("commit", "")) and manifest.REMOTE.fullmatch(o.get("remote", ""))}
        self.assertTrue(set(cfg["scanned_modules"]) <= pinned)
        # S5's driver packages (Astra F-R2 S3).
        self.assertEqual((cfg["ca"]["target"], cfg["ca"]["verdict"]), ("//app/ca:ca", "bazel-bin/app/ca/ca.verdict"))
        self.assertEqual((cfg["enroll"]["target"], cfg["enroll"]["verdict"]),
                         ("//app/enroll:enroll", "bazel-bin/app/enroll/enroll.verdict"))
        for role in ("ca", "enroll"):         # the verdict path is the target's own (PKG/NAME.verdict)
            self.assertEqual(manifest.target_of({role: {"verdict": cfg[role]["verdict"]}}, role), cfg[role]["target"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
