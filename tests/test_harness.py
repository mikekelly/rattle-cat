#!/usr/bin/env python3
"""Tests of the acceptance harness and the evidence validator: python3 -I tests/test_harness.py

Each test plants one defect in a known-good fixture and checks that the harness refuses it,
so that the harness's checks are themselves evidence that can fail.
"""

import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "acceptance"))
sys.path.insert(0, os.path.join(ROOT, "evidence"))

import cases  # noqa: E402
import run  # noqa: E402
import validate  # noqa: E402


def load(case):
    with open(os.path.join(ROOT, "fixtures", f"{case}.json"), "rb") as f:
        return json.loads(f.read())


def evaluate(case, ev):
    r = run.Run(case, "fixture")
    run.evaluate(r, json.dumps(ev).encode())
    return r


class Fixtures(unittest.TestCase):
    def test_fixtures_have_the_right_shape_and_never_integrate(self):
        for case in cases.CASES:
            r = run.run_fixture(case)
            self.assertTrue(r.trace_ok, (case, r.error, r.trace and r.trace.failures))
            self.assertFalse(r.integration_ok, case)
            self.assertTrue(all(v == "fixture" for v in r.crossed.values()))

    def test_a_fixture_that_claims_checked_boundaries_is_still_a_fixture(self):
        ev = load("success")
        for b in ev["boundaries"]:
            b.update(crossed_by="checked", driver="ca", driver_sha256="0" * 64, verdict_sha256="0" * 64)
        r = evaluate("success", ev)
        run.attest_fixture(r)
        self.assertTrue(r.trace_ok)
        self.assertFalse(r.integration_ok)
        self.assertEqual(set(r.crossed.values()), {"fixture"})
        self.assertTrue(any("ignored" in p for p in r.integration_problems))


class Schema(unittest.TestCase):
    def invalid(self, ev, fragment=""):
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_bytes(json.dumps(ev).encode())
        self.assertIn(fragment, str(cm.exception))

    def test_unknown_key_refused(self):
        ev = load("success")
        ev["connections"][0]["session_ticket"] = "x"
        self.invalid(ev, "unexpected key")

    def test_key_naming_a_secret_refused(self):
        ev = load("success")
        ev["run"]["fixture"]["seed"] = True
        self.invalid(ev, "excluded material")

    def test_long_string_refused(self):
        ev = load("success")
        ev["run"]["run_id"] = "a" * 65
        self.invalid(ev, "longer than")

    def test_boolean_is_not_an_integer(self):
        ev = load("success")
        ev["http"][0]["status"] = True
        self.invalid(ev)

    def test_duplicate_keys_refused(self):
        raw = json.dumps(load("deny"))
        raw = raw.replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1', 1)
        with self.assertRaises(validate.Invalid):
            validate.validate_bytes(raw.encode())

    def test_classical_group_is_representable_but_fails_the_case(self):
        ev = load("success")
        ev["connections"][3]["group"] = "0x001d"
        r = evaluate("success", ev)
        self.assertIn("connection_outside_profile", " ".join(r.trace.failures))


class CaseChecks(unittest.TestCase):
    def failures(self, case, ev):
        r = evaluate(case, ev)
        self.assertIsNone(r.error)
        return " ".join(r.trace.failures)

    def test_deny_with_a_signing_action_fails(self):
        ev = load("deny")
        ev["acme"]["orders"][0].update(sign_effects_emitted=1, sign_actions=1)
        self.assertIn("h8_signing_after_deny", self.failures("deny", ev))

    def test_success_with_two_signings_fails(self):
        ev = load("success")
        ev["acme"]["orders"][0].update(sign_effects_emitted=2, sign_actions=2)
        self.assertIn("h1_more_than_one_signing", self.failures("success", ev))

    def test_success_where_the_origin_serves_another_certificate_fails(self):
        ev = load("success")
        ev["fingerprint_observations"][2]["der_sha256"] = hashlib.sha256(b"other").hexdigest()
        self.assertIn("enrolled_certificate_differs_between_observations", self.failures("success", ev))

    def test_success_where_the_issued_key_is_not_the_generated_key_fails(self):
        ev = load("success")
        ev["enrollment"]["generated_leaf_spki_sha256"] = hashlib.sha256(b"other").hexdigest()
        self.assertIn("issued_key_is_not_the_generated_key", self.failures("success", ev))

    def test_success_without_the_second_server_fails(self):
        ev = load("success")
        ev["health"] = None
        self.assertIn("health_not_accepted", self.failures("success", ev))

    def test_lost_reply_recovered_by_a_second_finalize_fails(self):
        ev = load("lost_reply")
        ev["http"].append({"seq": 12, "conn_id": "c12", "method": "POST", "route": "/acme/order/{id}/finalize",
                           "status": 200, "post_as_get": False, "delivered": True})
        self.assertIn("second_successful_finalize", self.failures("lost_reply", ev))

    def test_lost_reply_with_a_different_recovered_certificate_fails(self):
        ev = load("lost_reply")
        ev["fingerprint_observations"][1]["der_sha256"] = hashlib.sha256(b"other").hexdigest()
        self.assertIn("recovered_certificate_not_identical", self.failures("lost_reply", ev))

    def test_bootstrap_and_enrolled_serial_collision_fails(self):
        ev = load("success")
        for c in ev["credentials"]:
            if c["role"] == "enrolled_leaf":
                c["serial_hex"] = "01"
        self.assertIn("h2_serial_reused", self.failures("success", ev))


class CommandAttestation(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.exe = os.path.join(self.dir, "ca")
        self.verdict = os.path.join(self.dir, "ca.verdict")
        for path, body in ((self.exe, b"driver"), (self.verdict, b"verdict")):
            with open(path, "wb") as f:
                f.write(body)
        self.config = {"drivers": {"ca": {"executable": self.exe, "verdict": self.verdict}}}
        self.sha = (hashlib.sha256(b"driver").hexdigest(), hashlib.sha256(b"verdict").hexdigest())

    def evidence(self, driver_sha):
        ev = load("success")
        ev["run"]["provider"] = "command"
        ev["run"]["fixture"] = {"entropy": False, "clock": False}
        for b in ev["boundaries"]:
            b.update(crossed_by="checked", driver="ca", driver_sha256=driver_sha, verdict_sha256=self.sha[1])
        r = run.Run("success", "command")
        run.evaluate(r, json.dumps(ev).encode())
        return r

    def test_matching_driver_hashes_attest_checked(self):
        r = self.evidence(self.sha[0])
        run.attest_command(r, self.config)
        self.assertEqual(set(r.crossed.values()), {"checked"})
        self.assertTrue(r.integration_ok, r.integration_problems)

    def test_a_driver_that_is_not_the_one_on_disk_is_unattested(self):
        r = self.evidence(hashlib.sha256(b"some other build").hexdigest())
        run.attest_command(r, self.config)
        self.assertEqual(set(r.crossed.values()), {"unattested"})
        self.assertFalse(r.integration_ok)

    def test_fixture_entropy_blocks_integration(self):
        r = self.evidence(self.sha[0])
        r.evidence["run"]["fixture"]["entropy"] = True
        run.attest_command(r, self.config)
        self.assertFalse(r.integration_ok)


if __name__ == "__main__":
    unittest.main(verbosity=1)
