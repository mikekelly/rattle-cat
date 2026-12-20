#!/usr/bin/env python3
"""Tests of the acceptance harness: python3 -I tests/test_harness.py

Each test plants one defect in a known-good trace, or runs the launcher on drivers that are
not proved builds, and checks that the harness refuses the result. The harness's own checks
are thus evidence that can fail. The seven counterexamples from Astra's Wave 0 review, which
all passed the first harness, are kept here as regression tests.
"""

import copy
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "acceptance"))
sys.path.insert(0, os.path.join(ROOT, "evidence"))

import cases  # noqa: E402
import manifest  # noqa: E402
import run  # noqa: E402
import validate  # noqa: E402

OTHER = hashlib.sha256(b"other").hexdigest()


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


class Schema(unittest.TestCase):
    def invalid(self, ev, fragment=""):
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_bytes(json.dumps(ev).encode())
        self.assertIn(fragment, str(cm.exception))
        return str(cm.exception)

    def test_unknown_key_refused(self):
        ev = load("success")
        ev["connections"][0]["session_ticket"] = "x"
        self.invalid(ev, "unexpected key")

    def test_key_naming_a_secret_refused(self):
        ev = load("success")
        ev["run"]["fixture"]["seed"] = True
        self.invalid(ev, "excluded material")

    def test_diagnostics_do_not_echo_rejected_values(self):
        ev = load("success")
        secret = "f" * 64
        ev["run"]["run_id"] = secret
        message = self.invalid(ev)
        self.assertNotIn(secret, message)

    def test_boolean_is_not_an_integer(self):
        ev = load("success")
        ev["http"][0]["status"] = True
        self.invalid(ev)

    def test_duplicate_keys_refused(self):
        raw = json.dumps(load("deny")).replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1', 1)
        with self.assertRaises(validate.Invalid):
            validate.validate_bytes(raw.encode())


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
        ev["http"], ev["acme"]["transitions"] = [], []
        ev["outcome"]["result"] = "fail"
        self.refused("success", ev)

    def test_2_success_without_ca_credentials_and_with_another_spki(self):
        ev = load("success")
        ev["credentials"] = [c for c in ev["credentials"] if c["role"] == "enrolled_leaf"]
        ev["credentials"][0]["spki_sha256"] = OTHER
        self.refused("success", ev)

    def test_3_deny_with_an_origin_connection(self):
        ev = load("deny")
        ev["connections"].append(dict(ev["connections"][0], conn_id="c49999", server_role="origin",
                                      sni="example.test", identity=dict(ev["connections"][0]["identity"],
                                                                        expected="example.test")))
        self.refused("deny", ev)

    def test_4_lost_reply_without_connections_or_credentials(self):
        ev = load("lost_reply")
        ev["connections"], ev["credentials"] = [], []
        self.refused("lost_reply", ev)

    def test_5_lost_reply_with_get_recovery_out_of_order_and_no_fresh_nonce(self):
        ev = load("lost_reply")
        tail = [h for h in ev["http"] if h["seq"] > 8]
        ev["http"] = [h for h in ev["http"] if h["seq"] <= 8]
        cert, order = tail[2], tail[1]
        for i, h in enumerate((cert, order)):
            h.update(method="GET", seq=9 + i)
            h.pop("post_as_get", None)
            ev["http"].append(h)
        self.refused("lost_reply", ev)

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
        ev = load("success")
        for c in ev["connections"]:
            if c["conn_id"] == ev["health"]["conn_id"]:
                c["outcome"] = "failed"
        self.assertIn("health", self.failures("success", ev))

    def test_classical_group_fails(self):
        ev = load("success")
        ev["connections"][3]["group"] = "0x001d"
        self.assertIn("connection_outside_profile", self.failures("success", ev))

    def test_lost_reply_with_a_refused_second_finalize_from_the_client_fails(self):
        ev = load("lost_reply")
        ev["http"].append({"seq": 12, "conn_id": "c40012", "method": "POST", "route": "/acme/order/{id}/finalize",
                           "status": 403, "problem": "orderNotReady", "post_as_get": False,
                           "version": "HTTP/1.1", "delivered": True})
        ev["connections"] += [dict(c, conn_id="c40012") for c in ev["connections"][:2]]
        self.assertIn("exactly_one_finalize_post_and_it_was_lost", self.failures("lost_reply", ev))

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
        for route in ("/acme/cert/{id}", "/health"):
            ev = load("success")
            for h in ev["http"]:
                if h["route"] == route:
                    h["delivered"] = False
            self.refused("success", ev)

    def test_success_without_non_order_transitions(self):
        ev = load("success")
        ev["acme"]["transitions"] = [t for t in ev["acme"]["transitions"] if t["resource"] == "order"]
        self.refused("success", ev, "missing_lifecycle_transition")

    def test_success_with_another_anchor(self):
        ev = load("success")
        for c in ev["connections"]:
            if "identity" in c:
                c["identity"]["anchor_spki_sha256"] = OTHER
        self.refused("success", ev, "client_anchor_is_not_the_run_root")

    def test_success_with_root_and_intermediate_sharing_a_serial(self):
        ev = load("success")
        for c in ev["credentials"]:
            if c["role"] in ("root", "intermediate"):
                c["serial_hex"] = "01"
        self.refused("success", ev, "h2_serial_reused")

    def test_lost_reply_with_post_or_undelivered_fresh_nonce(self):
        for change in ({"method": "POST"}, {"delivered": False}):
            ev = load("lost_reply")
            for h in ev["http"]:
                if h["route"] == "/acme/new-nonce" and h["seq"] > 8:
                    h.update(change)
            self.refused("lost_reply", ev, "recovery_not_fresh_nonce_then_poll_then_download")

    def test_lost_reply_with_get_finalize_or_denied_valid_order(self):
        ev = load("lost_reply")
        for h in ev["http"]:
            if h["route"] == "/acme/order/{id}/finalize":
                h["method"] = "GET"
        self.refused("lost_reply", ev)
        ev = load("lost_reply")
        ev["acme"]["orders"][0]["policy"] = "deny"
        self.refused("lost_reply", ev)

    def test_acme_order_for_the_reserved_bootstrap_name(self):
        ev = load("success")
        ev["acme"]["orders"].append(dict(ev["acme"]["orders"][0], id="o2", identifiers=["cat.test"],
                                         final_status="pending", policy="none", sign_effects_emitted=0,
                                         sign_actions=0, sign_successes=0, signatures=0, commits=0))
        ev["acme"]["orders"][1].pop("cert_der_sha256", None)
        ev["acme"]["transitions"].append({"seq": 99, "resource": "order", "id": "o2", "from": "none",
                                          "to": "pending", "cause": "new_order"})
        self.refused("success", ev, "h12_acme_order_for_reserved_name")


FAKE_DRIVER = textwrap.dedent('''\
    #!/usr/bin/python3 -I
    # A stand-in driver that follows the launcher protocol and replays a fixture. Not a proved build.
    import json, os, sys, time
    a = dict(zip(sys.argv[1::2], sys.argv[2::2]))
    role, d, token, case = ROLE, a["--run-dir"], a["--token"], a["--case"]
    ev = json.load(open(os.path.join(FIXTURES, case + ".json")))
    items = [b["item"] for b in ev["boundaries"] if b["item"].startswith(role + ":")]
    frag = {"role": role, "token": TOKEN_OVERRIDE or token, "items": items, "fixture": {"entropy": False, "clock": False}}
    for c in ev["connections"]:
        c["source"] = "handshake"
    if role == "ca":
        open(os.path.join(d, "root.der"), "wb").write(b"not a certificate")
        json.dump({"port": 1}, open(os.path.join(d, "ca.ready"), "w"))
        while not os.path.exists(os.path.join(d, "stop")):
            time.sleep(0.05)
        frag.update(connections=[c for c in ev["connections"] if c["observer"] == "server"],
                    credentials=ev["credentials"], acme=ev["acme"], claims=ev["claims"],
                    fingerprint_observations=[o for o in ev["fingerprint_observations"] if o["where"] == "ca_commit"])
    else:
        if case == "success":
            json.dump({"port": 2}, open(os.path.join(d, "origin.ready"), "w"))
            while not os.path.exists(os.path.join(d, "external.done")):
                time.sleep(0.05)
        frag.update(connections=[c for c in ev["connections"] if c["observer"] == "client"], http=ev["http"],
                    enrollment=ev["enrollment"], health=ev["health"], outcome=ev["outcome"],
                    fingerprint_observations=[o for o in ev["fingerprint_observations"] if o["where"] != "ca_commit"])
    json.dump(frag, open(os.path.join(d, role + ".observations.json"), "w"))
    sys.exit(EXIT)
''')


class Launcher(unittest.TestCase):
    def config(self, token_override="", exit_code=0):
        d = tempfile.mkdtemp()
        module = os.path.join(d, "MODULE.bazel")
        with open(module, "w") as f:
            f.write('git_override(\n    module_name = "rattle_mldsa",\n'
                    '    commit = "f36032f396461e2c6e6f765230f46ea36685694d",\n)\n')
        cfg = {"repos": ["rattle-cat"], "external_checks": False, "timeout_s": 60, "module_bazel": module}
        for role in ("ca", "enroll"):
            path = os.path.join(d, f"{role}.verdict")
            with open(path, "w") as f:
                f.write(FAKE_DRIVER.replace("ROLE", repr(role)).replace("FIXTURES", repr(os.path.join(ROOT, "fixtures")))
                        .replace("TOKEN_OVERRIDE", repr(token_override)).replace("EXIT", str(exit_code)))
            os.chmod(path, stat.S_IRWXU)
            cfg[role] = {"verdict": path}
        return cfg

    def setUp(self):
        os.environ["RATTLE_SLICE"] = "8-15"

    def tearDown(self):
        os.environ.pop("RATTLE_SLICE", None)

    def test_unproved_drivers_never_integrate_even_when_the_trace_passes(self):
        for case in cases.CASES:
            r = run.run_command(case, self.config(), keep=False)
            self.assertTrue(r.trace_ok, (case, r.error, r.trace and r.trace.failures))
            self.assertFalse(r.integration_ok)
            self.assertIn("unattested", set(r.crossed.values()))
            self.assertNotIn("checked", set(r.crossed.values()))
            self.assertTrue(any("not_a_bazel_output" in p for p in r.integration_problems))
            self.assertTrue(any("external_check_missing" in p for p in r.integration_problems))

    def test_outside_slice_lock_is_reported(self):
        os.environ.pop("RATTLE_SLICE", None)
        r = run.run_command("deny", self.config(), keep=False)
        self.assertIn("not_run_under_slice_lock", r.integration_problems)

    def test_observations_from_another_run_are_ignored(self):
        r = run.run_command("deny", self.config(token_override="0" * 32), keep=False)
        self.assertFalse(r.integration_ok)
        self.assertTrue(any("not_from_this_run" in p for p in r.integration_problems))
        self.assertEqual(set(r.crossed.values()), {"not_crossed"})

    def test_a_failing_driver_blocks_integration(self):
        r = run.run_command("deny", self.config(exit_code=1), keep=False)
        self.assertTrue(any("driver_exit_status" in p for p in r.integration_problems))
        self.assertFalse(r.integration_ok)

    def test_missing_driver_is_not_built(self):
        cfg = self.config()
        cfg["ca"]["verdict"] = "/nonexistent/ca.verdict"
        r = run.run_command("success", cfg, keep=False)
        self.assertTrue(r.error.startswith("not built"))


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
local_path_override(
    module_name = "rattle_sib",
    path = "../rattle-sib",
)

git_override(
    module_name = "rattle_mldsa",
    commit = "f36032f396461e2c6e6f765230f46ea36685694d",
)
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
    """B4. A stand-in workspace whose layout is the real one: sibling repos under a code root,
    `bazel-bin` a link into an output tree, a Rattle checkout with its compiler. Its drivers are
    stand-ins, so even a fully attested run must never integrate."""

    def setUp(self):
        os.environ["RATTLE_SLICE"] = "8-15"
        self.tmp = tempfile.mkdtemp(prefix="cat-manifest-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        code = self.code = os.path.join(self.tmp, "code")
        self.ws = os.path.join(code, "rattle-cat")
        self.sib = os.path.join(code, "rattle-sib")
        self.rattle = os.path.join(code, "rattle")
        self.out = os.path.join(self.tmp, "output-base", "execroot", "_main", "bazel-out", "k8-fastbuild", "bin")
        write(os.path.join(self.ws, "MODULE.bazel"), STAND_IN_MODULE)
        write(os.path.join(self.ws, "app", "BUILD.bazel"), STAND_IN_APP_BUILD)
        write(os.path.join(self.ws, "app", "lib", "BUILD.bazel"), STAND_IN_LIB_BUILD.format(name="lib"))
        write(os.path.join(self.ws, ".gitignore"), "/bazel-*\n")
        write(os.path.join(self.sib, "lib", "BUILD.bazel"), STAND_IN_LIB_BUILD.format(name="sib"))
        write(os.path.join(self.rattle, "rattle", "build", "rattle"), "a stand-in compiler\n")
        write(os.path.join(self.rattle, ".gitignore"), "/rattle/build/\n")
        write(os.path.join(self.rattle, "README"), "stand-in toolchain checkout\n")
        for repo in (self.ws, self.sib, self.rattle):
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
        text = (script.replace("ROLE", repr(role)).replace("FIXTURES", repr(os.path.join(ROOT, "fixtures")))
                .replace("TOKEN_OVERRIDE", repr("")).replace("EXIT", "0"))
        for path in (os.path.join(self.out, "app", role + ".verdict"), os.path.join(self.out, "app", role)):
            if os.path.exists(path):
                os.chmod(path, stat.S_IRWXU)
            write(path, text)
            os.chmod(path, stat.S_IRUSR | stat.S_IXUSR)

    def config(self):
        return {"workspace": self.ws, "code_root": self.code, "repos": ["rattle-cat", "rattle-sib"],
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
        self.assertIn("manifest_missing", self.problems())
        r = self.assert_never_checked(self.config())
        self.assertIn("manifest_missing", r.integration_problems)

    def test_consistent_manifest_attests_while_stand_ins_still_never_integrate(self):
        manifest.write(self.config())
        self.assertEqual(self.problems(), [])
        with open(os.path.join(self.out, "cat-build-manifest.json")) as f:
            recorded = json.load(f)
        self.assertEqual(recorded["format"], "rattle-cat-build-manifest-v1")
        self.assertEqual([p["package"] for p in recorded["proof"]["packages"]],
                         ["rattle-cat//app", "rattle-cat//app/lib", "rattle-sib//lib"])
        self.assertEqual(recorded["proof"]["violations"], [])
        self.assertEqual(recorded["proof"]["unscanned_modules"], [])
        for case in cases.CASES:
            r = run.run_command(case, self.config(), keep=False)
            self.assertTrue(r.trace_ok, (case, r.error, r.trace and r.trace.failures))
            self.assertIn("checked", set(r.crossed.values()))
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
        # A manifest that matches a build which cannot be attested (here a dirty pin) refuses too.
        write(os.path.join(self.sib, "lib", "edit.rs"), "// an uncommitted edit\n")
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

    def test_dirty_pin(self):
        manifest.write(self.config())
        write(os.path.join(self.sib, "lib", "edit.rs"), "// an uncommitted edit\n")
        found = self.problems()
        self.assertIn("manifest_mismatch revisions", found)
        self.assertIn("manifest_dirty_or_unknown_revisions", found)
        manifest.write(self.config())
        self.assertEqual([p for p in self.problems() if p.startswith("manifest_mismatch")], [])
        self.assertIn("manifest_dirty_or_unknown_revisions", self.problems())
        self.assert_never_checked(self.config())

    def test_new_commit_after_the_build(self):
        manifest.write(self.config())
        write(os.path.join(self.sib, "lib", "edit.rs"), "// committed after the build\n")
        commit_all(self.sib)
        self.assertIn("manifest_mismatch revisions", self.problems())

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
        commit_all(self.sib)
        manifest.write(self.config())
        found = self.problems()
        self.assertIn("manifest_proof_violation proved_false rattle-sib//lib", found)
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
        write(module, STAND_IN_MODULE.replace("f36032f396461e2c6e6f765230f46ea36685694d", "1" * 40))
        commit_all(self.ws)
        found = self.problems()
        self.assertIn("manifest_mismatch module", found)
        self.assert_never_checked(self.config())

    def test_lock_file_after_the_build(self):
        manifest.write(self.config())
        write(os.path.join(self.ws, "MODULE.bazel.lock"), "{}\n")
        self.assertIn("manifest_mismatch module", self.problems())

    def test_local_override_outside_the_pinned_repos(self):
        other = os.path.join(self.code, "rattle-other")
        write(os.path.join(other, "lib", "BUILD.bazel"), STAND_IN_LIB_BUILD.format(name="sib"))
        write(os.path.join(self.ws, "MODULE.bazel"), STAND_IN_MODULE.replace("../rattle-sib", "../rattle-other"))
        commit_all(self.ws)
        manifest.write(self.config())
        self.assertIn("manifest_override_not_revision_pinned rattle_sib", self.problems())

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

    def test_generator_command(self):
        cmd = [sys.executable, "-I", os.path.join(ROOT, "acceptance", "manifest.py"), "--config"]
        cfg_path = os.path.join(self.tmp, "command.json")
        write(cfg_path, json.dumps(self.config()))
        env = {k: v for k, v in os.environ.items() if k != "RATTLE_SLICE"}
        self.assertEqual(subprocess.run(cmd + [cfg_path], env=env, capture_output=True).returncode, 2)
        # In a fresh process the real pin applies, so the stand-in compiler is refused.
        r = subprocess.run(cmd + [cfg_path], env=dict(env, RATTLE_SLICE="8-15"), capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("manifest_compiler_digest_not_pinned", r.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.out, "cat-build-manifest.json")))
        os.chmod(os.path.join(self.out, "app", "ca.verdict"), stat.S_IRWXU)
        os.remove(os.path.join(self.out, "app", "ca.verdict"))
        r = subprocess.run(cmd + [cfg_path], env=dict(env, RATTLE_SLICE="8-15"), capture_output=True)
        self.assertEqual(r.returncode, 3)


class ExactRecovery(unittest.TestCase):
    """Astra's re-review (r2, end of B6): after the lost finalize, P's requests are exactly HEAD
    newNonce, one POST-as-GET of the one order, and one POST-as-GET of its certificate."""

    RECOVERY = "recovery_not_fresh_nonce_then_poll_then_download"
    ONE_ORDER = "lost_reply_not_exactly_one_order"

    def failures(self, ev):
        r = evaluate("lost_reply", ev)
        self.assertIsNone(r.error, r.error)
        return r.trace.failures

    @staticmethod
    def with_http(ev, http):
        for i, h in enumerate(http, 1):
            h["seq"] = i
        ev["http"] = http
        return ev

    def test_the_correct_sequence_passes(self):
        ev = load("lost_reply")
        self.assertEqual(self.failures(ev), [])
        tail = [(h["method"], h["route"]) for h in ev["http"] if h["seq"] > 8]
        self.assertEqual(tail, [("HEAD", "/acme/new-nonce"), ("POST", "/acme/order/{id}"), ("POST", "/acme/cert/{id}")])

    def test_an_extra_intervening_request(self):
        for at, extra in [(9, {"method": "POST", "post_as_get": True, "route": "/acme/authz/{id}"}),
                          (10, {"method": "GET", "route": "/directory"}),
                          (11, {"method": "HEAD", "route": "/acme/new-nonce"}),
                          (11, {"method": "POST", "post_as_get": True, "route": "/acme/order/{id}"}),
                          (12, {"method": "POST", "post_as_get": True, "route": "/acme/cert/{id}"})]:
            with self.subTest(at=at, extra=extra):
                ev = load("lost_reply")
                http = ev["http"]
                h = dict(http[at - 2], status=200, delivered=True, **extra)
                if "post_as_get" not in extra:
                    h.pop("post_as_get", None)
                http.insert(at - 1, h)
                self.assertIn(self.RECOVERY, self.failures(self.with_http(ev, http)))

    def test_a_finalize_after_the_loss(self):
        for at in (9, 10, 11, 12):
            with self.subTest(at=at):
                ev = load("lost_reply")
                http = ev["http"]
                http.insert(at - 1, dict(http[7], delivered=True))
                self.assertIn(self.RECOVERY, self.failures(self.with_http(ev, http)))

    def test_an_undelivered_or_failed_recovery_step(self):
        for seq in (9, 10, 11):
            for change in ({"delivered": False}, {"status": 404}, {"status": 400, "problem": "badNonce"}):
                with self.subTest(seq=seq, change=change):
                    ev = load("lost_reply")
                    ev["http"][seq - 1].update(change)
                    self.assertIn(self.RECOVERY, self.failures(ev))

    def test_the_lost_finalize_must_be_a_successful_plain_post(self):
        # A-R3 S4 (a): each condition violated alone.
        for change, drop, code in [({"post_as_get": True}, (), "lost_finalize_not_a_successful_plain_post"),
                                   ({}, ("post_as_get",), None),
                                   ({"status": 500}, (), "lost_finalize_not_a_successful_plain_post"),
                                   ({"status": 403, "problem": "unauthorized"}, (),
                                    "lost_finalize_not_a_successful_plain_post"),
                                   ({"problem": "serverInternal"}, (), "lost_finalize_not_a_successful_plain_post"),
                                   ({"delivered": True}, (), "exactly_one_finalize_post_and_it_was_lost"),
                                   ({"method": "GET"}, ("post_as_get",), "exactly_one_finalize_post_and_it_was_lost")]:
            with self.subTest(change=change, drop=drop):
                ev = load("lost_reply")
                h = ev["http"][7]
                self.assertEqual(h["route"], "/acme/order/{id}/finalize")
                h.update(change)
                for k in drop:
                    h.pop(k)
                found = self.failures(ev)
                if code is None:      # an absent post_as_get is a plain POST: the control
                    self.assertEqual(found, [])
                else:
                    self.assertIn(code, found)

    def test_the_creating_new_order_is_a_delivered_post_before_the_finalize(self):
        # A-R3 S4 (b): each condition violated alone.
        code = "new_order_not_one_delivered_post_before_finalize"
        for change in ({"delivered": False}, {"status": 200}, {"status": 400, "problem": "badNonce"},
                       {"method": "GET"}):
            with self.subTest(change=change):
                ev = load("lost_reply")
                h = ev["http"][3]
                self.assertEqual(h["route"], "/acme/new-order")
                h.update(change)
                self.assertIn(code, self.failures(ev))
        ev = load("lost_reply")
        http = ev["http"]
        http.append(http.pop(3))     # the newOrder moved after the lost finalize
        self.assertIn(code, self.failures(self.with_http(ev, http)))
        ev = load("lost_reply")
        http = ev["http"]
        http.insert(3, dict(http[3], status=400, problem="badNonce"))   # a second newOrder request
        self.assertIn(code, self.failures(self.with_http(ev, http)))

    def test_a_poll_of_a_different_order(self):
        # Schema v1 names no resource on an HTTP record, so a poll of another order shows as a
        # second order in the run. Each form of it is refused.
        ev = load("lost_reply")
        o2 = dict(ev["acme"]["orders"][0], id="o2", policy="none", final_status="pending", sign_actions=0,
                  sign_effects_emitted=0, sign_successes=0, signatures=0, commits=0)
        o2.pop("cert_der_sha256")
        ev["acme"]["orders"].append(o2)
        self.assertIn(self.ONE_ORDER, self.failures(ev))
        ev = load("lost_reply")
        ev["acme"]["transitions"].append({"seq": 13, "resource": "order", "id": "o2", "from": "none",
                                          "to": "pending", "cause": "new_order"})
        self.assertIn(self.ONE_ORDER, self.failures(ev))
        ev = load("lost_reply")
        http = ev["http"]
        http.insert(4, dict(http[3]))
        self.assertIn(self.ONE_ORDER, self.failures(self.with_http(ev, http)))


class TransitionSequences(unittest.TestCase):
    """A-R3 S5: each case's issued-order transitions, in order, with their causes; the expiry and
    reconcile steps with their fixed causes."""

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


class OrphanOrders(unittest.TestCase):
    """A-R4 S6: a lost newOrder reply leaves an orphan order that is never finalized and expires
    (docs/ACME.md, "newOrder is not idempotent"). Orphans are accepted in success and deny; the
    issued order's sequence is still exact; lost_reply keeps its single-order rule."""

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
        """The case's fixture plus an orphan: its undelivered newOrder (on its own connection),
        its creation right after the account (before the issued order), and its expiry last."""
        ev = load(case)
        http = ev["http"]
        k = next(i for i, h in enumerate(http) if h["route"] == "/acme/new-order")
        http.insert(k, dict(http[k], conn_id="c49999", delivered=False))
        for i, h in enumerate(http, 1):
            h["seq"] = i
        ev["connections"] += [dict(c, conn_id="c49999") for c in ev["connections"] if c["conn_id"] == http[k + 1]["conn_id"]]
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
                                     "final_status": final, "sign_effects_emitted": 0, "sign_actions": 0,
                                     "sign_successes": 0, "signatures": 0, "commits": 0})
        return ev

    def test_an_orphan_created_and_expired_is_accepted_in_success_and_deny(self):
        for case in ("success", "deny"):
            for expire in (True, False):
                with self.subTest(case=case, expire=expire):
                    self.assertEqual(self.failures(case, self.with_orphan(case, expire=expire)), [])

    def test_an_orphan_created_after_the_issued_order_is_accepted(self):
        ev = self.with_orphan("success", at=6)
        self.assertEqual(self.failures("success", ev), [])

    def test_lost_reply_keeps_one_order(self):
        # Schema v1 names no resource on an HTTP record, so with a second order a recovery poll of
        # the orphan would be indistinguishable from a poll of the issued order (A-R4 S6).
        found = self.failures("lost_reply", self.with_orphan("lost_reply"))
        self.assertIn("lost_reply_not_exactly_one_order", found)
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

    def test_an_orphan_with_effects_is_refused(self):
        for case in ("success", "deny"):
            for key in cases.COUNTERS:
                with self.subTest(case=case, counter=key):
                    ev = self.with_orphan(case)
                    ev["acme"]["orders"][-1].update({k: 1 for k in cases.COUNTERS[:cases.COUNTERS.index(key) + 1]})
                    self.assertIn("orphan_order_has_effects", self.failures(case, ev))
            with self.subTest(case=case, certificate=True):
                ev = self.with_orphan(case)
                ev["acme"]["orders"][-1]["cert_der_sha256"] = OTHER
                self.assertIn("orphan_order_has_effects", self.failures(case, ev))

    def test_orphan_resources_must_match_orphan_orders(self):
        ev = self.with_orphan("success")
        ev["acme"]["transitions"] = [t for t in ev["acme"]["transitions"] if t["id"] != "h2"]
        self.assertIn("setup_transitions_wrong", self.failures("success", ev))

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


class Pin(unittest.TestCase):
    def test_the_pin_is_rattles(self):
        pinned = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
        self.assertEqual(manifest.REQUIRED_COMPILER_SHA256, pinned)
        self.assertEqual(run.REQUIRED_COMPILER_SHA256, pinned)
        with open(os.path.join(ROOT, "acceptance", "command.json")) as f:
            self.assertIn("rattle-sha2-sha256", json.load(f)["repos"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
