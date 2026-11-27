import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from exceptionflow import risk  # noqa: E402
from exceptionflow.enforce import azure_exemptions, emit_all, gate, opa_data  # noqa: E402
from exceptionflow.report import dashboard, markdown  # noqa: E402
from exceptionflow.store import Store  # noqa: E402
from exceptionflow.workflow import Engine, WorkflowError  # noqa: E402


class Clock:
    def __init__(self):
        self.now = datetime(2026, 11, 1, 9, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


BASE = dict(policy_id="AWS-S3-001", owner_manager="mgr", cloud="aws", scope_type="resource",
            scope="arn:aws:s3:::bucket-a", environment="prod", data_class="public", internet_exposed=True,
            justification="Static site served from the bucket while the CDN migration completes.",
            remediation_plan="Move behind CloudFront", requested_days=30,
            compensating_controls=["Public-only data"])


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = Clock()
        self.eng = Engine(Store(self.tmp.name), clock=self.clock)

    def tearDown(self):
        self.tmp.cleanup()

    def active(self, **over):
        r = self.eng.create("dev", **{**BASE, **over})
        self.eng.submit(r.id, "dev")
        for role in list(r.required_roles):
            who = "mgr" if role == "owner_manager" else {"security_architect": "sofia.reyes",
                                                         "risk_officer": "grace.okafor", "ciso": "helen.park"}[role]
            self.eng.decide(r.id, who, role, "approve")
        return r


class RiskTests(Base):
    def test_score_bounds_and_tiers(self):
        self.assertEqual(risk.score(5, "prod", "restricted", "org", True)[0], 100)
        self.assertEqual(risk.tier_for(100, self.eng.tiers), "CRITICAL")
        self.assertEqual(risk.tier_for(0, self.eng.tiers), "LOW")
        self.assertEqual(risk.tier_for(49, self.eng.tiers), "MEDIUM")
        self.assertEqual(risk.tier_for(50, self.eng.tiers), "HIGH")

    def test_dev_is_cheaper_than_prod(self):
        dev = risk.score(4, "dev", "internal", "resource", False)[0]
        prod = risk.score(4, "prod", "internal", "resource", False)[0]
        self.assertLess(dev, prod)


class LifecycleTests(Base):
    def test_happy_path_activates_after_all_roles(self):
        r = self.eng.create("dev", **BASE)
        self.eng.submit(r.id, "dev")
        self.assertEqual(r.tier, "MEDIUM")
        self.eng.decide(r.id, "mgr", "owner_manager", "approve")
        self.assertEqual(r.state, "IN_REVIEW")
        self.eng.decide(r.id, "sofia.reyes", "security_architect", "approve")
        self.assertEqual(r.state, "ACTIVE")
        self.assertEqual(r.expires_at, "2026-12-01T09:00:00Z")

    def test_non_waivable_policy_is_refused_and_logged(self):
        with self.assertRaises(WorkflowError):
            self.eng.create("dev", **{**BASE, "policy_id": "AWS-IAM-002"})
        self.assertEqual(self.eng.store.audit_entries()[-1]["action"], "create_refused")

    def test_requester_cannot_approve_own_request(self):
        r = self.eng.create("dev", **{**BASE, "owner_manager": "mgr"})
        self.eng.submit(r.id, "dev")
        with self.assertRaises(WorkflowError):
            self.eng.decide(r.id, "dev", "owner_manager", "approve")

    def test_owner_manager_cannot_be_requester(self):
        with self.assertRaises(WorkflowError):
            self.eng.create("dev", **{**BASE, "owner_manager": "dev"})

    def test_wrong_role_and_double_duty_rejected(self):
        r = self.eng.create("dev", **{**BASE, "scope_type": "resource_group", "data_class": "confidential"})
        self.eng.submit(r.id, "dev")
        self.assertEqual(r.tier, "HIGH")
        with self.assertRaises(WorkflowError):
            self.eng.decide(r.id, "sofia.reyes", "risk_officer", "approve")  # lacks the role
        self.eng.decide(r.id, "mgr", "owner_manager", "approve")
        self.eng.decide(r.id, "sofia.reyes", "security_architect", "approve")
        with self.assertRaises(WorkflowError):
            self.eng.decide(r.id, "sofia.reyes", "risk_officer", "approve")

    def test_critical_tier_needs_four_roles_and_short_window(self):
        r = self.active(scope_type="account", data_class="confidential", requested_days=14)
        self.assertEqual((r.tier, r.risk_score), ("CRITICAL", 81))
        self.assertEqual(sorted(r.approved_roles()),
                         ["ciso", "owner_manager", "risk_officer", "security_architect"])
        self.assertEqual(r.state, "ACTIVE")

    def test_duration_cap_and_compensating_controls_enforced(self):
        r = self.eng.create("dev", **{**BASE, "requested_days": 400})
        with self.assertRaises(WorkflowError):
            self.eng.submit(r.id, "dev")
        r2 = self.eng.create("dev", **{**BASE, "compensating_controls": []})
        with self.assertRaises(WorkflowError):
            self.eng.submit(r2.id, "dev")

    def test_zero_day_exceptions_refused(self):
        with self.assertRaises(WorkflowError):
            self.eng.create("dev", **{**BASE, "requested_days": 0})

    def test_rejection_needs_comment_and_is_terminal(self):
        r = self.eng.create("dev", **BASE)
        self.eng.submit(r.id, "dev")
        with self.assertRaises(WorkflowError):
            self.eng.decide(r.id, "mgr", "owner_manager", "reject", "")
        self.eng.decide(r.id, "mgr", "owner_manager", "reject", "No business case")
        self.assertEqual(r.state, "REJECTED")
        with self.assertRaises(WorkflowError):
            self.eng.decide(r.id, "sofia.reyes", "security_architect", "approve")

    def test_sweep_expires_and_warns(self):
        r = self.active()
        self.clock.now += timedelta(days=25)
        self.assertEqual(self.eng.sweep(), [])
        att = self.eng.attention()
        self.assertEqual(att["expiring"][0]["id"], r.id)
        self.clock.now += timedelta(days=6)
        self.assertEqual(self.eng.sweep(), [r.id])
        self.assertEqual(r.state, "EXPIRED")

    def test_stale_review_flagged(self):
        r = self.eng.create("dev", **BASE)
        self.eng.submit(r.id, "dev")
        self.clock.now += timedelta(days=11)
        self.assertEqual(self.eng.attention()["stale_reviews"][0]["id"], r.id)

    def test_revoke_requires_privileged_role(self):
        r = self.active()
        with self.assertRaises(WorkflowError):
            self.eng.revoke(r.id, "dev", "because")
        self.eng.revoke(r.id, "helen.park", "incident")
        self.assertEqual(r.state, "REVOKED")

    def test_renewal_supersedes_parent_and_respects_limit(self):
        r = self.active()
        n1 = self.eng.renew(r.id, "dev", 30, "Migration slipped by a sprint; CDN origin access still in test.")
        self.eng.submit(n1.id, "dev")
        self.eng.decide(n1.id, "mgr", "owner_manager", "approve")
        self.eng.decide(n1.id, "sofia.reyes", "security_architect", "approve")
        self.assertEqual(r.state, "CLOSED")
        n2 = self.eng.renew(n1.id, "dev", 30, "Second renewal with an updated rollout date and owner sign-off.")
        self.eng.submit(n2.id, "dev")
        self.eng.decide(n2.id, "mgr", "owner_manager", "approve")
        self.eng.decide(n2.id, "sofia.reyes", "security_architect", "approve")
        with self.assertRaises(WorkflowError):  # MEDIUM allows 2 renewals
            self.eng.renew(n2.id, "dev", 30, "Third renewal attempt should be turned away by the matrix.")

    def test_renewal_grace_window(self):
        r = self.active()
        self.clock.now += timedelta(days=45)
        self.eng.sweep()
        self.assertEqual(r.state, "EXPIRED")
        with self.assertRaises(WorkflowError):
            self.eng.renew(r.id, "dev", 30, "Too late: the seven-day grace period has already passed.")

    def test_close_needs_evidence(self):
        r = self.active()
        with self.assertRaises(WorkflowError):
            self.eng.close(r.id, "dev", "")
        self.eng.close(r.id, "dev", "scan green")
        self.assertEqual(r.state, "CLOSED")


class AuditTests(Base):
    def test_chain_intact_then_tamper_detected(self):
        self.active()
        self.assertTrue(self.eng.store.verify_audit()[0])
        path = self.eng.store.audit_path
        lines = path.read_text().splitlines()
        entry = json.loads(lines[2]); entry["actor"] = "mallory"
        lines[2] = json.dumps(entry, sort_keys=True)
        path.write_text("\n".join(lines) + "\n")
        ok, msg = self.eng.store.verify_audit()
        self.assertFalse(ok)
        self.assertIn("modified", msg)

    def test_deleted_entry_detected(self):
        self.active()
        path = self.eng.store.audit_path
        lines = path.read_text().splitlines()
        del lines[1]
        path.write_text("\n".join(lines) + "\n")
        self.assertFalse(self.eng.store.verify_audit()[0])

    def test_registry_persists(self):
        r = self.active()
        again = Engine(Store(self.tmp.name), clock=self.clock)
        self.assertEqual(again.store.requests[r.id].state, "ACTIVE")
        self.assertEqual(again.store.next_id(2026), "EXC-2026-0002")


class EnforcementTests(Base):
    def test_gate_passes_only_for_active_unexpired_in_scope(self):
        r = self.active()
        findings = [{"policy_id": "AWS-S3-001", "scope": "arn:aws:s3:::bucket-a/obj"},
                    {"policy_id": "AWS-S3-001", "scope": "arn:aws:s3:::other"},
                    {"policy_id": "AZ-STG-001", "scope": "arn:aws:s3:::bucket-a"}]
        res = gate(self.eng, findings)
        self.assertEqual([c["exception_id"] for c in res["covered"]], [r.id])
        self.assertEqual(len(res["blocked"]), 2)
        self.clock.now += timedelta(days=31)
        self.assertEqual(len(gate(self.eng, findings)["blocked"]), 3)  # lapsed even before sweep runs

    def test_azure_exemption_shape(self):
        r = self.active(policy_id="AZ-STG-001", cloud="azure", scope="/subscriptions/x/resourceGroups/rg",
                        scope_type="resource_group", data_class="internal", internet_exposed=False)
        ex = azure_exemptions(self.eng)[0]
        self.assertEqual(ex["type"], "Microsoft.Authorization/policyExemptions")
        self.assertEqual(ex["properties"]["exemptionCategory"], "Mitigated")
        self.assertEqual(ex["properties"]["expiresOn"], r.expires_at)

    def test_emit_writes_all_targets(self):
        self.active()
        with tempfile.TemporaryDirectory() as out:
            counts = emit_all(self.eng, Path(out))
            self.assertEqual(counts["aws"], 1)
            self.assertTrue((Path(out) / "opa" / "exceptions.json").exists())
        self.assertEqual(len(opa_data(self.eng)["exceptions"]), 1)

    def test_only_active_are_emitted(self):
        r = self.eng.create("dev", **BASE)
        self.eng.submit(r.id, "dev")
        self.assertEqual(opa_data(self.eng)["exceptions"], [])


class ReportTests(Base):
    def test_reports_render(self):
        self.active()
        self.assertIn("Policy Exception Register", markdown(self.eng))
        self.assertIn("<table>", dashboard(self.eng))

    def test_dashboard_escapes_html(self):
        self.active(scope="arn:aws:s3:::<script>alert(1)</script>")
        self.assertNotIn("<script>alert(1)</script>", dashboard(self.eng))


if __name__ == "__main__":
    unittest.main()
