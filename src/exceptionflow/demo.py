"""Replays a realistic 116-day history on a simulated clock so every state, rule and report has real data."""
from __future__ import annotations

import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, List

from .store import Store
from .workflow import Engine, WorkflowError

SUB = "/subscriptions/00000000-0000-0000-0000-0000000000"


class SimClock:
    def __init__(self, start: datetime):
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def at(self, day: int, hour: int = 9) -> None:
        base = datetime(2026, 8, 3, tzinfo=timezone.utc)
        self.now = base + timedelta(days=day, hours=hour)


def run(workdir: Path, log: Callable[[str], None] = print) -> Engine:
    workdir = Path(workdir)
    if (workdir / "data").exists():
        shutil.rmtree(workdir / "data")
    clock = SimClock(datetime(2026, 8, 3, 9, tzinfo=timezone.utc))
    eng = Engine(Store(workdir / "data"), clock=clock)

    def step(day: int, text: str, hour: int = 9) -> None:
        clock.at(day, hour)
        eng.sweep()
        log(f"[day {day:>3}] {text}")

    # 1. Marketing bucket: approved, then renewed once
    step(0, "Amina asks to keep a marketing bucket public behind a CDN")
    r1 = eng.create("dev.amina", policy_id="AWS-S3-001", owner_manager="mgr.david", cloud="aws",
                    scope_type="resource", scope="arn:aws:s3:::acme-marketing-static", environment="prod",
                    data_class="public", internet_exposed=True, requested_days=60, ticket="CHG-10421",
                    justification="Static marketing site served directly while CloudFront OAC migration completes.",
                    remediation_plan="Migrate to CloudFront with Origin Access Control and re-enable Block Public Access.",
                    compensating_controls=["Bucket holds only public assets", "Weekly object-listing review", "Versioning on"])
    eng.submit(r1.id, "dev.amina")
    eng.decide(r1.id, "mgr.david", "owner_manager", "approve", "Marketing launch dependency")
    clock.at(2); eng.decide(r1.id, "sofia.reyes", "security_architect", "approve", "Public-only data confirmed")

    # 2. Vendor RDP: HIGH tier, three approvers, lapses unrenewed
    step(10, "Kofi needs a vendor jump host reachable from the internet")
    r2 = eng.create("dev.kofi", policy_id="AZ-NET-002", owner_manager="mgr.ifeoma", cloud="azure",
                    scope_type="resource_group", scope=f"{SUB}01/resourceGroups/rg-vendor-access", environment="prod",
                    data_class="confidential", internet_exposed=True, requested_days=30, ticket="CHG-10477",
                    justification="Vendor needs RDP to a legacy ERP host for a data migration cut-over weekend.",
                    remediation_plan="Move vendor access to Azure Bastion with JIT; decommission direct RDP.",
                    compensating_controls=["Source IP allow-list to vendor /28", "JIT access via Defender for Cloud",
                                           "Session recording"])
    try:
        eng.submit(r2.id, "dev.kofi")
    except WorkflowError as e:
        log(f"           (engine) {e}")
    eng.decide(r2.id, "mgr.ifeoma", "owner_manager", "approve")
    clock.at(11); eng.decide(r2.id, "tunde.bello", "security_architect", "approve", "IP allow-list verified")
    try:
        eng.decide(r2.id, "tunde.bello", "risk_officer", "approve")
    except WorkflowError as e:
        log(f"           (engine) {e}")
    clock.at(12); eng.decide(r2.id, "grace.okafor", "risk_officer", "approve", "Time-boxed, monitored")

    # 3. GCP key: approved then revoked after an incident
    step(20, "Liu needs a service-account key for a partner integration")
    r3 = eng.create("dev.liu", policy_id="GCP-IAM-001", owner_manager="mgr.sven", cloud="gcp",
                    scope_type="account", scope="projects/partner-integration-prod", environment="prod",
                    data_class="restricted", internet_exposed=False, requested_days=45, ticket="CHG-10512",
                    justification="Partner's legacy SFTP bridge cannot use workload identity federation yet.",
                    remediation_plan="Partner moves to workload identity federation in their Q4 release.",
                    compensating_controls=["Key stored in Secret Manager", "30-day key rotation", "VPC-SC perimeter"])
    eng.submit(r3.id, "dev.liu")
    eng.decide(r3.id, "mgr.sven", "owner_manager", "approve")
    clock.at(21); eng.decide(r3.id, "sofia.reyes", "security_architect", "approve")
    clock.at(23); eng.decide(r3.id, "marcus.lindqvist", "risk_officer", "approve")
    # 4. Low-risk tagging debt
    step(30, "Noor: legacy dev resources lack cost-centre tags")
    r4 = eng.create("dev.noor", policy_id="ALL-TAG-001", owner_manager="mgr.david", cloud="azure",
                    scope_type="resource_group", scope=f"{SUB}02/resourceGroups/rg-legacy-dev", environment="dev",
                    data_class="internal", internet_exposed=False, requested_days=120,
                    justification="Legacy sandbox resources are scheduled for deletion; retagging is wasted effort.",
                    remediation_plan="Delete resource group after the December freeze.")
    eng.submit(r4.id, "dev.noor"); eng.decide(r4.id, "mgr.david", "owner_manager", "approve")

    step(40, "Secret scanning finds the key in a public repo: revoked")
    eng.revoke(r3.id, "helen.park", "Key exposed in public repository (incident INC-3381)")

    # 5. Rejected HIGH request
    step(45, "Kofi asks for public network access on a restricted-data storage account")
    r5 = eng.create("dev.kofi", policy_id="AZ-STG-001", owner_manager="mgr.ifeoma", cloud="azure",
                    scope_type="account", scope=f"{SUB}01", environment="prod", data_class="restricted",
                    internet_exposed=True, requested_days=45,
                    justification="Reporting tool cannot reach the private endpoint from the partner network.",
                    remediation_plan="Add the partner network to the private DNS zone.",
                    compensating_controls=["Storage firewall allow-list"])
    eng.submit(r5.id, "dev.kofi"); eng.decide(r5.id, "mgr.ifeoma", "owner_manager", "approve")
    clock.at(46); eng.decide(r5.id, "tunde.bello", "security_architect", "approve")
    clock.at(47); eng.decide(r5.id, "grace.okafor", "risk_officer", "reject",
                             "Restricted data plus internet exposure; private endpoint DNS is a two-week fix.")

    # 6. Non-waivable control
    step(50, "Someone asks to waive root-account MFA")
    try:
        eng.create("dev.amina", policy_id="AWS-IAM-002", owner_manager="mgr.david", cloud="aws", scope_type="account",
                   scope="aws:acct:111122223333", environment="prod", data_class="restricted", internet_exposed=False,
                   requested_days=30, justification="x", remediation_plan="x")
    except WorkflowError as e:
        log(f"           (engine) {e}")

    # 9. Renewal of #1 + stalled review
    step(58, "Amina opens a renewal for the marketing bucket")
    r1b = eng.renew(r1.id, "dev.amina", days=60,
                    justification="CloudFront migration slipped; origin access control is in test.")
    eng.submit(r1b.id, "dev.amina"); eng.decide(r1b.id, "mgr.david", "owner_manager", "approve")
    clock.at(60); eng.decide(r1b.id, "sofia.reyes", "security_architect", "approve", "One renewal only")
    # 7. Low-risk location exception
    step(70, "ML research needs a non-approved GCP region")
    r7 = eng.create("dev.liu", policy_id="GCP-LOC-003", owner_manager="mgr.sven", cloud="gcp", scope_type="account",
                    scope="folders/ml-research", environment="staging", data_class="internal", internet_exposed=False,
                    requested_days=90, justification="GPU capacity is only available in a non-approved region this quarter.",
                    remediation_plan="Return to approved region when capacity is released in Q1.")
    eng.submit(r7.id, "dev.liu"); clock.at(72); eng.decide(r7.id, "mgr.sven", "owner_manager", "approve")

    # 8. CMK exception, remediated early
    step(80, "Data lake raw zone temporarily on provider-managed keys")
    r8 = eng.create("dev.amina", policy_id="ALL-ENC-002", owner_manager="mgr.david", cloud="aws",
                    scope_type="resource", scope="arn:aws:s3:::acme-datalake-raw", environment="prod",
                    data_class="confidential", internet_exposed=False, requested_days=90,
                    justification="KMS key policy rollout is blocked behind the quarterly change freeze.",
                    remediation_plan="Create CMK and re-encrypt objects with a batch job after the freeze.",
                    compensating_controls=["Bucket policy restricts to data-platform role", "Access logging on"])
    eng.submit(r8.id, "dev.amina"); eng.decide(r8.id, "mgr.david", "owner_manager", "approve")
    clock.at(81); eng.decide(r8.id, "tunde.bello", "security_architect", "approve")
    step(100, "Stalled: SSH from the internet on a staging bastion")
    r9 = eng.create("dev.kofi", policy_id="AWS-NET-003", owner_manager="mgr.ifeoma", cloud="aws",
                    scope_type="resource", scope="arn:aws:ec2:eu-west-1:111122223333:security-group/sg-0a1b2c3d",
                    environment="staging", data_class="internal", internet_exposed=True, requested_days=30,
                    justification="Contractor needs SSH to staging while the SSM Session Manager rollout finishes.",
                    remediation_plan="Replace with SSM Session Manager.", compensating_controls=["Allow-list contractor IP"])
    eng.submit(r9.id, "dev.kofi"); eng.decide(r9.id, "mgr.ifeoma", "owner_manager", "approve")

    step(105, "Amina completes the CMK migration and closes the exception")
    eng.close(r8.id, "dev.amina", "AWS Config rule compliant; KMS key alias/datalake-raw; ticket CHG-11002")

    # 10. Draft + withdrawn
    step(112, "Liu starts, but never submits, a bucket exception")
    eng.create("dev.liu", policy_id="AWS-S3-001", owner_manager="mgr.sven", cloud="aws", scope_type="resource",
               scope="arn:aws:s3:::acme-dev-scratch", environment="dev", data_class="internal", internet_exposed=False,
               requested_days=14, justification="Scratch bucket for a demo; may need public read temporarily.",
               remediation_plan="Delete after demo.")
    step(114, "Noor withdraws a DR-test region request")
    r11 = eng.create("dev.noor", policy_id="AZ-LOC-003", owner_manager="mgr.david", cloud="azure",
                     scope_type="resource_group", scope=f"{SUB}02/resourceGroups/rg-dr-test", environment="dev",
                     data_class="internal", internet_exposed=False, requested_days=14,
                     justification="DR test in a non-EU region, later cancelled by the programme.",
                     remediation_plan="Not applicable after withdrawal.")
    eng.withdraw(r11.id, "dev.noor")

    clock.at(116, 10)
    eng.sweep()
    log(f"[day 116] today: {clock.now:%Y-%m-%d}")
    return eng
