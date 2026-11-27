"""Turn ACTIVE exceptions into native, time-boxed exemptions for each cloud and for OPA.

The registry is the single source of truth; these emitters are one-way projections.
Re-run `emit` after every change (or on a schedule) and apply the output through your normal pipeline.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from .models import ExceptionRequest
from .workflow import Engine, parse


def _active(engine: Engine) -> List[ExceptionRequest]:
    return [r for r in engine.store.requests.values() if r.state == "ACTIVE"]


def _desc(r: ExceptionRequest) -> str:
    return f"{r.id} | {r.tier} | owner {r.owner_manager} | remediation: {r.remediation_plan}"[:512]


def azure_exemptions(engine: Engine) -> List[Dict[str, Any]]:
    out = []
    for r in _active(engine):
        if r.cloud != "azure":
            continue
        pol = engine.cfg["policies"][r.policy_id]
        mitigated = bool(r.compensating_controls)
        out.append({
            "type": "Microsoft.Authorization/policyExemptions",
            "apiVersion": "2022-07-01-preview",
            "name": r.id.lower(),
            "scope": r.scope,
            "properties": {
                "policyAssignmentId": pol["enforcement"]["ref"],
                "exemptionCategory": "Mitigated" if mitigated else "Waiver",
                "displayName": f"{r.id}: {pol['title']}"[:128],
                "description": _desc(r),
                "expiresOn": r.expires_at,
                "metadata": {"exceptionId": r.id, "tier": r.tier, "requester": r.requester},
            },
        })
    return out


def aws_manifest(engine: Engine) -> Dict[str, Any]:
    """Consumed by a Config-rule exclusion step and by an SCP condition built from `exempt_arns`."""
    rules: Dict[str, List[Dict[str, Any]]] = {}
    for r in _active(engine):
        if r.cloud != "aws":
            continue
        ref = engine.cfg["policies"][r.policy_id]["enforcement"]["ref"]
        rules.setdefault(ref, []).append({"exception_id": r.id, "resource": r.scope,
                                          "expires_at": r.expires_at, "tier": r.tier})
    scp_hint = {rule: {"Condition": {"ArnNotLike": {"aws:ResourceArn": [e["resource"] for e in items]}}}
                for rule, items in rules.items()}
    return {"config_rule_exclusions": rules, "scp_condition_hints": scp_hint}


def gcp_bindings(engine: Engine) -> List[Dict[str, Any]]:
    """GCP org-policy conditions can only match tags, not time. So an exception is a tag binding, and the
    scheduled sweeper REMOVES the binding at `remove_binding_after`. Expiry is enforced by removal."""
    out = []
    for r in _active(engine):
        if r.cloud != "gcp":
            continue
        pol = engine.cfg["policies"][r.policy_id]
        out.append({
            "exception_id": r.id,
            "constraint": pol["enforcement"]["ref"],
            "tag_key": "exceptions/exception-id",
            "tag_value": r.id,
            "bind_to": r.scope,
            "org_policy_rule": {"condition": {"expression": f"resource.matchTag('exceptions/exception-id', '{r.id}')"},
                                "enforce": False},
            "remove_binding_after": r.expires_at,
        })
    return out


def opa_data(engine: Engine) -> Dict[str, Any]:
    return {"exceptions": [
        {"id": r.id, "policy_id": r.policy_id, "scope": r.scope, "cloud": r.cloud,
         "expires_at": r.expires_at, "tier": r.tier} for r in _active(engine)]}


def emit_all(engine: Engine, out: Path) -> Dict[str, int]:
    out = Path(out)
    (out / "azure").mkdir(parents=True, exist_ok=True)
    (out / "aws").mkdir(exist_ok=True)
    (out / "gcp").mkdir(exist_ok=True)
    (out / "opa").mkdir(exist_ok=True)
    az = azure_exemptions(engine)
    for e in az:
        (out / "azure" / f"{e['name']}.json").write_text(json.dumps(e, indent=2))
    aws = aws_manifest(engine)
    (out / "aws" / "exemption-manifest.json").write_text(json.dumps(aws, indent=2))
    gcp = gcp_bindings(engine)
    (out / "gcp" / "tag-bindings.json").write_text(json.dumps(gcp, indent=2))
    opa = opa_data(engine)
    (out / "opa" / "exceptions.json").write_text(json.dumps(opa, indent=2))
    return {"azure": len(az), "aws": sum(len(v) for v in aws["config_rule_exclusions"].values()),
            "gcp": len(gcp), "opa": len(opa["exceptions"])}


def gate(engine: Engine, findings: List[Dict[str, str]]) -> Dict[str, List[Dict[str, Any]]]:
    """CI/CD gate. `findings` = [{policy_id, scope}]. A finding passes only if an ACTIVE, unexpired exception
    for the same policy covers the scope (exact match or path prefix)."""
    now = engine.clock()
    covered, blocked = [], []
    for f in findings:
        hit = next((r for r in _active(engine)
                    if r.policy_id == f["policy_id"] and f["scope"].startswith(r.scope)
                    and parse(r.expires_at) > now), None)  # type: ignore[arg-type]
        (covered if hit else blocked).append({**f, "exception_id": hit.id if hit else None})
    return {"covered": covered, "blocked": blocked}
