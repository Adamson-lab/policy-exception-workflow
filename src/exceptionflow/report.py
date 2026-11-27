"""Executive reporting: a Markdown pack for auditors and a self-contained HTML dashboard for the board."""
from __future__ import annotations

import html
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

from .workflow import Engine, parse


def metrics(engine: Engine) -> Dict[str, Any]:
    reqs = list(engine.store.requests.values())
    now = engine.clock()
    active = [r for r in reqs if r.state == "ACTIVE"]
    decided = [r for r in reqs if r.state in ("ACTIVE", "REJECTED", "EXPIRED", "REVOKED", "CLOSED") and r.submitted_at]
    approved = [r for r in reqs if r.activated_at]
    rejected = [r for r in reqs if r.state == "REJECTED"]
    lead = [(parse(r.activated_at) - parse(r.submitted_at)).total_seconds() / 86400  # type: ignore[arg-type]
            for r in approved]
    att = engine.attention()
    return {
        "as_of": now.strftime("%Y-%m-%d"),
        "total": len(reqs),
        "by_state": dict(Counter(r.state for r in reqs)),
        "active_by_tier": dict(Counter(r.tier for r in active)),
        "active_by_cloud": dict(Counter(r.cloud for r in active)),
        "top_policies": Counter(r.policy_id for r in reqs).most_common(5),
        "approval_rate": round(100 * len(approved) / len(decided), 1) if decided else 0.0,
        "rejected": len(rejected),
        "avg_days_to_approve": round(sum(lead) / len(lead), 1) if lead else 0.0,
        "renewals": sum(1 for r in reqs if r.parent_id),
        "expiring": att["expiring"],
        "stale_reviews": att["stale_reviews"],
        "audit_ok": engine.store.verify_audit(),
    }


def markdown(engine: Engine) -> str:
    m = metrics(engine)
    pols = engine.cfg["policies"]
    L: List[str] = [f"# Policy Exception Register: {m['as_of']}", "",
                    f"**{m['total']}** requests on record, **{m['by_state'].get('ACTIVE', 0)}** active, "
                    f"approval rate **{m['approval_rate']}%**, mean time to approve **{m['avg_days_to_approve']} days**.",
                    f"Audit chain: {'OK' if m['audit_ok'][0] else 'FAILED'}: {m['audit_ok'][1]}", "",
                    "## Active exceptions", "",
                    "| ID | Tier | Score | Policy | Scope | Owner | Expires | Compensating controls |",
                    "|---|---|---|---|---|---|---|---|"]
    for r in sorted((r for r in engine.store.requests.values() if r.state == "ACTIVE"), key=lambda r: r.expires_at):
        L.append(f"| {r.id} | {r.tier} | {r.risk_score} | {r.policy_id} | `{r.scope}` | {r.owner_manager} | "
                 f"{r.expires_at[:10]} | {'; '.join(r.compensating_controls) or '-'} |")
    L += ["", "## Needs attention", ""]
    if not (m["expiring"] or m["stale_reviews"]):
        L.append("Nothing outstanding.")
    for e in m["expiring"]:
        L.append(f"- **{e['id']}** expires in {e['days_left']} days (requester {e['requester']}, {e['policy_id']})")
    for s in m["stale_reviews"]:
        L.append(f"- **{s['id']}** waiting {s['days_waiting']} days for: {', '.join(s['pending_roles'])}")
    L += ["", "## Most-excepted policies", ""]
    for pid, n in m["top_policies"]:
        L.append(f"- {pid} ({pols[pid]['title']}): {n}")
    L += ["", "## Full history", "", "| ID | State | Tier | Policy | Requester | Created |", "|---|---|---|---|---|---|"]
    for r in sorted(engine.store.requests.values(), key=lambda r: r.id):
        L.append(f"| {r.id} | {r.state} | {r.tier or '-'} | {r.policy_id} | {r.requester} | {r.created_at[:10]} |")
    return "\n".join(L) + "\n"


def _bars(counts: Dict[str, int], palette: Dict[str, str]) -> str:
    total = max(sum(counts.values()), 1)
    rows = []
    for k, v in sorted(counts.items(), key=lambda kv: -kv[1]):
        pct = 100 * v / total
        rows.append(f'<div class="row"><span class="lbl">{html.escape(str(k))}</span>'
                    f'<span class="bar"><i style="width:{pct:.0f}%;background:{palette.get(k, "var(--accent)")}"></i></span>'
                    f'<b>{v}</b></div>')
    return "".join(rows) or '<p class="muted">none</p>'


def dashboard(engine: Engine) -> str:
    m = metrics(engine)
    tier_colors = {"LOW": "#3b9c6e", "MEDIUM": "#d6a21f", "HIGH": "#e0742c", "CRITICAL": "#c9362f"}
    e = html.escape
    active_rows = "".join(
        f"<tr><td>{e(r.id)}</td><td><span class='pill' style='background:{tier_colors[r.tier]}'>{e(r.tier)}</span></td>"
        f"<td>{r.risk_score}</td><td>{e(r.policy_id)}</td><td><code>{e(r.scope)}</code></td>"
        f"<td>{e(r.owner_manager)}</td><td>{e(r.expires_at[:10])}</td></tr>"
        for r in sorted((r for r in engine.store.requests.values() if r.state == "ACTIVE"), key=lambda r: r.expires_at))
    attn = "".join(f"<li><b>{e(x['id'])}</b> expires in {x['days_left']} days</li>" for x in m["expiring"]) + \
           "".join(f"<li><b>{e(x['id'])}</b> stuck in review {x['days_waiting']} days</li>" for x in m["stale_reviews"])
    ok = m["audit_ok"][0]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Policy Exception Dashboard {m['as_of']}</title>
<style>
:root{{--bg:#f6f7f9;--card:#fff;--fg:#14181f;--muted:#5d6675;--line:#dfe3ea;--accent:#3d6fd6;color-scheme:light}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0f1319;--card:#171d26;--fg:#e8ecf2;--muted:#9aa5b5;--line:#2a3340;--accent:#6b97f2;color-scheme:dark}}}}
body{{margin:0;font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg);padding:24px}}
h1{{margin:0 0 4px;font-size:22px}} .muted{{color:var(--muted)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin:18px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}}
.kpi b{{font-size:30px;display:block}} .row{{display:flex;align-items:center;gap:8px;margin:6px 0}}
.lbl{{width:84px;color:var(--muted)}} .bar{{flex:1;height:10px;background:var(--line);border-radius:5px;overflow:hidden}}
.bar i{{display:block;height:100%}} table{{width:100%;border-collapse:collapse}} th,td{{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);font-size:13px}}
.wrap{{overflow-x:auto}} .pill{{color:#fff;border-radius:10px;padding:1px 9px;font-size:12px}} code{{font-size:12px}}
.ok{{color:#3b9c6e}} .bad{{color:#c9362f}}
</style></head><body>
<h1>Policy Exception Dashboard</h1><div class="muted">As of {m['as_of']} &middot; audit chain
<span class="{'ok' if ok else 'bad'}">{'intact' if ok else 'BROKEN'}</span></div>
<div class="grid">
<div class="card kpi"><span class="muted">Active exceptions</span><b>{m['by_state'].get('ACTIVE', 0)}</b></div>
<div class="card kpi"><span class="muted">Approval rate</span><b>{m['approval_rate']}%</b></div>
<div class="card kpi"><span class="muted">Mean days to approve</span><b>{m['avg_days_to_approve']}</b></div>
<div class="card kpi"><span class="muted">Expiring soon</span><b>{len(m['expiring'])}</b></div>
</div>
<div class="grid">
<div class="card"><h3>Active by risk tier</h3>{_bars(m['active_by_tier'], tier_colors)}</div>
<div class="card"><h3>Active by cloud</h3>{_bars(m['active_by_cloud'], {})}</div>
<div class="card"><h3>All requests by state</h3>{_bars(m['by_state'], {})}</div>
<div class="card"><h3>Needs attention</h3><ul>{attn or '<li class="muted">Nothing outstanding</li>'}</ul></div>
</div>
<div class="card wrap"><h3>Active register</h3><table><thead><tr><th>ID</th><th>Tier</th><th>Score</th><th>Policy</th><th>Scope</th><th>Owner</th><th>Expires</th></tr></thead><tbody>{active_rows}</tbody></table></div>
</body></html>"""


def write_reports(engine: Engine, out: Path) -> None:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "register.md").write_text(markdown(engine), encoding="utf-8")
    (out / "dashboard.html").write_text(dashboard(engine), encoding="utf-8")
