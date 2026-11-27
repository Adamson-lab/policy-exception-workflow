# Operating Model

## Principles

1. **An exception is a loan, not a gift.** It has an owner, an end date, a repayment plan (remediation) and collateral (compensating controls).
2. **Risk decides the approvers, not the requester.** The tier comes from the score; the score comes from facts about the workload.
3. **Silence is not approval.** Stalled reviews are surfaced (`attention`), never auto-approved.
4. **Expiry is automatic, renewal is deliberate.** A renewal is a new request with full review and a hard limit per tier.

## Suggested SLAs

| Tier | Review SLA | Max duration | Renewals | Expiry warnings |
|---|---|---|---|---|
| LOW | 5 business days | 180 days | 3 | 30, 14, 7, 1 days |
| MEDIUM | 5 business days | 90 days | 2 | 30, 14, 7, 1 days |
| HIGH | 3 business days | 45 days | 1 | 30, 14, 7, 1 days |
| CRITICAL | 1 business day | 14 days | 0 | 7, 1 days |

`review_sla_days` in `config/approval_matrix.json` (default 10) drives the "stalled review" flag; tighten it per your own SLA.

## Cadence

| When | Who | What |
|---|---|---|
| Daily | Platform team | `sweep`, then `emit`, then apply the output through the normal pipeline; route `expiring` and `stalled` lists to owners |
| Every pipeline run | CI | `gate --findings <scanner output>` |
| Weekly | Security architects | Review HIGH and CRITICAL actives and the stalled list |
| Monthly | Risk officer | Review the dashboard: approval rate, mean days to approve, most-excepted policies |
| Quarterly | CISO | Top-5 excepted policies: fix the policy, the platform, or the guardrail so the exceptions stop |

## KPIs worth reporting upward

- Active exceptions by tier and by cloud (is the HIGH tier shrinking?)
- Exceptions expiring in the next 30 days with no renewal or remediation in flight
- Mean days to approve (a rising number means the process is the risk)
- Approval rate (near 100% means rubber-stamping; near 0% means the policy is wrong or nobody understands it)
- Renewal share (high means remediation is not actually happening)
- Most-excepted policies (the best backlog for platform engineering)

## Mapping onto an ITSM

Create one ticket per exception and store its key in `--ticket`. Keep the ticket as the human conversation and `exceptionflow` as the rule engine and evidence store. A ServiceNow or Jira workflow can call the CLI (or import `exceptionflow.workflow.Engine`) at each transition.
