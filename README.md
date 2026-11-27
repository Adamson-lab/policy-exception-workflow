# Policy Exception & Waiver Management Workflow

> **Project 33** of the multi-cloud governance series. A working, tested exception-management system for AWS, Azure and GCP: risk-tiered approvals, hard expiry, tamper-evident audit, and native exemptions generated for every cloud.

Every control framework has a door marked *"unless an exception is granted."* In most enterprises that door has no lock: waivers live in email threads and spreadsheets, have no end date, no named owner, no compensating control, and nobody can prove who approved what. Auditors find them. Attackers find them first.

`exceptionflow` makes the exception the **most controlled object in the estate**, not the least.

| What goes wrong today | What this does instead |
|---|---|
| Waivers with no expiry become permanent | Every exception has a hard end date. A day count is mandatory and capped by risk tier |
| Approval depends on who you know | Approvers are derived from a transparent risk score, never chosen by the requester |
| Requester approves their own waiver | Separation of duties is enforced in code: requester, owner and each approval role must be different people |
| "We waived it" cannot be evidenced | Hash-chained audit log: any edit or deletion is detected by `verify` |
| Cloud tooling drifts from the paper register | The registry *generates* Azure Policy exemptions, AWS exclusions, GCP tag bindings and OPA data |
| Pipelines ignore the register | `gate` fails a CI/CD run when a finding has no active, in-scope, unexpired exception |
| Critical controls get waived under pressure | Controls flagged non-waivable (root MFA, audit logging) are refused and the refusal is logged |

---

## Architecture

```mermaid
flowchart LR
    subgraph REQ["Request plane"]
        R1["Requester<br/>CLI or ITSM ticket"]
        R2["Policy catalogue<br/>severity, waivable flag"]
    end
    subgraph CORE["Control plane: exceptionflow engine"]
        E1["Guard rails<br/>days cap, remediation plan,<br/>compensating controls"]
        E2["Risk scorer<br/>severity x env x data x scope x exposure"]
        E3["Approval matrix<br/>tier to required roles"]
        E4["State machine<br/>8 states, illegal moves refused"]
        E5["Sweeper<br/>expire and warn"]
    end
    subgraph EVID["Evidence plane"]
        V1[("Registry<br/>registry.json")]
        V2[("Audit log<br/>hash chain")]
        V3["Reports<br/>register.md and dashboard.html"]
    end
    subgraph ENF["Enforcement plane"]
        N1["Azure Policy<br/>exemptions"]
        N2["AWS Config and SCP<br/>exclusion manifest"]
        N3["GCP org policy<br/>tag bindings"]
        N4["OPA / Conftest<br/>exceptions data"]
        N5["CI gate<br/>pass or fail"]
    end
    R1 --> E1
    R2 --> E2
    E1 --> E2 --> E3 --> E4
    E5 --> E4
    E4 --> V1
    E4 --> V2
    V1 --> V3
    V1 --> N1
    V1 --> N2
    V1 --> N3
    V1 --> N4
    V1 --> N5
```

## Exception lifecycle

```mermaid
stateDiagram-v2
    [*] --> DRAFT: requester creates
    DRAFT --> IN_REVIEW: submit and score
    DRAFT --> WITHDRAWN: requester withdraws
    IN_REVIEW --> ACTIVE: all required roles approve
    IN_REVIEW --> REJECTED: any required role rejects
    IN_REVIEW --> WITHDRAWN: requester withdraws
    ACTIVE --> EXPIRED: sweep at end date
    ACTIVE --> REVOKED: security, risk or CISO revokes
    ACTIVE --> CLOSED: remediated with evidence
    ACTIVE --> CLOSED: superseded by approved renewal
    EXPIRED --> [*]
    REVOKED --> [*]
    CLOSED --> [*]
    REJECTED --> [*]
    WITHDRAWN --> [*]
```

Every arrow not drawn above is refused by the engine (`illegal transition`) and covered by tests.

## Guard rails at submit

Nothing reaches a human approver until it clears these gates. Reviewers spend their time on judgement, not on chasing missing paperwork.

```mermaid
flowchart TD
    A["Submit request"] --> B{"Policy waivable?"}
    B -- "No" --> X1["Refused and logged<br/>create_refused"]
    B -- "Yes" --> C{"Justification at least 30 chars<br/>and remediation plan present?"}
    C -- "No" --> X2["Back to DRAFT"]
    C -- "Yes" --> D["Compute risk score 0 to 100"]
    D --> E["Map score to tier"]
    E --> F{"Requested days within<br/>tier maximum?"}
    F -- "No" --> X3["Refused: shorten window"]
    F -- "Yes" --> G{"Tier needs compensating<br/>controls?"}
    G -- "Yes and none given" --> X4["Refused: add controls"]
    G -- "OK" --> H{"Renewal count within<br/>tier limit?"}
    H -- "No" --> X5["Refused: remediate or escalate"]
    H -- "Yes" --> I["IN_REVIEW<br/>approvers assigned from matrix"]
```

## Risk tiers and who must approve

```mermaid
flowchart LR
    S["Score<br/>100 x sev/5 x env x data x scope x exposure"] --> L["LOW<br/>0 to 24"]
    S --> M["MEDIUM<br/>25 to 49"]
    S --> H["HIGH<br/>50 to 74"]
    S --> C["CRITICAL<br/>75 to 100"]
    L --> L1["Owner manager<br/>max 180 days<br/>3 renewals"]
    M --> M1["Owner manager<br/>+ Security architect<br/>max 90 days, 2 renewals"]
    H --> H1["Owner manager<br/>+ Security architect<br/>+ Risk officer<br/>max 45 days, 1 renewal"]
    C --> C1["Owner manager<br/>+ Security architect<br/>+ Risk officer<br/>+ CISO<br/>max 14 days, no renewal"]
```

| Factor | Values |
|---|---|
| **Severity** (from the policy catalogue) | 1 to 5, divided by 5 |
| **Environment** | prod 1.0, staging 0.6, dev 0.35, sandbox 0.2 |
| **Data class** | public 0.2, internal 0.5, confidential 0.8, restricted 1.0 (applied as `0.5 + 0.5 x value`) |
| **Scope** | resource 0.7, resource group 0.8, account 0.9, org 1.0 |
| **Exposure** | internet-exposed 1.0, internal 0.75 |

The formula is deliberately simple and fully printed in the audit log at submit time, so a regulator can reproduce any tier decision by hand. All weights and thresholds live in `config/` and `src/exceptionflow/risk.py`; change them through your normal change control.

## One exception, end to end

```mermaid
sequenceDiagram
    autonumber
    participant Dev as Requester
    participant Eng as exceptionflow
    participant Mgr as Owner manager
    participant Sec as Security architect
    participant Rsk as Risk officer
    participant Cld as Cloud and CI
    Dev->>Eng: create and submit
    Eng->>Eng: guard rails, score 72, tier HIGH
    Eng-->>Mgr: approval needed
    Mgr->>Eng: approve
    Eng-->>Sec: approval needed
    Sec->>Eng: approve
    Eng-->>Rsk: approval needed
    Rsk->>Eng: approve
    Eng->>Eng: ACTIVE, expires in 30 days
    Eng->>Cld: emit exemptions with expiresOn
    Cld-->>Dev: pipeline passes while valid
    Note over Eng,Cld: expiry warnings at 30, 14, 7 and 1 days left
    Eng->>Eng: sweep at day 30, EXPIRED
    Cld-->>Dev: pipeline fails again
```

## How expiry is enforced in each cloud

Expiry is the whole point, and each platform needs a different mechanism. `exceptionflow` is explicit about which.

```mermaid
flowchart TD
    A["ACTIVE exception<br/>with expires_at"] --> B["Azure"]
    A --> C["AWS"]
    A --> D["GCP"]
    A --> E["OPA / CI"]
    B --> B1["policyExemptions resource<br/>native expiresOn<br/>Azure stops honouring it itself"]
    C --> C1["Exclusion manifest + SCP hints<br/>carries expires_at<br/>your pipeline drops it at expiry"]
    D --> D1["Org policy conditions match tags, not time<br/>so exception = tag binding<br/>sweeper REMOVES the binding"]
    E --> E1["exception_check.rego<br/>compares expires_at with time.now_ns<br/>stale data is still denied"]
```

## Demo timeline (generated by `exceptionflow demo`)

```mermaid
gantt
    title Exception register over 116 simulated days (today is 2026-11-27)
    dateFormat YYYY-MM-DD
    axisFormat %b %d
    section AWS
    EXC-0001 marketing bucket MEDIUM renewed :done, a1, 2026-08-05, 2026-10-02
    EXC-0006 renewal of 0001                 :active, a6, 2026-10-02, 2026-12-01
    EXC-0008 data lake CMK closed early      :done, a8, 2026-10-23, 2026-11-16
    EXC-0009 SSH review stalled 16 days      :crit, a9, 2026-11-11, 2026-11-27
    section Azure
    EXC-0002 vendor RDP HIGH expired         :done, z2, 2026-08-15, 2026-09-14
    EXC-0004 legacy tags LOW                 :active, z4, 2026-09-02, 2026-12-31
    EXC-0005 storage rejected by risk        :crit, z5, 2026-09-17, 2026-09-19
    section GCP
    EXC-0003 service account key revoked     :crit, g3, 2026-08-26, 2026-09-12
    EXC-0007 approved region LOW             :active, g7, 2026-10-14, 2027-01-12
```

---

## Quick start

Requires Python 3.9+. No third-party dependencies, no network access.

**Windows (PowerShell, VS Code terminal)**

```powershell
cd exception-workflow-33
$env:PYTHONPATH = "src"

python -m unittest discover -s tests          # 28 tests
python -m exceptionflow demo --out demo-run   # replays 116 days of realistic history
start demo-run\out\dashboard.html             # executive dashboard
python -m exceptionflow --store demo-run\data verify
python -m exceptionflow --store demo-run\data --now 2026-11-27T10:00:00Z gate --findings examples\findings.json
```

**macOS / Linux**

```bash
cd exception-workflow-33
export PYTHONPATH=src
python3 -m unittest discover -s tests
python3 -m exceptionflow demo --out demo-run
python3 -m exceptionflow --store demo-run/data verify
```

Optional: `pip install -e .` gives you an `exceptionflow` command.

### Raise a real exception

```powershell
$env:EXCEPTIONFLOW_STORE = "data"
python -m exceptionflow new --actor dev.amina --policy AWS-S3-001 --owner-manager mgr.david --cloud aws `
  --scope-type resource --scope arn:aws:s3:::acme-marketing-static --environment prod --data-class public `
  --internet-exposed --days 60 --ticket CHG-10421 `
  --justification "Static site served directly while the CloudFront migration completes." `
  --remediation "Move behind CloudFront with Origin Access Control." `
  --control "Bucket holds only public assets" --control "Weekly object listing review"

python -m exceptionflow submit  EXC-2026-0001 --actor dev.amina
python -m exceptionflow approve EXC-2026-0001 --actor mgr.david --role owner_manager
python -m exceptionflow approve EXC-2026-0001 --actor sofia.reyes --role security_architect
python -m exceptionflow show    EXC-2026-0001
python -m exceptionflow emit --out out/emit      # Azure, AWS, GCP, OPA artefacts
python -m exceptionflow sweep                    # run daily: expires and warns
```

### Commands

| Command | Purpose |
|---|---|
| `new`, `submit`, `withdraw` | Requester actions |
| `approve`, `reject` | Role-bound decisions (rejection requires a comment) |
| `revoke` | Security architect, risk officer or CISO ends an active exception early, with a reason |
| `close` | Mark remediated; evidence required |
| `renew` | Open a renewal (full re-review). Limited by tier. Approved renewal supersedes the parent |
| `sweep` | Expire lapsed exceptions; list expiring and stalled reviews |
| `list`, `show` | Query the register |
| `report` | `register.md` and `dashboard.html` |
| `emit` | Azure, AWS, GCP, OPA outputs |
| `gate` | CI gate: exit code 1 if any finding lacks an active in-scope exception |
| `verify` | Verify the audit hash chain: exit code 2 if tampered |
| `demo` | Replay a simulated history |

## CI/CD gate

```mermaid
flowchart LR
    A["Scanner or policy engine<br/>Checkov, Defender, Config,<br/>Security Command Center"] --> B["findings.json<br/>policy_id + scope"]
    B --> G{"exceptionflow gate"}
    R[("Registry")] --> G
    G -- "covered by ACTIVE<br/>unexpired exception" --> P["PASS<br/>exit 0"]
    G -- "no cover" --> F["FAIL<br/>exit 1, block deploy"]
```

```text
PASS  AWS-S3-001   arn:aws:s3:::acme-marketing-static/index.html  (covered by EXC-2026-0006)
FAIL  AWS-S3-001   arn:aws:s3:::acme-customer-exports  (no active exception)
FAIL  AZ-NET-002   .../resourceGroups/rg-vendor-access/...  (no active exception)   <- expired
FAIL  GCP-IAM-001  projects/partner-integration-prod  (no active exception)         <- revoked
```

The gate evaluates `expires_at` against the clock directly, so an exception stops covering findings at the second it expires, even if the sweeper has not run yet.

## Rules the engine enforces (each has a test)

| Rule | Where |
|---|---|
| Non-waivable policies cannot be excepted; the attempt is logged | `create`, `test_non_waivable_policy_is_refused_and_logged` |
| No open-ended exceptions (`days >= 1`, capped by tier) | `create`, `submit` |
| Justification of at least 30 characters and a remediation plan are mandatory | `submit` |
| Compensating controls required from MEDIUM upward | `submit` |
| Requester cannot approve; owner manager cannot be the requester | `decide`, `create` |
| Approver must hold the role (directory lookup); one person cannot satisfy two steps | `decide` |
| Rejection requires a comment; revocation requires a reason; closure requires evidence | `decide`, `revoke`, `close` |
| Renewals are limited per tier (CRITICAL: none) and have a 7-day grace window | `renew` |
| Approved renewal supersedes its parent in the same transaction | `decide` |
| Audit chain: edit, insertion or deletion is detected | `verify_audit`, `test_deleted_entry_detected` |
| Dashboard output is HTML-escaped | `test_dashboard_escapes_html` |

## Operating model (RACI)

| Activity | Requester | Owner manager | Security architect | Risk officer | CISO | Platform team |
|---|---|---|---|---|---|---|
| Raise and justify | **R** | A | C | | | |
| Approve LOW | | **R/A** | | | | |
| Approve MEDIUM | | R | **R/A** | | | |
| Approve HIGH | | R | R | **R/A** | I | |
| Approve CRITICAL | | R | R | R | **A** | |
| Revoke | | I | **R** | **R** | **A** | I |
| Run `sweep`, `emit`, `gate` | | | | | | **R/A** |
| Review dashboard | | | C | **R** | **A** | |

Suggested SLAs and KPIs are in [`docs/operating-model.md`](docs/operating-model.md). Integration recipes (scheduled sweep, Azure Bicep, Conftest, GitHub Actions gate) are in [`docs/integration.md`](docs/integration.md).

## Evidence for regulated environments

This system produces the artefacts that exception-governance controls typically ask for: a register with owners and expiry, risk-based approvals, separation of duties, periodic review output, and an immutable-style change trail. It is relevant evidence for programmes aligned with **DORA** (ICT risk management), **PCI DSS**, **SOX** ITGC, **SOC 2** and **ISO 27001**. It is a tool that supports control evidence, not a certification, and mapping to specific clauses should be agreed with your compliance team.

## Known limits (read before production)

- **Registry store**: a JSON file, to keep the project dependency-free and reviewable. For production, put the registry in a database or your ITSM (ServiceNow, Jira) and keep this engine as the rules layer.
- **Directory**: `config/directory.json` is a demo. Resolve roles from Entra ID, Okta or another IdP groups.
- **Audit chain is tamper-evident, not tamper-proof**: someone with write access can rewrite the whole file consistently. Anchor the latest hash externally (WORM / immutable blob storage, or a signed commit) on every run.
- **AWS**: there is no native time-boxed exemption for Config rules or SCPs, so the manifest carries `expires_at` and your pipeline must apply it. **GCP**: expiry is by binding removal (see diagram above).
- **Single-writer**: the file store is not safe for concurrent writers.

## Repository layout

```text
config/                 policies.json, approval_matrix.json, directory.json
src/exceptionflow/      models, risk, store, workflow, enforce, report, demo, cli
policies/               exception_check.rego (OPA helper)
tests/                  28 tests: rules, audit tamper, enforcement, demo, CLI exit codes
examples/               findings.json and generated sample output
docs/                   operating model, integration recipes
.github/workflows/      CI: tests, demo, audit verify, gate exit code
```

## License

MIT. See [LICENSE](LICENSE).
