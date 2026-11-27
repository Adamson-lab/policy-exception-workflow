# Integration Recipes

## 1. Scheduled sweep and emit (GitHub Actions)

```yaml
name: exception-sweep
on:
  schedule: [{ cron: "15 5 * * *" }]
  workflow_dispatch:
jobs:
  sweep:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4          # repo holding data/ (or fetch your registry from storage)
      - run: |
          export PYTHONPATH=src
          python -m exceptionflow --store data verify
          python -m exceptionflow --store data sweep
          python -m exceptionflow --store data emit --out out/emit
          python -m exceptionflow --store data report --out out
      - uses: actions/upload-artifact@v4
        with: { name: exception-pack, path: out }
```

After this job, apply `out/emit/azure/*.json` with your IaC, and publish `out/emit/opa/exceptions.json` to the bundle server your OPA or Conftest runs read.

## 2. Azure: apply a generated exemption

```powershell
az policy exemption create --name exc-2026-0004 `
  --policy-assignment "/providers/Microsoft.Authorization/policyAssignments/deny-storage-public-network" `
  --scope "/subscriptions/<id>/resourceGroups/rg-legacy-dev" `
  --exemption-category Mitigated --expires-on 2026-12-31T09:00:00Z `
  --display-name "EXC-2026-0004" --description "owner mgr.david, remediation: delete after freeze"
```

The generated JSON in `out/emit/azure/` contains the same fields in ARM form (`Microsoft.Authorization/policyExemptions`). Azure removes the exemption's effect itself at `expiresOn`.

## 3. AWS: apply the manifest

`out/emit/aws/exemption-manifest.json` has two parts:

- `config_rule_exclusions`: per Config rule, the resources to exclude and when each exclusion ends. Have your remediation or conformance-pack pipeline read it and **drop entries whose `expires_at` has passed**.
- `scp_condition_hints`: `ArnNotLike` condition fragments you can merge into a break-glass-reviewed SCP.

AWS has no native time-boxed exemption for these services, so expiry is enforced by re-running `emit` daily; an expired exception disappears from the manifest.

## 4. GCP: tag binding

`out/emit/gcp/tag-bindings.json` lists, for each exception, the constraint, the tag key and value to bind to the resource, and `remove_binding_after`. Org policy rules can match tags but not time, so the daily sweep must **remove the binding** when the exception ends. Treat a missing removal as an incident.

## 5. OPA / Conftest

```rego
package main
import data.exceptions

deny contains msg if {
    some r in input.resource_changes
    r.type == "aws_s3_bucket_public_access_block"
    r.change.after.block_public_acls == false
    not exceptions.waived with input as {"policy_id": "AWS-S3-001", "scope": r.address}
    msg := sprintf("%s: public access without an active exception", [r.address])
}
```

Load `out/emit/opa/exceptions.json` as data (`conftest test --data out/emit/opa plan.json -p policies`). `exception_check.rego` re-checks `expires_at` against the clock, so stale data is still denied.

## 6. Pipeline gate

```yaml
- name: Gate on exceptions
  run: python -m exceptionflow --store data gate --findings scanner-findings.json
```

Exit code 1 fails the job. Map your scanner's output to `[{"policy_id": "...", "scope": "..."}]`; `scope` is matched as a path prefix of the exception's scope.

## 7. Anchoring the audit chain

```powershell
python -m exceptionflow --store data verify
(Get-Content data\audit.jsonl | Select-Object -Last 1 | ConvertFrom-Json).hash |
  Out-File -Append anchors.txt   # commit this, or write it to immutable storage
```

Anyone can later check that the log still ends in the anchored hash.
