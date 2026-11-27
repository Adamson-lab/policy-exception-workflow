# Policy Exception Register: 2026-11-27

**11** requests on record, **3** active, approval rate **87.5%**, mean time to approve **1.7 days**.
Audit chain: OK: audit chain intact (52 entries)

## Active exceptions

| ID | Tier | Score | Policy | Scope | Owner | Expires | Compensating controls |
|---|---|---|---|---|---|---|---|
| EXC-2026-0006 | MEDIUM | 42 | AWS-S3-001 | `arn:aws:s3:::acme-marketing-static` | mgr.david | 2026-12-01 | Bucket holds only public assets; Weekly object-listing review; Versioning on |
| EXC-2026-0004 | LOW | 3 | ALL-TAG-001 | `/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-legacy-dev` | mgr.david | 2026-12-31 | - |
| EXC-2026-0007 | LOW | 18 | GCP-LOC-003 | `folders/ml-research` | mgr.sven | 2027-01-12 | - |

## Needs attention

- **EXC-2026-0006** expires in 4.0 days (requester dev.amina, AWS-S3-001)
- **EXC-2026-0009** waiting 16 days for: security_architect

## Most-excepted policies

- AWS-S3-001 (S3 buckets must block public access): 3
- AZ-NET-002 (NSGs must not allow inbound RDP/SSH from the internet): 1
- GCP-IAM-001 (Service account key creation must be disabled): 1
- ALL-TAG-001 (Mandatory ownership and cost-centre tags): 1
- AZ-STG-001 (Storage accounts must deny public network access): 1

## Full history

| ID | State | Tier | Policy | Requester | Created |
|---|---|---|---|---|---|
| EXC-2026-0001 | CLOSED | MEDIUM | AWS-S3-001 | dev.amina | 2026-08-03 |
| EXC-2026-0002 | EXPIRED | HIGH | AZ-NET-002 | dev.kofi | 2026-08-13 |
| EXC-2026-0003 | REVOKED | HIGH | GCP-IAM-001 | dev.liu | 2026-08-23 |
| EXC-2026-0004 | ACTIVE | LOW | ALL-TAG-001 | dev.noor | 2026-09-02 |
| EXC-2026-0005 | REJECTED | HIGH | AZ-STG-001 | dev.kofi | 2026-09-17 |
| EXC-2026-0006 | ACTIVE | MEDIUM | AWS-S3-001 | dev.amina | 2026-09-30 |
| EXC-2026-0007 | ACTIVE | LOW | GCP-LOC-003 | dev.liu | 2026-10-12 |
| EXC-2026-0008 | CLOSED | MEDIUM | ALL-ENC-002 | dev.amina | 2026-10-22 |
| EXC-2026-0009 | IN_REVIEW | MEDIUM | AWS-NET-003 | dev.kofi | 2026-11-11 |
| EXC-2026-0010 | DRAFT | - | AWS-S3-001 | dev.liu | 2026-11-23 |
| EXC-2026-0011 | WITHDRAWN | - | AZ-LOC-003 | dev.noor | 2026-11-25 |
