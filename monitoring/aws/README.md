# Module 6 — AWS Integration (Archival Layer)

> **AWS is an archival/observability layer only.** It does **not** replace or
> control the local Kubernetes sandbox, the Trivy security gate, Falco
> detection, or the Module 5 automated response. Enforcement remains 100 %
> local and deterministic. AI analysis (Module 7, advisory-only) is likewise
> unchanged.

## Purpose

Persist the security artifacts the existing pipeline already produces, so
they survive locally:

- `monitoring/incidents/incident-log.jsonl` (Module 5 incident audit log)
- `monitoring/analysis/analysis-log.jsonl` (AI analysis records)
- `docs/reports/*.md` (human-readable reports, when present)

to AWS for durable, centralized, long-term retention.

## AWS Services Used (and only these)

| Service | Purpose |
|---|---|
| **Amazon S3** | Version-enabled archive bucket for incident logs, AI analysis logs, and reports. |
| **Amazon CloudWatch Logs** | Mirror structured analysis/incident records for centralized querying; optional. |
| **AWS Identity and Access Management (IAM)** | A least-privilege IAM user/role granting only the S3 + CloudWatch Logs permissions below. No embedded credentials anywhere. |

**No other AWS services** are used. No EC2/EKS/ECS/Lambda/API Gateway/Bedrock/CloudFront/etc.

## What AWS Does NOT Do (explicit boundaries)

- Does not build or push Docker images (Module 1 stays local).
- Does not run the pipeline (Modules 2–5 stay local).
- Does not make or override security decisions.
- Does not receive credentials in code, logs, or uploaded payloads.

## Prerequisites (student setup, run once)

1. Install the AWS CLI v2.
2. Create (or reuse) a personal AWS account.
3. Create one S3 bucket (versioning ON, no public access), e.g.
   `secure-sandbox-audit-<yourname>`.
4. Create an IAM user/role with the policy in `monitoring/aws/iam-policy.json`.
5. Configure locally:
   ```bash
   aws configure --profile secure-sandbox
   ```
6. Create `monitoring/aws/.env` (gitignored) from `monitoring/aws/.env.example`.

## Configuration Variables (`.env`)

| Variable | Example | Purpose |
|---|---|---|
| `AWS_BUCKET` | `secure-sandbox-audit-neelakanta` | Target S3 archive bucket (plain name, not ARN). |
| `AWS_REGION` | `ap-south-1` | Bucket/log-group region. |
| `AWS_PROFILE` | `secure-sandbox` | AWS CLI profile to use (mutually exclusive with keys). |
| `AWS_LOG_GROUP` | `/secure-container-sandbox/security` | CloudWatch Logs group for mirrored records. |
| `AWS_SYNC_DRY_RUN` | `1` | Any non-empty value forces dry-run (no AWS calls). |

## Usage

```bash
# Dry-run (no AWS resources created/touched) — ALWAYS start here.
./scripts/sync-to-aws.sh --dry-run

# Real sync (requires configured AWS credentials/profile).
./scripts/sync-to-aws.sh
```

PowerShell (`scripts/sync-to-aws.ps1`) mirrors the same options.

## What Gets Uploaded

- `monitoring/incidents/incident-log.jsonl` → `s3://<bucket>/incidents/incident-log.jsonl`
- `monitoring/analysis/analysis-log.jsonl` → `s3://<bucket>/analysis/analysis-log.jsonl`
- `docs/reports/*.md` (if any) → `s3://<bucket>/reports/<name>`

A CloudWatch Logs stream receives a one-line JSON summary per run for
operational visibility.

## Expected Monthly Cost (student account, minimal usage)

- **S3:** ~$0.023/GB/month + $0.005/1 000 requests. A year of JSONL is
  < 10 MB → effectively **$0** after free tier.
- **CloudWatch Logs:** covered by free tier for small volumes; typically
  <$1/month if any.
- **IAM:** $0.

## Safety / Security

- `--dry-run` performs **zero** AWS calls.
- Credentials are never read from code; only via AWS CLI profile/env.
- `.env` and `ai/.secrets/` are gitignored.
- The sync scripts never upload `.env`, credential files, or any
  secret-shaped payload.
- If AWS configuration is missing, the scripts fail safely and do nothing.

## Removal

Delete the test bucket and IAM user/role you created. No cluster or pipeline
components are affected.
