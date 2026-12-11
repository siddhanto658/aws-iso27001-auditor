# CloudAegis (`aws-audit`) — Multi-Jurisdiction AWS ISO 27001, GRC & FinOps Auditor

> Strictly read-only, jurisdiction-aware **AWS Security, ISO/IEC 27001:2022, India DPDP Act / CERT-In / RBI, EU GDPR / AI Act, CIS AWS v5.0, NIST CSF 2.0 & FinOps Auditor** backed by a normalized SQLite knowledge base.

Built to bridge hands-on **Cloud Security Architecture** (`IAM`, `STS AssumeRole + ExternalId`, `VPC BPA`, `S3 Object Lock`, `KMS`, `Bedrock Guardrails`) with **automated GRC evidence collection** and deterministic **FinOps waste elimination**.

---

## Key Capabilities

- **35 Automated Controls Across 7 Spectra:**
  1. **Identity & Access Governance (`IAM-001`..`007`):** Root MFA/keys, console user MFA & IAM Identity Center federation, access key hygiene (>90d / unused >45d), wildcard `*:*` admin policy scans, cross-account trust `sts:ExternalId` / `PrincipalOrgID` enforcement, IAM Access Analyzer, CIS v5 password policy.
  2. **Data Protection & Residency (`RES-001`..`008`):** Multi-country residency drift detection, S3 account & bucket Block Public Access, SSE + `aws:SecureTransport=false` TLS policy enforcement, S3 Object Lock WORM audit vaults, EBS default & volume encryption, RDS encryption & private isolation, KMS key & Secrets Manager rotation.
  3. **Network & Perimeter Defense (`NET-001`..`005`):** Amazon VPC Block Public Access, unrestricted `0.0.0.0/0` sensitive port checks (`22, 3389, 3306, 5432, 6379, 27017, 9200`), active VPC Flow Logs, Default VPC workload isolation, ALB TLS 1.3 + WAFv2 verification.
  4. **Logging, Detection & Incident Readiness (`LOG-001`..`004`):** Multi-region KMS-encrypted validated CloudTrail, CloudWatch log retention aligned to strictest jurisdiction SLA (180d CERT-In / 365d SOC 2 / DORA without `Never Expire` cost bloat), GuardDuty & Security Hub CSPM coverage, AWS Config & Backup Vault Lock.
  5. **Compute, Containers & Serverless (`CMP-001`..`003`):** EC2 IMDSv2 enforcement, deprecated Lambda runtimes / `NONE` Function URLs / secret-like env keys, privileged ECS containers & mutable/unscanned ECR repositories.
  6. **AI & Pipeline Governance (`AI-001`..`002`):** Amazon Bedrock invocation logging & Guardrails, cross-border AI inference profile residency checks, SageMaker notebook root/internet/KMS hardening.
  7. **FinOps & Modern AWS Workways (`FIN-001`..`006`):** `gp2` -> `gp3` savings, unattached EBS / idle EIPs / stale snapshots, missing zero-NAT S3/DynamoDB Gateway VPC Endpoints, x86 -> Graviton (`arm64`) modernization, S3 Lifecycle/Intelligent-Tiering, idle ALBs & Savings Plans / Cost Optimization Hub checks.
- **21 Geographies & 26 Regulatory Frameworks:** `ISO/IEC 27001:2022`, `CIS AWS Foundations v5.0.0`, `NIST CSF 2.0`, `SOC 2`, `PCI DSS v4.0.1`, `ISO/IEC 22989`, `India DPDP Act 2023`, `CERT-In 6-Hour Directions`, `RBI Data Localization`, `EU GDPR`, `EU NIS2`, `EU DORA`, `EU AI Act`, `UK GDPR`, `MAS TRM`, `Saudi NCA ECC`, `Brazil LGPD`, and more.
- **4 Evidence Export Formats:** JSON (with `.json.sha256` integrity digest), Markdown Executive & Annex A Evidence Report, Formula-Safe CSV Matrix, and a self-contained HTML Scorecard Dashboard.
- **Zero-Cost Testing & CI Gates:** Full `moto` AWS mock suite + 3 offline evaluation scenarios (`india_fintech_startup`, `eu_genai_saas`, `hardened_reference`) + `--fail-on CRITICAL|HIGH|MEDIUM` exit codes.

---

## Quick Start (`$0` AWS Cost Demo)

```bash
git clone https://github.com/siddhanto658/aws-iso27001-auditor.git
cd aws-iso27001-auditor
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

# 1. Inspect built-in knowledge base & scenarios
aws-audit db stats
aws-audit scenarios

# 2. Run an offline scenario audit exporting JSON, Markdown, CSV & HTML
aws-audit audit --scenario india_fintech_startup --out-dir ./reports --format all

# 3. Run the hardened baseline with a CI severity gate
aws-audit audit --scenario hardened_reference --out-dir ./reports --format all --fail-on CRITICAL

# 4. Compare compliance & savings drift across two audit runs
aws-audit history
aws-audit diff <baseline_run_id> <latest_run_id>
```

---

## Live Read-Only AWS Account Audit

> Requires read-only IAM permissions (`SecurityAudit` / custom read-only policy). Never creates, mutates, or deletes cloud resources.

```bash
# Single AWS CLI profile across selected regions
aws-audit init --out company_profile.yaml
aws-audit audit --live --aws-profile security-audit --config company_profile.yaml --regions ap-south-1,ap-south-2

# Cross-account STS AssumeRole with ExternalId (confused-deputy safe)
aws-audit audit --live --role-arn arn:aws:iam::<ACCOUNT_ID>:role/CloudAegisReadOnlyRole --external-id <EXTERNAL_ID> --country IN --industry fintech
```

Pairs directly with infrastructure baselines in [Cloud_secure_IAM](https://github.com/siddhanto658/Cloud_secure_IAM) and [secure_VPC](https://github.com/siddhanto658/secure_VPC).

---

## Verification & Security Boundaries

- **Run CI Checks Locally:**
  ```bash
  ruff check src tests
  bandit -r src -q
  pytest -v
  ```
- **Explicit Boundaries:** Automated checks evaluate AWS technical configurations (IAM, storage, perimeter, logging, AI config, FinOps patterns). Administrative GRC controls (DPO appointment, DPIAs, pen-test reports, signed vendor DPAs) require manual attestation alongside exported evidence. FinOps estimates are deterministic AWS pricing heuristics unless explicitly cross-checked against Cost Explorer.
- See [ARCHITECTURE.md](ARCHITECTURE.md) for schema, scoring weights, and collector normalization details.
