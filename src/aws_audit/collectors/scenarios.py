"""Built-in realistic AWS account telemetry scenarios for instant evaluation and demos."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from aws_audit.models import AwsAccountSnapshot, CompanyProfile


def _days_ago_iso(days: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).isoformat()


def _india_fintech_startup() -> tuple[CompanyProfile, AwsAccountSnapshot]:
    profile = CompanyProfile(
        company_name="RupayFlow Fintech Pvt Ltd",
        operating_countries=["IN"],
        customer_regions=["IN"],
        industry="fintech",
        company_stage="startup",
        uses_ai_workloads=True,
        processes_payment_cards=True,
        monthly_aws_spend_usd=3400.0,
    )
    snap = AwsAccountSnapshot(
        account_id="444455556666",
        account_alias="rupayflow-prod",
        home_region="ap-south-1",
        source_mode="scenario:india_fintech_startup",
        enabled_regions=["ap-south-1", "ap-south-2", "us-east-1"],
        active_regions=["ap-south-1", "us-east-1"],
        iam_account_summary={"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0},
        iam_password_policy={
            "MinimumPasswordLength": 10,
            "RequireSymbols": True,
            "RequireNumbers": True,
            "RequireUppercaseCharacters": True,
            "RequireLowercaseCharacters": True,
            "PasswordReusePrevention": 5,
        },
        iam_users=[
            {
                "UserName": "ci-deploy-bot",
                "Arn": "arn:aws:iam::444455556666:user/ci-deploy-bot",
                "HasLoginProfile": False,
                "MfaCount": 0,
                "AccessKeys": [
                    {
                        "AccessKeyId": "AKIAEXAMPLE12345",
                        "Status": "Active",
                        "CreateDate": _days_ago_iso(185),
                        "LastUsedDate": _days_ago_iso(2),
                    }
                ],
            },
            {
                "UserName": "founder-admin",
                "Arn": "arn:aws:iam::444455556666:user/founder-admin",
                "HasLoginProfile": True,
                "MfaCount": 0,
                "AccessKeys": [],
            },
        ],
        iam_roles=[
            {
                "RoleName": "VendorAuditPartnerRole",
                "Arn": "arn:aws:iam::444455556666:role/VendorAuditPartnerRole",
                "AssumeRolePolicyDocument": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ]
                },
            }
        ],
        iam_policies=[
            {
                "PolicyName": "QuickAdminOverride",
                "Arn": "arn:aws:iam::444455556666:policy/QuickAdminOverride",
                "Document": {
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                },
            }
        ],
        access_analyzers=[],
        sso_instances=[],
        s3_account_bpa={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
        s3_buckets=[
            {
                "name": "rupayflow-kyc-documents-us",
                "region": "us-east-1",  # Residency violation for India RBI/CERT-In!
                "public_access_block": None,
                "encrypted": True,
                "encryption": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
                "versioning_status": "Enabled",
                "object_lock_enabled": False,
                "has_lifecycle_or_tiering": False,
                "policy": {},
                "size_gb": 850,
                "is_audit_bucket": False,
            },
            {
                "name": "rupayflow-audit-logs-in",
                "region": "ap-south-1",
                "public_access_block": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
                "encrypted": True,
                "encryption": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
                "versioning_status": "Enabled",
                "object_lock_enabled": False,  # Audit bucket missing Object Lock
                "has_lifecycle_or_tiering": False,
                "policy": {},
                "size_gb": 420,
                "is_audit_bucket": True,
            },
        ],
        ebs_encryption_by_default={"ap-south-1": False, "us-east-1": False},
        ebs_volumes=[
            {"volume_id": "vol-0a1b2c3d", "size_gb": 500, "volume_type": "gp2", "encrypted": False, "state": "in-use", "region": "ap-south-1"},
            {"volume_id": "vol-0dead999", "size_gb": 200, "volume_type": "gp2", "encrypted": False, "state": "available", "region": "ap-south-1"},
        ],
        ebs_snapshots=[
            {"snapshot_id": "snap-0old111", "volume_size_gb": 300, "encrypted": False, "start_time": _days_ago_iso(140), "region": "ap-south-1"},
        ],
        kms_keys=[{"key_id": "key-1234", "region": "ap-south-1", "key_manager": "CUSTOMER", "rotation_enabled": False}],
        rds_instances=[
            {
                "db_identifier": "rupayflow-ledger-pg",
                "instance_class": "db.m5.large",
                "engine": "postgres",
                "encrypted": True,
                "publicly_accessible": True,
                "backup_retention_period": 7,
                "region": "ap-south-1",
            }
        ],
        secrets=[{"name": "prod/pg/master", "region": "ap-south-1", "rotation_enabled": False}],
        vpcs=[
            {"vpc_id": "vpc-prod-in", "region": "ap-south-1", "is_default": False, "cidr": "10.0.0.0/16"},
            {"vpc_id": "vpc-default-us", "region": "us-east-1", "is_default": True, "cidr": "172.31.0.0/16"},
        ],
        vpc_block_public_access={"ap-south-1": "off", "us-east-1": "off"},
        security_groups=[
            {
                "group_id": "sg-0exposed",
                "group_name": "app-web-sg",
                "vpc_id": "vpc-prod-in",
                "region": "ap-south-1",
                "ip_permissions": [
                    {"FromPort": 22, "ToPort": 22, "IpProtocol": "tcp", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                    {"FromPort": 5432, "ToPort": 5432, "IpProtocol": "tcp", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                ],
            }
        ],
        vpc_flow_logs=[],
        vpc_endpoints=[],  # Missing S3/DDB Gateway endpoints despite NAT gateway!
        nat_gateways=[
            {"nat_gateway_id": "nat-01", "vpc_id": "vpc-prod-in", "region": "ap-south-1", "state": "available"},
            {"nat_gateway_id": "nat-02", "vpc_id": "vpc-prod-in", "region": "ap-south-1", "state": "available"},
        ],
        elastic_ips=[
            {"allocation_id": "eipalloc-unused1", "public_ip": "13.232.10.10", "associated": False, "region": "ap-south-1"},
            {"allocation_id": "eipalloc-unused2", "public_ip": "13.232.10.11", "associated": False, "region": "ap-south-1"},
        ],
        load_balancers=[
            {
                "name": "legacy-test-alb",
                "arn": "arn:aws:elasticloadbalancing:ap-south-1:444455556666:loadbalancer/app/legacy-test-alb/123",
                "scheme": "internet-facing",
                "region": "ap-south-1",
                "ssl_policies": ["ELBSecurityPolicy-2016-08"],
                "has_waf": False,
                "target_count": 0,
            }
        ],
        cloudtrails=[
            {
                "name": "mumbai-only-trail",
                "region": "ap-south-1",
                "is_multi_region": False,
                "log_file_validation": False,
                "kms_key_id": None,
                "is_logging": True,
            }
        ],
        cloudwatch_log_groups=[
            {"name": "/aws/lambda/kyc-ocr", "region": "ap-south-1", "retention_in_days": None, "stored_bytes": 45 * 1024**3, "log_group_class": "STANDARD"},
            {"name": "/aws/api/payments", "region": "ap-south-1", "retention_in_days": 30, "stored_bytes": 12 * 1024**3, "log_group_class": "STANDARD"},
        ],
        guardduty_detectors=[],
        securityhub_hubs=[],
        config_recorders=[],
        backup_vaults=[{"name": "Default", "region": "ap-south-1", "locked": False}],
        ec2_instances=[
            {"instance_id": "i-0abc1", "instance_type": "t2.large", "architecture": "x86_64", "vpc_id": "vpc-prod-in", "region": "ap-south-1", "state": "running", "imdsv2_tokens": "optional"},
            {"instance_id": "i-0abc2", "instance_type": "m5.xlarge", "architecture": "x86_64", "vpc_id": "vpc-default-us", "region": "us-east-1", "state": "running", "imdsv2_tokens": "optional"},
        ],
        lambda_functions=[
            {
                "function_name": "kyc-ocr",
                "runtime": "python3.8",
                "architectures": ["x86_64"],
                "function_url_auth_type": "NONE",
                "env_var_keys": ["DB_PASSWORD", "ENV"],
                "region": "ap-south-1",
            }
        ],
        ecs_task_definitions=[
            {
                "family": "risk-engine",
                "region": "ap-south-1",
                "cpu_architecture": "X86_64",
                "containers": [{"name": "api", "privileged": True, "env_keys": ["STRIPE_API_KEY"]}],
            }
        ],
        ecr_repositories=[{"name": "risk-engine", "region": "ap-south-1", "scan_on_push": False, "tag_mutability": "MUTABLE"}],
        bedrock_logging_config={},
        bedrock_guardrails=[],
        bedrock_inference_profiles=[{"id": "us.anthropic.claude-3-5-sonnet", "region": "us-east-1"}],
        sagemaker_notebooks=[
            {"name": "fraud-model-nb", "region": "ap-south-1", "root_access": "Enabled", "direct_internet_access": "Enabled", "kms_key_id": None}
        ],
        savings_plans=[],
        cost_optimization_hub_enabled=False,
    )
    return profile, snap


def _eu_genai_saas() -> tuple[CompanyProfile, AwsAccountSnapshot]:
    profile = CompanyProfile(
        company_name="EuroSynth AI GmbH",
        operating_countries=["DE", "EU"],
        customer_regions=["EU", "UK"],
        industry="ai",
        company_stage="growth",
        uses_ai_workloads=True,
        monthly_aws_spend_usd=7800.0,
    )
    snap = AwsAccountSnapshot(
        account_id="777788889999",
        account_alias="eurosynth-prod",
        home_region="eu-central-1",
        source_mode="scenario:eu_genai_saas",
        enabled_regions=["eu-central-1", "eu-west-1", "us-west-2"],
        active_regions=["eu-central-1", "us-west-2"],
        iam_account_summary={"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0},
        iam_password_policy={"MinimumPasswordLength": 14, "RequireSymbols": True, "RequireNumbers": True, "RequireUppercaseCharacters": True, "RequireLowercaseCharacters": True, "PasswordReusePrevention": 24},
        iam_users=[],
        sso_instances=[{"InstanceArn": "arn:aws:sso:::instance/ssoins-123"}],
        access_analyzers=[{"name": "org-analyzer", "type": "ORGANIZATION", "status": "ACTIVE", "region": "eu-central-1"}],
        s3_account_bpa={"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
        s3_buckets=[
            {
                "name": "eurosynth-training-corpus-de",
                "region": "eu-central-1",
                "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                "encrypted": True,
                "versioning_status": "Enabled",
                "object_lock_enabled": True,
                "has_lifecycle_or_tiering": False,
                "policy": {"Statement": [{"Effect": "Deny", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]},
                "size_gb": 3200,
                "is_audit_bucket": False,
            },
            {
                "name": "eurosynth-bedrock-prompts-us",
                "region": "us-west-2",
                "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                "encrypted": True,
                "versioning_status": "Enabled",
                "object_lock_enabled": False,
                "has_lifecycle_or_tiering": False,
                "policy": {},
                "size_gb": 500,
                "is_audit_bucket": False,
            },
        ],
        ebs_encryption_by_default={"eu-central-1": True, "us-west-2": False},
        ebs_volumes=[
            {"volume_id": "vol-eu-1", "size_gb": 1200, "volume_type": "gp2", "encrypted": True, "state": "in-use", "region": "eu-central-1"},
        ],
        kms_keys=[{"key_id": "kms-eu-1", "region": "eu-central-1", "key_manager": "CUSTOMER", "rotation_enabled": True}],
        rds_instances=[
            {"db_identifier": "eurosynth-pg", "instance_class": "db.r7g.large", "engine": "aurora-postgresql", "encrypted": True, "publicly_accessible": False, "backup_retention_period": 30, "region": "eu-central-1"}
        ],
        vpcs=[{"vpc_id": "vpc-eu-main", "region": "eu-central-1", "is_default": False, "cidr": "10.20.0.0/16"}],
        vpc_block_public_access={"eu-central-1": "block-ingress"},
        security_groups=[],
        vpc_flow_logs=[{"flow_log_id": "fl-eu", "resource_id": "vpc-eu-main", "region": "eu-central-1", "destination_type": "s3", "file_format": "parquet", "status": "ACTIVE"}],
        vpc_endpoints=[{"vpc_endpoint_id": "vpce-s3", "vpc_id": "vpc-eu-main", "service_name": "com.amazonaws.eu-central-1.s3", "type": "Gateway", "region": "eu-central-1"}],
        nat_gateways=[{"nat_gateway_id": "nat-eu-1", "vpc_id": "vpc-eu-main", "region": "eu-central-1", "state": "available"}],
        cloudtrails=[{"name": "eu-org-trail", "region": "eu-central-1", "is_multi_region": True, "log_file_validation": True, "kms_key_id": "arn:aws:kms:eu-central-1:777788889999:key/kms-eu-1", "is_logging": True}],
        cloudwatch_log_groups=[
            {"name": "/aws/bedrock/prompts", "region": "eu-central-1", "retention_in_days": 365, "stored_bytes": 10 * 1024**3, "log_group_class": "INFREQUENT_ACCESS"}
        ],
        guardduty_detectors=[{"detector_id": "gd-eu", "region": "eu-central-1", "status": "ENABLED"}],
        securityhub_hubs=[{"hub_arn": "arn:aws:securityhub:eu-central-1:777788889999:hub/default", "region": "eu-central-1"}],
        config_recorders=[{"name": "default", "region": "eu-central-1", "recording": True}],
        backup_vaults=[{"name": "eu-vault", "region": "eu-central-1", "locked": True}],
        ec2_instances=[
            {"instance_id": "i-eu-infer1", "instance_type": "c7i.xlarge", "architecture": "x86_64", "vpc_id": "vpc-eu-main", "region": "eu-central-1", "state": "running", "imdsv2_tokens": "required"}
        ],
        lambda_functions=[
            {"function_name": "ingest-worker", "runtime": "python3.13", "architectures": ["arm64"], "function_url_auth_type": None, "env_var_keys": ["LOG_LEVEL"], "region": "eu-central-1"}
        ],
        ecr_repositories=[{"name": "eu-api", "region": "eu-central-1", "scan_on_push": True, "tag_mutability": "IMMUTABLE"}],
        bedrock_logging_config={},  # Missing invocation logging!
        bedrock_guardrails=[],      # Missing Guardrails for EU AI Act!
        bedrock_inference_profiles=[{"id": "us.meta.llama3-3-70b", "region": "us-west-2"}],
        savings_plans=[{"savingsPlanId": "sp-123"}],
        cost_optimization_hub_enabled=True,
    )
    return profile, snap


def _hardened_reference() -> tuple[CompanyProfile, AwsAccountSnapshot]:
    profile = CompanyProfile(
        company_name="Aegis Sovereign Cloud Ltd",
        operating_countries=["IN", "UK"],
        customer_regions=["IN", "UK"],
        industry="fintech",
        company_stage="enterprise",
        uses_ai_workloads=True,
        processes_payment_cards=True,
        monthly_aws_spend_usd=5200.0,
    )
    snap = AwsAccountSnapshot(
        account_id="111122223333",
        account_alias="aegis-sovereign",
        home_region="ap-south-1",
        source_mode="scenario:hardened_reference",
        enabled_regions=["ap-south-1", "eu-west-2"],
        active_regions=["ap-south-1", "eu-west-2"],
        iam_account_summary={"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0},
        iam_password_policy={"MinimumPasswordLength": 14, "RequireSymbols": True, "RequireNumbers": True, "RequireUppercaseCharacters": True, "RequireLowercaseCharacters": True, "PasswordReusePrevention": 24},
        iam_users=[],
        iam_roles=[
            {
                "RoleName": "AuditReadOnlyRole",
                "Arn": "arn:aws:iam::111122223333:role/AuditReadOnlyRole",
                "AssumeRolePolicyDocument": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::555566667777:root"},
                            "Action": "sts:AssumeRole",
                            "Condition": {"StringEquals": {"sts:ExternalId": "hardened-ext-id-xyz"}, "Bool": {"aws:MultiFactorAuthPresent": "true"}},
                        }
                    ]
                },
            }
        ],
        iam_policies=[],
        access_analyzers=[{"name": "org-aa", "type": "ORGANIZATION", "status": "ACTIVE", "region": "ap-south-1"}],
        sso_instances=[{"InstanceArn": "arn:aws:sso:::instance/ssoins-999"}],
        s3_account_bpa={"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
        s3_buckets=[
            {
                "name": "aegis-audit-vault-ap-south-1",
                "region": "ap-south-1",
                "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                "encrypted": True,
                "versioning_status": "Enabled",
                "object_lock_enabled": True,
                "has_lifecycle_or_tiering": True,
                "policy": {"Statement": [{"Effect": "Deny", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]},
                "is_audit_bucket": True,
            },
            {
                "name": "aegis-uk-ledger-eu-west-2",
                "region": "eu-west-2",
                "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                "encrypted": True,
                "versioning_status": "Enabled",
                "object_lock_enabled": True,
                "has_lifecycle_or_tiering": True,
                "policy": {"Statement": [{"Effect": "Deny", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]},
                "is_audit_bucket": False,
            },
        ],
        ebs_encryption_by_default={"ap-south-1": True, "eu-west-2": True},
        ebs_volumes=[
            {"volume_id": "vol-h1", "size_gb": 200, "volume_type": "gp3", "encrypted": True, "state": "in-use", "region": "ap-south-1"}
        ],
        kms_keys=[{"key_id": "kms-h1", "region": "ap-south-1", "key_manager": "CUSTOMER", "rotation_enabled": True}],
        rds_instances=[
            {"db_identifier": "aegis-core-db", "instance_class": "db.r8g.large", "engine": "postgres", "encrypted": True, "publicly_accessible": False, "backup_retention_period": 30, "region": "ap-south-1"}
        ],
        secrets=[{"name": "prod/partner/api", "region": "ap-south-1", "rotation_enabled": True}],
        vpcs=[
            {"vpc_id": "vpc-in-1", "region": "ap-south-1", "is_default": False, "cidr": "10.10.0.0/16"},
            {"vpc_id": "vpc-uk-1", "region": "eu-west-2", "is_default": False, "cidr": "10.20.0.0/16"},
        ],
        vpc_block_public_access={"ap-south-1": "block-ingress", "eu-west-2": "block-ingress"},
        security_groups=[],
        vpc_flow_logs=[
            {"flow_log_id": "fl-in", "resource_id": "vpc-in-1", "region": "ap-south-1", "destination_type": "s3", "file_format": "parquet", "status": "ACTIVE"},
            {"flow_log_id": "fl-uk", "resource_id": "vpc-uk-1", "region": "eu-west-2", "destination_type": "s3", "file_format": "parquet", "status": "ACTIVE"},
        ],
        vpc_endpoints=[
            {"vpc_endpoint_id": "vpce-in-s3", "vpc_id": "vpc-in-1", "service_name": "com.amazonaws.ap-south-1.s3", "type": "Gateway", "region": "ap-south-1"},
            {"vpc_endpoint_id": "vpce-in-ddb", "vpc_id": "vpc-in-1", "service_name": "com.amazonaws.ap-south-1.dynamodb", "type": "Gateway", "region": "ap-south-1"},
        ],
        nat_gateways=[{"nat_gateway_id": "nat-in-1", "vpc_id": "vpc-in-1", "region": "ap-south-1", "state": "available"}],
        elastic_ips=[{"allocation_id": "eip-in-1", "public_ip": "13.126.1.1", "associated": True, "region": "ap-south-1"}],
        load_balancers=[
            {"name": "aegis-edge-alb", "arn": "arn:aws:elasticloadbalancing:ap-south-1:111122223333:loadbalancer/app/aegis-edge-alb/999", "scheme": "internet-facing", "region": "ap-south-1", "ssl_policies": ["ELBSecurityPolicy-TLS13-1-2-2021-06"], "has_waf": True, "target_count": 2}
        ],
        cloudtrails=[{"name": "aegis-org-trail", "region": "ap-south-1", "is_multi_region": True, "log_file_validation": True, "kms_key_id": "arn:aws:kms:ap-south-1:111122223333:key/kms-h1", "is_logging": True}],
        cloudwatch_log_groups=[
            {"name": "/aws/ecs/aegis", "region": "ap-south-1", "retention_in_days": 365, "stored_bytes": 4 * 1024**3, "log_group_class": "INFREQUENT_ACCESS"}
        ],
        guardduty_detectors=[
            {"detector_id": "gd-in", "region": "ap-south-1", "status": "ENABLED"},
            {"detector_id": "gd-uk", "region": "eu-west-2", "status": "ENABLED"},
        ],
        securityhub_hubs=[
            {"hub_arn": "arn:aws:securityhub:ap-south-1:111122223333:hub/default", "region": "ap-south-1"},
            {"hub_arn": "arn:aws:securityhub:eu-west-2:111122223333:hub/default", "region": "eu-west-2"},
        ],
        config_recorders=[
            {"name": "default", "region": "ap-south-1", "recording": True},
            {"name": "default", "region": "eu-west-2", "recording": True},
        ],
        backup_vaults=[{"name": "aegis-vault", "region": "ap-south-1", "locked": True}],
        ec2_instances=[
            {"instance_id": "i-h1", "instance_type": "c8g.large", "architecture": "arm64", "vpc_id": "vpc-in-1", "region": "ap-south-1", "state": "running", "imdsv2_tokens": "required"}
        ],
        lambda_functions=[
            {"function_name": "aegis-webhook", "runtime": "python3.13", "architectures": ["arm64"], "function_url_auth_type": "AWS_IAM", "env_var_keys": ["LOG_LEVEL"], "region": "ap-south-1"}
        ],
        ecs_task_definitions=[
            {"family": "aegis-core", "region": "ap-south-1", "cpu_architecture": "ARM64", "containers": [{"name": "core", "privileged": False, "env_keys": ["PORT"]}]}
        ],
        ecr_repositories=[{"name": "aegis-core", "region": "ap-south-1", "scan_on_push": True, "tag_mutability": "IMMUTABLE"}],
        bedrock_logging_config={"ap-south-1": True},
        bedrock_guardrails=[{"name": "dpdp-guardrail", "region": "ap-south-1"}],
        bedrock_inference_profiles=[{"id": "apac.anthropic.claude-3-5-sonnet", "region": "ap-south-1"}],
        sagemaker_notebooks=[
            {"name": "risk-scoring-nb", "region": "ap-south-1", "root_access": "Disabled", "direct_internet_access": "Disabled", "kms_key_id": "kms-h1"}
        ],
        savings_plans=[{"savingsPlanId": "sp-aegis-1"}],
        cost_optimization_hub_enabled=True,
    )
    return profile, snap


SCENARIO_CATALOG: dict[str, dict[str, str]] = {
    "india_fintech_startup": {
        "title": "India Fintech Startup (Mumbai + Accidental US Drift & FinOps Waste)",
        "description": "High-risk fintech profile in India (RBI/CERT-In/DPDP/PCI) with out-of-region S3/Bedrock in us-east-1, open SGs, legacy gp2/x86, missing VPC BPA/GuardDuty.",
    },
    "eu_genai_saas": {
        "title": "EU GenAI SaaS (Frankfurt + Cross-Border AI Prompt Drift)",
        "description": "German/EU AI SaaS (GDPR/NIS2/EU AI Act) with solid core infra but missing Bedrock Guardrails/Logging, US AI inference routing, and gp2 storage.",
    },
    "hardened_reference": {
        "title": "Hardened Sovereign Reference (India + UK Fintech)",
        "description": "Near-100% baseline demonstrating VPC BPA, Graviton4 c8g/r8g, Object Lock, GuardDuty, Security Hub CIS v5, Bedrock Guardrails, and Cost Optimization Hub.",
    },
}


def get_scenario_snapshot(name: str) -> tuple[CompanyProfile, AwsAccountSnapshot]:
    builders = {
        "india_fintech_startup": _india_fintech_startup,
        "eu_genai_saas": _eu_genai_saas,
        "hardened_reference": _hardened_reference,
    }
    if name not in builders:
        raise ValueError(f"Unknown scenario '{name}'. Choose from: {', '.join(sorted(builders))}")
    return builders[name]()
