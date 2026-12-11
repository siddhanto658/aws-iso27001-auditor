"""End-to-end AWS mock tests using moto and real Boto3Collector calls at $0 AWS cost."""

from __future__ import annotations

import json
from pathlib import Path

import boto3
from moto import mock_aws

from aws_audit.auditors.engine import AuditEngine
from aws_audit.collectors.aws_boto3 import Boto3Collector
from aws_audit.db.repository import KnowledgeBaseDB
from aws_audit.models import AuditReport, CheckStatus, CompanyProfile
from aws_audit.reporting.exporters import export_reports


@mock_aws
def test_moto_live_collector_to_full_report_pipeline(tmp_path: Path) -> None:
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        aws_session_token="testing",
        region_name="ap-south-1",
    )

    iam = session.client("iam")
    iam.create_user(UserName="dev-no-mfa")
    iam.create_login_profile(UserName="dev-no-mfa", Password="TempPassword123!")
    iam.create_access_key(UserName="dev-no-mfa")
    iam.create_policy(
        PolicyName="DangerWildcard",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            }
        ),
    )
    iam.create_role(
        RoleName="ExternalNoExtIdRole",
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
    )

    s3_in = session.client("s3", region_name="ap-south-1")
    s3_in.create_bucket(
        Bucket="moto-india-audit-bucket",
        CreateBucketConfiguration={"LocationConstraint": "ap-south-1"},
    )
    s3_us = session.client("s3", region_name="us-east-1")
    s3_us.create_bucket(Bucket="moto-us-residency-drift")

    ec2 = session.client("ec2", region_name="ap-south-1")
    vpc_resp = ec2.create_vpc(CidrBlock="10.50.0.0/16")
    vpc_id = vpc_resp["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="open-ssh", Description="test", VpcId=vpc_id)
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    ec2.create_volume(AvailabilityZone="ap-south-1a", Size=100, VolumeType="gp2", Encrypted=False)
    ec2.allocate_address(Domain="vpc")

    kms = session.client("kms", region_name="ap-south-1")
    kms.create_key(Description="Customer CMK without rotation")

    logs = session.client("logs", region_name="ap-south-1")
    logs.create_log_group(logGroupName="/aws/moto/never-expire")

    collector = Boto3Collector(home_region="ap-south-1", session=session)
    snap = collector.collect(regions=["ap-south-1", "us-east-1"])

    assert snap.source_mode == "live_aws"
    assert any(u["UserName"] == "dev-no-mfa" for u in snap.iam_users)
    assert any(b["name"] == "moto-us-residency-drift" for b in snap.s3_buckets)

    db = KnowledgeBaseDB(tmp_path / "moto.db")
    profile = CompanyProfile(
        company_name="Moto FinTech Ltd",
        operating_countries=["IN"],
        customer_regions=["IN"],
        industry="fintech",
    )
    report = AuditEngine(db).run(profile, snap)

    failed_ids = {f.rule_id for f in report.findings if f.status == CheckStatus.FAIL}
    assert {"IAM-002", "IAM-004", "IAM-005", "RES-001", "RES-005", "RES-007", "NET-002", "FIN-001", "FIN-002"} <= failed_ids
    assert report.est_monthly_savings_usd >= 5.65

    out = export_reports(report, out_dir=tmp_path / "out")
    assert out["json"].exists()
    assert out["json"].with_suffix(".json.sha256").exists()
    assert out["md"].exists()
    assert out["csv"].exists()
    assert out["html"].exists()

    reloaded = AuditReport.model_validate_json(out["json"].read_text(encoding="utf-8"))
    assert reloaded.run_id == report.run_id
    assert "Moto FinTech Ltd" in out["html"].read_text(encoding="utf-8")
    assert "ISO27001_2022" in out["md"].read_text(encoding="utf-8")


@mock_aws
def test_moto_sts_assume_role_collection() -> None:
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        aws_session_token="testing",
        region_name="ap-south-1",
    )
    iam = session.client("iam")
    role_resp = iam.create_role(
        RoleName="CloudAegisReadOnlyRole",
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"sts:ExternalId": "aegis-ext-123"}},
                    }
                ],
            }
        ),
    )
    collector = Boto3Collector(
        home_region="ap-south-1",
        role_arn=role_resp["Role"]["Arn"],
        external_id="aegis-ext-123",
        session=session,
    )
    snap = collector.collect(regions=["ap-south-1"])
    assert snap.account_id == "123456789012"
    assert snap.source_mode == "live_aws"
