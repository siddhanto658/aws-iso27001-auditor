"""Spectrum 5: Compute, Containers & Serverless Hardening evaluators."""

from __future__ import annotations

from aws_audit.auditors.common import (
    DEPRECATED_LAMBDA_RUNTIMES,
    CheckFn,
    has_secret_like_env,
    make_finding,
)
from aws_audit.models import (
    AuditRule,
    AwsAccountSnapshot,
    CheckStatus,
    CompanyProfile,
    Finding,
    ResolvedJurisdictionContext,
)


def check_ec2_imdsv2_required(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    if not snap.ec2_instances:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:ec2",
                snap.home_region,
                "No running EC2 instances detected.",
            )
        ]
    findings = [
        make_finding(
            rule,
            CheckStatus.FAIL,
            f"ec2/{inst['instance_id']}",
            inst.get("region", snap.home_region),
            f"EC2 instance '{inst['instance_id']}' allows IMDSv1 (HttpTokens={inst.get('imdsv2_tokens', 'optional')}).",
        )
        for inst in snap.ec2_instances
        if inst.get("imdsv2_tokens") != "required"
    ]
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:ec2-imdsv2",
            snap.home_region,
            f"All {len(snap.ec2_instances)} EC2 instance(s) enforce IMDSv2 (HttpTokens=required).",
        )
    ]


def check_lambda_runtime_and_auth_hygiene(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    if not snap.lambda_functions:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:lambda",
                snap.home_region,
                "No AWS Lambda functions detected.",
            )
        ]
    findings: list[Finding] = []
    for fn in snap.lambda_functions:
        issues = []
        runtime = str(fn.get("runtime", "")).lower()
        if runtime in DEPRECATED_LAMBDA_RUNTIMES:
            issues.append(f"deprecated runtime '{runtime}'")
        if str(fn.get("function_url_auth_type", "")).upper() == "NONE":
            issues.append("unauthenticated Function URL (AuthType=NONE)")
        sec_keys = has_secret_like_env(fn.get("env_var_keys", []))
        if sec_keys:
            issues.append(f"potential plaintext secrets in env vars {sec_keys}")
        if issues:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"lambda/{fn['function_name']}",
                    fn.get("region", snap.home_region),
                    f"Lambda '{fn['function_name']}' fails hygiene: {', '.join(issues)}.",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:lambda",
            snap.home_region,
            f"All {len(snap.lambda_functions)} Lambda function(s) run supported runtimes with safe auth/env hygiene.",
        )
    ]


def check_ecs_and_ecr_hardening(
    rule: AuditRule,
    snap: AwsAccountSnapshot,
    _profile: CompanyProfile,
    _ctx: ResolvedJurisdictionContext,
) -> list[Finding]:
    if not snap.ecs_task_definitions and not snap.ecr_repositories:
        return [
            make_finding(
                rule,
                CheckStatus.NOT_APPLICABLE,
                f"account:{snap.account_id}:containers",
                snap.home_region,
                "No ECS task definitions or ECR repositories detected.",
            )
        ]
    findings: list[Finding] = []
    for td in snap.ecs_task_definitions:
        for c in td.get("containers", []):
            issues = []
            if c.get("privileged"):
                issues.append("privileged=True")
            sec_env = has_secret_like_env(c.get("env_keys", []))
            if sec_env:
                issues.append(f"plaintext env keys {sec_env}")
            if issues:
                findings.append(
                    make_finding(
                        rule,
                        CheckStatus.FAIL,
                        f"ecs/{td['family']}:{c.get('name', 'container')}",
                        td.get("region", snap.home_region),
                        f"ECS task '{td['family']}' container '{c.get('name')}' has {', '.join(issues)}.",
                    )
                )
    for repo in snap.ecr_repositories:
        issues = []
        if not repo.get("scan_on_push"):
            issues.append("scanOnPush=False")
        if repo.get("tag_mutability") != "IMMUTABLE":
            issues.append(f"tagMutability={repo.get('tag_mutability', 'MUTABLE')}")
        if issues:
            findings.append(
                make_finding(
                    rule,
                    CheckStatus.FAIL,
                    f"ecr/{repo['name']}",
                    repo.get("region", snap.home_region),
                    f"ECR repository '{repo['name']}' fails hardening: {', '.join(issues)}.",
                )
            )
    if findings:
        return findings
    return [
        make_finding(
            rule,
            CheckStatus.PASS,
            f"account:{snap.account_id}:containers",
            snap.home_region,
            "All ECS tasks and ECR repositories enforce non-privileged execution, scan-on-push, and immutable tags.",
        )
    ]


COMPUTE_SERVERLESS_CHECKS: dict[str, CheckFn] = {
    "ec2_imdsv2_required": check_ec2_imdsv2_required,
    "lambda_runtime_and_auth_hygiene": check_lambda_runtime_and_auth_hygiene,
    "ecs_and_ecr_hardening": check_ecs_and_ecr_hardening,
}
