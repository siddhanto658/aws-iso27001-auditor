"""Live read-only AWS Boto3 telemetry collector (supports STS AssumeRole + ExternalId & Moto mocks)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from aws_audit.collectors.base import BaseCollector
from aws_audit.models import AwsAccountSnapshot

logger = logging.getLogger(__name__)


def load_snapshot_file(path: Path | str) -> AwsAccountSnapshot:
    """Load an AwsAccountSnapshot from a JSON file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    data.setdefault("source_mode", "snapshot_file")
    return AwsAccountSnapshot.model_validate(data)


def _safe_call(fn: Any, *args: Any, default: Any = None, **kwargs: Any) -> Any:
    try:
        return fn(*args, **kwargs)
    except (ClientError, BotoCoreError, AttributeError, NotImplementedError, Exception) as exc:
        logger.debug("AWS API call %s fallback (%s)", getattr(fn, "__name__", str(fn)), exc)
        return default


def _safe_client_call(client: Any, method_name: str, default: Any = None, **kwargs: Any) -> Any:
    """Safely look up and invoke a boto3 client operation (handles newer operations on mocks/older botocore)."""
    try:
        fn = getattr(client, method_name)
    except AttributeError as exc:
        logger.debug("Client %s lacks operation %s (%s)", type(client).__name__, method_name, exc)
        return default
    return _safe_call(fn, default=default, **kwargs)


class Boto3Collector(BaseCollector):
    """Read-only AWS resource & configuration collector using boto3 (with optional AssumeRole)."""

    def __init__(
        self,
        profile_name: str | None = None,
        home_region: str = "ap-south-1",
        role_arn: str | None = None,
        external_id: str | None = None,
        session: boto3.Session | None = None,
    ) -> None:
        self.home_region = home_region
        self.role_arn = role_arn
        self.external_id = external_id
        self._base_session = session or boto3.Session(
            profile_name=profile_name,
            region_name=home_region,
        )
        self.session = self._resolve_session()

    def _resolve_session(self) -> boto3.Session:
        if not self.role_arn:
            return self._base_session
        sts = self._base_session.client("sts", region_name=self.home_region)
        params: dict[str, Any] = {
            "RoleArn": self.role_arn,
            "RoleSessionName": "CloudAegisReadOnlyAudit",
        }
        if self.external_id:
            params["ExternalId"] = self.external_id
        resp = sts.assume_role(**params)
        creds = resp["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=self.home_region,
        )

    def collect(self, regions: list[str] | None = None) -> AwsAccountSnapshot:
        sts = self.session.client("sts", region_name=self.home_region)
        ident = _safe_call(sts.get_caller_identity, default={}) or {}
        account_id = ident.get("Account", "000000000000")

        ec2_home = self.session.client("ec2", region_name=self.home_region)
        reg_resp = _safe_call(ec2_home.describe_regions, AllRegions=False, default={}) or {}
        enabled_regions = sorted(r["RegionName"] for r in reg_resp.get("Regions", []))
        target_regions = regions or ([self.home_region] if not enabled_regions else enabled_regions)
        # Deduplicate while preserving order
        target_regions = list(dict.fromkeys(target_regions))

        snap = AwsAccountSnapshot(
            account_id=account_id,
            home_region=self.home_region,
            source_mode="live_aws",
            enabled_regions=enabled_regions or target_regions,
        )

        self._collect_iam(snap)
        self._collect_s3(snap, account_id)

        active_regions: set[str] = set()
        for region in target_regions:
            has_workloads = self._collect_regional(snap, region)
            if has_workloads:
                active_regions.add(region)

        for bucket in snap.s3_buckets:
            if bucket.get("region"):
                active_regions.add(bucket["region"])

        snap.active_regions = sorted(active_regions or {self.home_region})
        self._collect_finops_account(snap)
        return snap

    def _collect_iam(self, snap: AwsAccountSnapshot) -> None:
        iam = self.session.client("iam", region_name=self.home_region)
        summary = _safe_call(iam.get_account_summary, default={}) or {}
        snap.iam_account_summary = summary.get("SummaryMap", {})

        aliases = _safe_call(iam.list_account_aliases, default={}) or {}
        if aliases.get("AccountAliases"):
            snap.account_alias = aliases["AccountAliases"][0]

        pw_policy = _safe_call(iam.get_account_password_policy, default=None)
        if pw_policy and "PasswordPolicy" in pw_policy:
            snap.iam_password_policy = pw_policy["PasswordPolicy"]

        users_resp = _safe_call(iam.list_users, default={}) or {}
        for u in users_resp.get("Users", []):
            uname = u["UserName"]
            mfa_resp = _safe_call(iam.list_mfa_devices, UserName=uname, default={}) or {}
            keys_resp = _safe_call(iam.list_access_keys, UserName=uname, default={}) or {}
            login_prof = _safe_call(iam.get_login_profile, UserName=uname, default=None)
            keys = []
            for k in keys_resp.get("AccessKeyMetadata", []):
                last_used = _safe_call(
                    iam.get_access_key_last_used, AccessKeyId=k["AccessKeyId"], default={}
                ) or {}
                lu_info = last_used.get("AccessKeyLastUsed", {})
                keys.append(
                    {
                        "AccessKeyId": k["AccessKeyId"],
                        "Status": k["Status"],
                        "CreateDate": k["CreateDate"].isoformat() if k.get("CreateDate") else None,
                        "LastUsedDate": (
                            lu_info["LastUsedDate"].isoformat() if lu_info.get("LastUsedDate") else None
                        ),
                    }
                )
            snap.iam_users.append(
                {
                    "UserName": uname,
                    "Arn": u.get("Arn", ""),
                    "HasLoginProfile": login_prof is not None,
                    "MfaCount": len(mfa_resp.get("MFADevices", [])),
                    "AccessKeys": keys,
                }
            )

        roles_resp = _safe_call(iam.list_roles, default={}) or {}
        for r in roles_resp.get("Roles", []):
            if r.get("Path", "").startswith("/aws-service-role/"):
                continue
            snap.iam_roles.append(
                {
                    "RoleName": r["RoleName"],
                    "Arn": r["Arn"],
                    "AssumeRolePolicyDocument": r.get("AssumeRolePolicyDocument", {}),
                }
            )

        pol_resp = _safe_call(iam.list_policies, Scope="Local", OnlyAttached=False, default={}) or {}
        for p in pol_resp.get("Policies", []):
            ver_id = p.get("DefaultVersionId", "v1")
            ver_resp = _safe_call(
                iam.get_policy_version, PolicyArn=p["Arn"], VersionId=ver_id, default={}
            ) or {}
            snap.iam_policies.append(
                {
                    "PolicyName": p["PolicyName"],
                    "Arn": p["Arn"],
                    "Document": ver_resp.get("PolicyVersion", {}).get("Document", {}),
                }
            )

        sso = self.session.client("sso-admin", region_name=self.home_region)
        sso_resp = _safe_call(sso.list_instances, default={}) or {}
        snap.sso_instances = sso_resp.get("Instances", [])

    def _collect_s3(self, snap: AwsAccountSnapshot, account_id: str) -> None:
        s3 = self.session.client("s3", region_name=self.home_region)
        s3control = self.session.client("s3control", region_name=self.home_region)

        bpa_acct = _safe_call(s3control.get_public_access_block, AccountId=account_id, default=None)
        if bpa_acct and "PublicAccessBlockConfiguration" in bpa_acct:
            snap.s3_account_bpa = bpa_acct["PublicAccessBlockConfiguration"]

        buckets_resp = _safe_call(s3.list_buckets, default={}) or {}
        for b in buckets_resp.get("Buckets", []):
            name = b["Name"]
            loc_resp = _safe_call(s3.get_bucket_location, Bucket=name, default={}) or {}
            loc = loc_resp.get("LocationConstraint") or "us-east-1"

            pab = _safe_call(s3.get_public_access_block, Bucket=name, default=None)
            enc = _safe_call(s3.get_bucket_encryption, Bucket=name, default=None)
            ver = _safe_call(s3.get_bucket_versioning, Bucket=name, default={}) or {}
            lock = _safe_call(s3.get_object_lock_configuration, Bucket=name, default=None)
            lifecycle = _safe_call(s3.get_bucket_lifecycle_configuration, Bucket=name, default=None)
            pol_raw = _safe_call(s3.get_bucket_policy, Bucket=name, default=None)
            policy_doc = {}
            if pol_raw and "Policy" in pol_raw:
                try:
                    policy_doc = json.loads(pol_raw["Policy"])
                except json.JSONDecodeError:
                    policy_doc = {}

            snap.s3_buckets.append(
                {
                    "name": name,
                    "region": loc,
                    "public_access_block": (pab or {}).get("PublicAccessBlockConfiguration"),
                    "encrypted": enc is not None,
                    "encryption": (enc or {}).get("ServerSideEncryptionConfiguration", {}),
                    "versioning_status": ver.get("Status", "Disabled"),
                    "object_lock_enabled": bool(
                        lock and lock.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled") == "Enabled"
                    ),
                    "has_lifecycle_or_tiering": bool(lifecycle and lifecycle.get("Rules")),
                    "lifecycle_rules": (lifecycle or {}).get("Rules", []),
                    "policy": policy_doc,
                    "is_audit_bucket": any(
                        kw in name.lower() for kw in ("audit", "cloudtrail", "log", "compliance", "vault")
                    ),
                }
            )

    def _collect_regional(self, snap: AwsAccountSnapshot, region: str) -> bool:
        """Collect regional resources; returns True if region contains active workloads."""
        found_workload = False
        ec2 = self.session.client("ec2", region_name=region)

        # EBS default encryption
        ebs_def = _safe_call(ec2.get_ebs_encryption_by_default, default=None)
        if ebs_def is not None:
            snap.ebs_encryption_by_default[region] = bool(ebs_def.get("EbsEncryptionByDefault", False))

        # VPC Block Public Access (AWS 2024-2026 feature)
        bpa_resp = _safe_client_call(ec2, "get_vpc_block_public_access_options", default=None)
        if bpa_resp and "VpcBlockPublicAccessOptions" in bpa_resp:
            snap.vpc_block_public_access[region] = bpa_resp["VpcBlockPublicAccessOptions"].get(
                "InternetGatewayBlockMode", "off"
            )

        # VPCs
        vpcs = (_safe_call(ec2.describe_vpcs, default={}) or {}).get("Vpcs", [])
        for v in vpcs:
            snap.vpcs.append(
                {
                    "vpc_id": v["VpcId"],
                    "region": region,
                    "is_default": v.get("IsDefault", False),
                    "cidr": v.get("CidrBlock", ""),
                }
            )
            if not v.get("IsDefault", False):
                found_workload = True

        # Security Groups
        sgs = (_safe_call(ec2.describe_security_groups, default={}) or {}).get("SecurityGroups", [])
        for sg in sgs:
            snap.security_groups.append(
                {
                    "group_id": sg["GroupId"],
                    "group_name": sg.get("GroupName", ""),
                    "vpc_id": sg.get("VpcId", ""),
                    "region": region,
                    "ip_permissions": sg.get("IpPermissions", []),
                    "ip_permissions_egress": sg.get("IpPermissionsEgress", []),
                }
            )

        # Flow Logs, VPC Endpoints, NAT Gateways, EIPs
        flow_logs = (_safe_call(ec2.describe_flow_logs, default={}) or {}).get("FlowLogs", [])
        for fl in flow_logs:
            snap.vpc_flow_logs.append(
                {
                    "flow_log_id": fl.get("FlowLogId", ""),
                    "resource_id": fl.get("ResourceId", ""),
                    "region": region,
                    "destination_type": fl.get("LogDestinationType", "cloud-watch-logs"),
                    "file_format": (fl.get("DestinationOptions") or {}).get("FileFormat", "plain-text"),
                    "status": fl.get("FlowLogStatus", "ACTIVE"),
                }
            )

        endpoints = (_safe_call(ec2.describe_vpc_endpoints, default={}) or {}).get("VpcEndpoints", [])
        for ep in endpoints:
            snap.vpc_endpoints.append(
                {
                    "vpc_endpoint_id": ep["VpcEndpointId"],
                    "vpc_id": ep["VpcId"],
                    "service_name": ep.get("ServiceName", ""),
                    "type": ep.get("VpcEndpointType", ""),
                    "region": region,
                }
            )

        nats = (_safe_call(ec2.describe_nat_gateways, default={}) or {}).get("NatGateways", [])
        for ng in nats:
            if ng.get("State") != "deleted":
                found_workload = True
                snap.nat_gateways.append(
                    {
                        "nat_gateway_id": ng["NatGatewayId"],
                        "vpc_id": ng.get("VpcId", ""),
                        "region": region,
                        "state": ng.get("State", ""),
                    }
                )

        eips = (_safe_call(ec2.describe_addresses, default={}) or {}).get("Addresses", [])
        for addr in eips:
            snap.elastic_ips.append(
                {
                    "allocation_id": addr.get("AllocationId", addr.get("PublicIp", "")),
                    "public_ip": addr.get("PublicIp", ""),
                    "associated": bool(addr.get("AssociationId")),
                    "region": region,
                }
            )

        # EC2 Instances
        res_resp = _safe_call(ec2.describe_instances, default={}) or {}
        for res in res_resp.get("Reservations", []):
            for inst in res.get("Instances", []):
                state = (inst.get("State") or {}).get("Name", "")
                if state in ("terminated", "shutting-down"):
                    continue
                found_workload = True
                snap.ec2_instances.append(
                    {
                        "instance_id": inst["InstanceId"],
                        "instance_type": inst.get("InstanceType", ""),
                        "architecture": inst.get("Architecture", "x86_64"),
                        "vpc_id": inst.get("VpcId", ""),
                        "region": region,
                        "state": state,
                        "imdsv2_tokens": (inst.get("MetadataOptions") or {}).get("HttpTokens", "optional"),
                    }
                )

        # EBS Volumes & Snapshots
        vols = (_safe_call(ec2.describe_volumes, default={}) or {}).get("Volumes", [])
        for vol in vols:
            found_workload = True
            snap.ebs_volumes.append(
                {
                    "volume_id": vol["VolumeId"],
                    "size_gb": vol.get("Size", 0),
                    "volume_type": vol.get("VolumeType", "gp2"),
                    "encrypted": bool(vol.get("Encrypted", False)),
                    "state": vol.get("State", ""),
                    "region": region,
                }
            )

        snaps = (_safe_call(ec2.describe_snapshots, OwnerIds=["self"], default={}) or {}).get(
            "Snapshots", []
        )
        for s in snaps:
            snap.ebs_snapshots.append(
                {
                    "snapshot_id": s["SnapshotId"],
                    "volume_size_gb": s.get("VolumeSize", 0),
                    "encrypted": bool(s.get("Encrypted", False)),
                    "start_time": s["StartTime"].isoformat() if s.get("StartTime") else None,
                    "region": region,
                }
            )

        # KMS Keys
        kms = self.session.client("kms", region_name=region)
        keys = (_safe_call(kms.list_keys, default={}) or {}).get("Keys", [])
        for k in keys:
            meta = (_safe_call(kms.describe_key, KeyId=k["KeyId"], default={}) or {}).get(
                "KeyMetadata", {}
            )
            if meta.get("KeyManager") == "CUSTOMER" and meta.get("KeyState") == "Enabled":
                rot = _safe_call(kms.get_key_rotation_status, KeyId=k["KeyId"], default={}) or {}
                snap.kms_keys.append(
                    {
                        "key_id": k["KeyId"],
                        "region": region,
                        "key_manager": "CUSTOMER",
                        "rotation_enabled": bool(rot.get("KeyRotationEnabled", False)),
                    }
                )

        # RDS
        rds = self.session.client("rds", region_name=region)
        dbs = (_safe_call(rds.describe_db_instances, default={}) or {}).get("DBInstances", [])
        for db in dbs:
            found_workload = True
            snap.rds_instances.append(
                {
                    "db_identifier": db["DBInstanceIdentifier"],
                    "instance_class": db.get("DBInstanceClass", ""),
                    "engine": db.get("Engine", ""),
                    "encrypted": bool(db.get("StorageEncrypted", False)),
                    "publicly_accessible": bool(db.get("PubliclyAccessible", False)),
                    "backup_retention_period": int(db.get("BackupRetentionPeriod", 0)),
                    "region": region,
                }
            )

        # Secrets Manager
        sm = self.session.client("secretsmanager", region_name=region)
        secs = (_safe_call(sm.list_secrets, default={}) or {}).get("SecretList", [])
        for sec in secs:
            snap.secrets.append(
                {
                    "name": sec["Name"],
                    "region": region,
                    "rotation_enabled": bool(sec.get("RotationEnabled", False)),
                    "last_rotated": sec["LastRotatedDate"].isoformat() if sec.get("LastRotatedDate") else None,
                }
            )

        # Lambda
        lam = self.session.client("lambda", region_name=region)
        fns = (_safe_call(lam.list_functions, default={}) or {}).get("Functions", [])
        for fn in fns:
            found_workload = True
            url_cfg = _safe_call(lam.get_function_url_config, FunctionName=fn["FunctionName"], default=None)
            env_vars = ((fn.get("Environment") or {}).get("Variables") or {})
            snap.lambda_functions.append(
                {
                    "function_name": fn["FunctionName"],
                    "runtime": fn.get("Runtime", ""),
                    "architectures": fn.get("Architectures", ["x86_64"]),
                    "function_url_auth_type": url_cfg.get("AuthType") if url_cfg else None,
                    "env_var_keys": list(env_vars.keys()),
                    "region": region,
                }
            )

        # ECS & ECR
        ecs = self.session.client("ecs", region_name=region)
        td_arns = (_safe_call(ecs.list_task_definitions, default={}) or {}).get("taskDefinitionArns", [])
        for arn in td_arns[:25]:
            td = (_safe_call(ecs.describe_task_definition, taskDefinition=arn, default={}) or {}).get(
                "taskDefinition", {}
            )
            if td:
                found_workload = True
                snap.ecs_task_definitions.append(
                    {
                        "family": td.get("family", arn),
                        "region": region,
                        "cpu_architecture": (td.get("runtimePlatform") or {}).get("cpuArchitecture", "X86_64"),
                        "containers": [
                            {
                                "name": c.get("name", ""),
                                "privileged": bool(c.get("privileged", False)),
                                "env_keys": [e.get("name", "") for e in c.get("environment", [])],
                            }
                            for c in td.get("containerDefinitions", [])
                        ],
                    }
                )

        ecr = self.session.client("ecr", region_name=region)
        repos = (_safe_call(ecr.describe_repositories, default={}) or {}).get("repositories", [])
        for repo in repos:
            snap.ecr_repositories.append(
                {
                    "name": repo["repositoryName"],
                    "region": region,
                    "scan_on_push": bool((repo.get("imageScanningConfiguration") or {}).get("scanOnPush")),
                    "tag_mutability": repo.get("imageTagMutability", "MUTABLE"),
                }
            )

        # CloudTrail, CloudWatch Logs, GuardDuty, SecurityHub, Config, Backup
        ct = self.session.client("cloudtrail", region_name=region)
        trails = (_safe_call(ct.describe_trails, includeShadowTrails=False, default={}) or {}).get(
            "trailList", []
        )
        for tr in trails:
            status = _safe_call(ct.get_trail_status, Name=tr["TrailARN"], default={}) or {}
            snap.cloudtrails.append(
                {
                    "name": tr["Name"],
                    "region": region,
                    "is_multi_region": bool(tr.get("IsMultiRegionTrail", False)),
                    "log_file_validation": bool(tr.get("LogFileValidationEnabled", False)),
                    "kms_key_id": tr.get("KmsKeyId"),
                    "is_logging": bool(status.get("IsLogging", False)),
                }
            )

        logs = self.session.client("logs", region_name=region)
        groups = (_safe_call(logs.describe_log_groups, default={}) or {}).get("logGroups", [])
        for lg in groups:
            snap.cloudwatch_log_groups.append(
                {
                    "name": lg["logGroupName"],
                    "region": region,
                    "retention_in_days": lg.get("retentionInDays"),
                    "stored_bytes": int(lg.get("storedBytes", 0)),
                    "log_group_class": lg.get("logGroupClass", "STANDARD"),
                }
            )

        gd = self.session.client("guardduty", region_name=region)
        det_ids = (_safe_call(gd.list_detectors, default={}) or {}).get("DetectorIds", [])
        for did in det_ids:
            det = _safe_call(gd.get_detector, DetectorId=did, default={}) or {}
            snap.guardduty_detectors.append(
                {"detector_id": did, "region": region, "status": det.get("Status", "DISABLED")}
            )

        sh = self.session.client("securityhub", region_name=region)
        hub = _safe_call(sh.describe_hub, default=None)
        if hub and "HubArn" in hub:
            snap.securityhub_hubs.append({"hub_arn": hub["HubArn"], "region": region})

        cfg = self.session.client("config", region_name=region)
        rec_status = (_safe_call(cfg.describe_configuration_recorder_status, default={}) or {}).get(
            "ConfigurationRecordersStatus", []
        )
        for rec in rec_status:
            snap.config_recorders.append(
                {
                    "name": rec.get("name", "default"),
                    "region": region,
                    "recording": bool(rec.get("recording", False)),
                }
            )

        bkp = self.session.client("backup", region_name=region)
        vaults = (_safe_call(bkp.list_backup_vaults, default={}) or {}).get("BackupVaultList", [])
        for v in vaults:
            snap.backup_vaults.append(
                {
                    "name": v["BackupVaultName"],
                    "region": region,
                    "locked": bool(v.get("Locked", False)),
                }
            )

        # IAM Access Analyzer per region
        aa = self.session.client("accessanalyzer", region_name=region)
        analyzers = (_safe_call(aa.list_analyzers, default={}) or {}).get("analyzers", [])
        for az in analyzers:
            snap.access_analyzers.append(
                {
                    "name": az["name"],
                    "type": az.get("type", "ACCOUNT"),
                    "status": az.get("status", ""),
                    "region": region,
                }
            )

        # Bedrock & SageMaker AI Governance
        bedrock = self.session.client("bedrock", region_name=region)
        blog = _safe_client_call(bedrock, "get_model_invocation_logging_configuration", default=None)
        if blog and blog.get("loggingConfig"):
            snap.bedrock_logging_config[region] = True
        grs = (_safe_client_call(bedrock, "list_guardrails", default={}) or {}).get("guardrails", [])
        for g in grs:
            snap.bedrock_guardrails.append({"name": g.get("name", ""), "region": region})

        smaker = self.session.client("sagemaker", region_name=region)
        nbs = (_safe_call(smaker.list_notebook_instances, default={}) or {}).get("NotebookInstances", [])
        for nb in nbs:
            found_workload = True
            det_nb = _safe_call(
                smaker.describe_notebook_instance,
                NotebookInstanceName=nb["NotebookInstanceName"],
                default={},
            ) or {}
            snap.sagemaker_notebooks.append(
                {
                    "name": nb["NotebookInstanceName"],
                    "region": region,
                    "root_access": det_nb.get("RootAccess", "Enabled"),
                    "direct_internet_access": det_nb.get("DirectInternetAccess", "Enabled"),
                    "kms_key_id": det_nb.get("KmsKeyId"),
                }
            )

        # ALBs
        elbv2 = self.session.client("elbv2", region_name=region)
        lbs = (_safe_call(elbv2.describe_load_balancers, default={}) or {}).get("LoadBalancers", [])
        for lb in lbs:
            found_workload = True
            listeners = (_safe_call(
                elbv2.describe_listeners, LoadBalancerArn=lb["LoadBalancerArn"], default={}
            ) or {}).get("Listeners", [])
            tgs = (_safe_call(
                elbv2.describe_target_groups, LoadBalancerArn=lb["LoadBalancerArn"], default={}
            ) or {}).get("TargetGroups", [])
            healthy_targets = 0
            for tg in tgs:
                th = (_safe_call(
                    elbv2.describe_target_health, TargetGroupArn=tg["TargetGroupArn"], default={}
                ) or {}).get("TargetHealthDescriptions", [])
                healthy_targets += len(th)
            snap.load_balancers.append(
                {
                    "name": lb["LoadBalancerName"],
                    "arn": lb["LoadBalancerArn"],
                    "scheme": lb.get("Scheme", "internet-facing"),
                    "region": region,
                    "ssl_policies": [
                        lst.get("SslPolicy", "")
                        for lst in listeners
                        if lst.get("Protocol") == "HTTPS"
                    ],
                    "has_waf": False,
                    "target_count": healthy_targets,
                }
            )

        return found_workload

    def _collect_finops_account(self, snap: AwsAccountSnapshot) -> None:
        sp = self.session.client("savingsplans", region_name="us-east-1")
        active_sp = (_safe_call(sp.describe_savings_plans, states=["active"], default={}) or {}).get(
            "savingsPlans", []
        )
        snap.savings_plans = active_sp

        coh = self.session.client("cost-optimization-hub", region_name="us-east-1")
        prefs = _safe_client_call(coh, "get_preferences", default=None)
        snap.cost_optimization_hub_enabled = prefs is not None
