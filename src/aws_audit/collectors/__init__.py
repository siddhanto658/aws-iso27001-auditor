"""AWS Telemetry Collectors (Live Boto3 + Built-In Realistic Scenarios)."""

from aws_audit.collectors.aws_boto3 import Boto3Collector, load_snapshot_file
from aws_audit.collectors.base import BaseCollector
from aws_audit.collectors.scenarios import SCENARIO_CATALOG, get_scenario_snapshot

__all__ = [
    "BaseCollector",
    "Boto3Collector",
    "SCENARIO_CATALOG",
    "get_scenario_snapshot",
    "load_snapshot_file",
]
