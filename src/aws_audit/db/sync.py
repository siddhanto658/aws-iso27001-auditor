"""Live & offline knowledge-base synchronization from AWS What's New RSS and YAML catalogs."""

from __future__ import annotations

import hashlib
import re
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as ET
from defusedxml.ElementTree import ParseError

from aws_audit.db.repository import KnowledgeBaseDB
from aws_audit.models import AwsFeature

AWS_WHATS_NEW_RSS = "https://aws.amazon.com/about-aws/whats-new/recent/feed/"
RELEVANT_KEYWORDS: dict[str, tuple[str, str]] = {
    "vpc": ("Amazon VPC", "security"),
    "security hub": ("AWS Security Hub", "security"),
    "guardduty": ("Amazon GuardDuty", "observability"),
    "iam": ("AWS IAM", "security"),
    "bedrock": ("Amazon Bedrock", "ai_governance"),
    "sagemaker": ("Amazon SageMaker", "ai_governance"),
    "graviton": ("Amazon EC2 / Graviton", "cost_finops"),
    "cost optimization": ("AWS Cost Optimization Hub", "cost_finops"),
    "savings plan": ("AWS Savings Plans", "cost_finops"),
    "s3": ("Amazon S3", "cost_finops"),
    "kms": ("AWS KMS", "security"),
    "cloudtrail": ("AWS CloudTrail", "observability"),
    "backup": ("AWS Backup", "resiliency"),
    "ebs": ("Amazon EBS", "cost_finops"),
    "access analyzer": ("AWS IAM Access Analyzer", "security"),
}


def _classify_item(title: str, description: str) -> tuple[str, str] | None:
    text = f"{title} {description}".lower()
    for kw, (service, category) in RELEVANT_KEYWORDS.items():
        if re.search(rf"\b{re.escape(kw)}\d*\b", text):
            return service, category
    return None


def _clean_html(raw: str) -> str:
    stripped = re.sub(r"<[^>]+>", " ", raw or "")
    return re.sub(r"\s+", " ", stripped).strip()


def parse_aws_rss_items(xml_bytes: bytes, limit: int = 15) -> list[AwsFeature]:
    """Parse AWS What's New RSS XML into relevant security/FinOps/AI AwsFeature items."""
    root = ET.fromstring(xml_bytes)
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    features: list[AwsFeature] = []

    for item in root.findall("./channel/item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        desc = _clean_html(item.findtext("description") or "")
        pub_date = (item.findtext("pubDate") or "").strip()

        classified = _classify_item(title, desc)
        if not classified:
            continue
        service, category = classified
        slug = hashlib.sha256(f"{title}|{link}".encode()).hexdigest()[:12]
        feat_id = f"aws-feed-{slug}"
        summary = desc[:260] + ("..." if len(desc) > 260 else "")

        features.append(
            AwsFeature(
                id=feat_id,
                name=title[:140],
                service=service,
                category=category,
                release_era=pub_date[:16] if pub_date else today,
                aws_guideline=summary or title,
                cost_impact_summary=(
                    "Review release notes for price-performance or storage/egress savings impact."
                    if category == "cost_finops"
                    else "Evaluate operational security vs minimal managed-service cost."
                ),
                security_impact_summary=(
                    "Security, governance, or residency enhancement announced via AWS What's New."
                ),
                doc_url=link,
                last_verified=today,
            )
        )
        if len(features) >= limit:
            break
    return features


def sync_aws_whats_new(
    db: KnowledgeBaseDB,
    include_live_rss: bool = True,
    rss_url: str = AWS_WHATS_NEW_RSS,
    seeds_dir: Path | None = None,
    timeout_sec: int = 8,
) -> dict[str, Any]:
    """Refresh local YAML catalogs and optionally pull recent AWS Security/FinOps/AI announcements."""
    seed_counts = db.seed_from_yaml(seeds_dir=seeds_dir)
    result: dict[str, Any] = {
        "seed_counts": seed_counts,
        "rss_status": "SKIPPED",
        "rss_inserted": 0,
        "rss_updated": 0,
        "fetched_titles": [],
    }

    if not include_live_rss:
        return result

    try:
        if not rss_url.startswith("https://"):
            raise ValueError(f"Unsupported RSS URL scheme: {rss_url}")
        req = urllib.request.Request(rss_url, headers={"User-Agent": "CloudAegis-AWS-Audit/0.2"})
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:  # nosec B310
            xml_bytes = resp.read()
        features = parse_aws_rss_items(xml_bytes)
        inserted = 0
        updated = 0
        for feat in features:
            outcome = db.upsert_aws_feature(feat)
            if outcome == "inserted":
                inserted += 1
            else:
                updated += 1
            result["fetched_titles"].append(feat.name)

        result["rss_status"] = "SYNCED"
        result["rss_inserted"] = inserted
        result["rss_updated"] = updated
        db.log_sync_event(
            source="aws_whats_new_rss",
            items_added=inserted,
            items_updated=updated,
            status="SUCCESS",
            details=f"Fetched {len(features)} relevant security/FinOps/AI announcements from AWS feed.",
        )
    except (urllib.error.URLError, TimeoutError, ParseError, ValueError, OSError) as exc:
        result["rss_status"] = f"OFFLINE_FALLBACK ({type(exc).__name__})"
        db.log_sync_event(
            source="aws_whats_new_rss",
            items_added=0,
            items_updated=0,
            status="FALLBACK",
            details=f"Live RSS unavailable ({exc}); retained verified local catalog.",
        )

    return result
