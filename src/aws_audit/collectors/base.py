"""Collector base interface."""

from __future__ import annotations

from abc import ABC, abstractmethod

from aws_audit.models import AwsAccountSnapshot


class BaseCollector(ABC):
    """Collects read-only AWS posture and cost metadata into an AwsAccountSnapshot."""

    @abstractmethod
    def collect(self, regions: list[str] | None = None) -> AwsAccountSnapshot:
        """Return a normalized AwsAccountSnapshot."""
