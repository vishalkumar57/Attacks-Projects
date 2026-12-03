"""Data models, validation, canonical fingerprinting, and clock-skew normalization."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
from typing import Any

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
KILL_CHAIN_STAGES = {"secret_exposure", "secret_in_prompt", "unusual_outbound"}
REQUIRED_FIELDS = (
    "event_id",
    "tenant_id",
    "product",
    "event_type",
    "severity",
    "asset_id",
    "agent_id",
    "occurred_at",
    "received_at",
)

# Threshold above which occurred_at > received_at indicates forward clock skew (seconds).
FUTURE_SKEW_THRESHOLD_SECONDS = 300
# Snap detected timezone/clock skew to nearest 30-minute boundary (seconds).
SKEW_BUCKET_SECONDS = 1800


def parse_utc_timestamp(value: Any) -> datetime:
    """Parse an ISO-8601 UTC timestamp string into a timezone-aware UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp must be a non-empty string")
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_utc_timestamp(dt: datetime) -> str:
    """Format a UTC datetime canonically with trailing 'Z'."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_skew_correction(occurred_at: datetime, received_at: datetime) -> int:
    """Return forward clock-skew offset (in seconds) if occurred_at is implausibly ahead of received_at."""
    ahead_seconds = (occurred_at - received_at).total_seconds()
    if ahead_seconds <= FUTURE_SKEW_THRESHOLD_SECONDS:
        return 0
    buckets = round(ahead_seconds / SKEW_BUCKET_SECONDS)
    return max(SKEW_BUCKET_SECONDS, int(buckets * SKEW_BUCKET_SECONDS))


def compute_fingerprint(
    tenant_id: str,
    product: str,
    event_type: str,
    severity: str,
    asset_id: str,
    agent_id: str,
    secret_id: str | None,
    occurred_at_iso: str,
) -> str:
    """Compute a deterministic content fingerprint excluding collector event_id and received_at."""
    payload = "|".join(
        [
            tenant_id,
            product,
            event_type,
            severity,
            asset_id,
            agent_id,
            secret_id or "",
            occurred_at_iso,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass
class CanonicalEvent:
    """Validated, normalized, deduplicated security event."""

    fingerprint: str
    tenant_id: str
    product: str
    event_type: str
    severity: str
    asset_id: str
    agent_id: str
    secret_id: str | None
    occurred_at: datetime
    received_at: datetime
    normalized_occurred_at: datetime
    skew_corrected_seconds: int
    event_ids: list[str] = field(default_factory=list)
    first_seen_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def primary_event_id(self) -> str:
        """Return deterministic smallest event_id across collector retries."""
        return min(self.event_ids)

    @property
    def lag_seconds(self) -> int:
        """Arrival lag relative to normalized occurrence time."""
        return int((self.received_at - self.normalized_occurred_at).total_seconds())

    def to_dict(self, reason: str | None = None) -> dict[str, Any]:
        """Serialize canonical event for API responses and persistence."""
        data: dict[str, Any] = {
            "event_id": self.primary_event_id,
            "alias_event_ids": [eid for eid in sorted(self.event_ids) if eid != self.primary_event_id],
            "fingerprint": self.fingerprint,
            "tenant_id": self.tenant_id,
            "product": self.product,
            "event_type": self.event_type,
            "severity": self.severity,
            "asset_id": self.asset_id,
            "agent_id": self.agent_id,
            "secret_id": self.secret_id,
            "occurred_at": format_utc_timestamp(self.occurred_at),
            "normalized_occurred_at": format_utc_timestamp(self.normalized_occurred_at),
            "received_at": format_utc_timestamp(self.received_at),
            "skew_corrected_seconds": self.skew_corrected_seconds,
            "arrival_lag_seconds": self.lag_seconds,
        }
        if reason is not None:
            data["reason"] = reason
        return data


@dataclass
class IncidentHistoryEntry:
    """Immutable audit log entry recording how an incident changed over time."""

    version: int
    timestamp: str
    change_type: str
    summary: str
    event_ids_added: list[str] = field(default_factory=list)
    previous_severity: str | None = None
    new_severity: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "timestamp": self.timestamp,
            "change_type": self.change_type,
            "summary": self.summary,
            "event_ids_added": self.event_ids_added,
            "previous_severity": self.previous_severity,
            "new_severity": self.new_severity,
        }


@dataclass
class Incident:
    """Correlated, explainable, tenant-scoped security incident."""

    incident_id: str
    tenant_id: str
    status: str  # "open" | "suppressed"
    severity: str
    confidence: str  # "high" | "medium" | "low"
    promotion_rules: list[str]
    title: str
    assets: list[str]
    secrets: list[str]
    products: list[str]
    event_types: list[str]
    first_occurred_at: str
    last_occurred_at: str
    events: list[dict[str, Any]]
    history: list[IncidentHistoryEntry] = field(default_factory=list)
    canonical_signature: str = ""

    def to_dict(self, include_history: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "incident_id": self.incident_id,
            "tenant_id": self.tenant_id,
            "status": self.status,
            "severity": self.severity,
            "confidence": self.confidence,
            "promotion_rules": self.promotion_rules,
            "title": self.title,
            "assets": self.assets,
            "secrets": self.secrets,
            "products": self.products,
            "event_types": self.event_types,
            "event_count": len(self.events),
            "first_occurred_at": self.first_occurred_at,
            "last_occurred_at": self.last_occurred_at,
            "canonical_signature": self.canonical_signature,
            "events": self.events,
        }
        if include_history:
            payload["history"] = [h.to_dict() for h in self.history]
        return payload


def parse_event_record(raw: str | dict[str, Any]) -> CanonicalEvent:
    """Validate and normalize a raw JSON line or dictionary into a CanonicalEvent."""
    if isinstance(raw, str):
        obj = json.loads(raw)
    elif isinstance(raw, dict):
        obj = raw
    else:
        raise ValueError("Event must be a JSON string or dict")

    if not isinstance(obj, dict):
        raise ValueError("Event payload must be a JSON object")

    for field_name in REQUIRED_FIELDS:
        val = obj.get(field_name)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Missing or invalid required field: {field_name}")

    severity = obj["severity"].strip().lower()
    if severity not in SEVERITY_RANK:
        raise ValueError(f"Invalid severity: {severity}")

    secret_raw = obj.get("secret_id")
    if secret_raw is not None and (not isinstance(secret_raw, str) or not secret_raw.strip()):
        secret_id = None
    else:
        secret_id = secret_raw.strip() if isinstance(secret_raw, str) else None

    occurred_at = parse_utc_timestamp(obj["occurred_at"])
    received_at = parse_utc_timestamp(obj["received_at"])
    skew_sec = compute_skew_correction(occurred_at, received_at)
    normalized_occ = occurred_at - timedelta(seconds=skew_sec)

    tenant_id = obj["tenant_id"].strip()
    product = obj["product"].strip()
    event_type = obj["event_type"].strip()
    asset_id = obj["asset_id"].strip()
    agent_id = obj["agent_id"].strip()
    event_id = obj["event_id"].strip()

    occ_iso = format_utc_timestamp(occurred_at)
    fingerprint = compute_fingerprint(
        tenant_id=tenant_id,
        product=product,
        event_type=event_type,
        severity=severity,
        asset_id=asset_id,
        agent_id=agent_id,
        secret_id=secret_id,
        occurred_at_iso=occ_iso,
    )

    return CanonicalEvent(
        fingerprint=fingerprint,
        tenant_id=tenant_id,
        product=product,
        event_type=event_type,
        severity=severity,
        asset_id=asset_id,
        agent_id=agent_id,
        secret_id=secret_id,
        occurred_at=occurred_at,
        received_at=received_at,
        normalized_occurred_at=normalized_occ,
        skew_corrected_seconds=skew_sec,
        event_ids=[event_id],
        first_seen_at=received_at,
    )
