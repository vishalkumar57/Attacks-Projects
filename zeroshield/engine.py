"""Deterministic, order-independent, tenant-isolated correlation engine."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
import hashlib
import json
import sqlite3
import threading
from typing import Any

from .models import (
    KILL_CHAIN_STAGES,
    SEVERITY_RANK,
    CanonicalEvent,
    Incident,
    IncidentHistoryEntry,
    format_utc_timestamp,
    parse_event_record,
)

CORRELATION_WINDOW_SECONDS = 4 * 3600  # 4 hours
HOST_CORROBORATION_WINDOW_SECONDS = 3600  # 60 minutes
PERIODIC_MIN_EVENTS = 6
PERIODIC_MIN_SPAN_SECONDS = 3600  # 1 hour
PERIODIC_MIN_MEDIAN_INTERVAL_SECONDS = 30
PERIODIC_CADENCE_MATCH_RATIO = 0.80
LATE_THRESHOLD_SECONDS = 300


def _median(values: list[float]) -> float:
    sorted_vals = sorted(values)
    mid = len(sorted_vals) // 2
    if len(sorted_vals) % 2 == 1:
        return float(sorted_vals[mid])
    return 0.5 * (sorted_vals[mid - 1] + sorted_vals[mid])


def _is_periodic_sequence(timestamps: list[float]) -> tuple[bool, float]:
    """Check whether sorted Unix timestamps follow a steady automated cadence."""
    if len(timestamps) < PERIODIC_MIN_EVENTS:
        return False, 0.0
    span = timestamps[-1] - timestamps[0]
    if span < PERIODIC_MIN_SPAN_SECONDS:
        return False, 0.0
    deltas = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1) if timestamps[i + 1] > timestamps[i]]
    if len(deltas) < PERIODIC_MIN_EVENTS - 1:
        return False, 0.0
    med = _median(deltas)
    if med < PERIODIC_MIN_MEDIAN_INTERVAL_SECONDS:
        return False, 0.0
    tolerance = max(15.0, 0.10 * med)
    matches = sum(1 for d in deltas if abs(d - med) <= tolerance)
    ratio = matches / len(deltas)
    return ratio >= PERIODIC_CADENCE_MATCH_RATIO, med


@dataclass
class _TenantState:
    canonical_events: dict[str, CanonicalEvent] = field(default_factory=dict)
    seen_event_ids: set[str] = field(default_factory=set)
    incidents: dict[str, Incident] = field(default_factory=dict)
    incident_aliases: dict[str, str] = field(default_factory=dict)
    suppressed_periodic_events: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Incremental indices for fast O(k) periodic/neighbor checks
    by_asset_bucket: dict[tuple[str, str, str], list[CanonicalEvent]] = field(default_factory=lambda: defaultdict(list))
    by_agent_bucket: dict[tuple[str, str, str], list[CanonicalEvent]] = field(default_factory=lambda: defaultdict(list))
    periodic_asset_reasons: dict[tuple[str, str, str], str] = field(default_factory=dict)
    periodic_agent_reasons: dict[tuple[str, str, str], str] = field(default_factory=dict)
    by_asset_all: dict[str, list[CanonicalEvent]] = field(default_factory=lambda: defaultdict(list))
    by_secret_all: dict[str, list[CanonicalEvent]] = field(default_factory=lambda: defaultdict(list))


class CorrelationEngine:
    """Tenant-isolated, order-independent security event correlation engine."""

    def __init__(self, db_path: str | None = None) -> None:
        self._lock = threading.RLock()
        self._tenants: dict[str, _TenantState] = defaultdict(_TenantState)
        self._quarantined: list[dict[str, Any]] = []
        self._db_path = db_path
        self._conn: sqlite3.Connection | None = None
        self._defer_commit = False
        if db_path is not None:
            self._init_db(db_path)
            self._load_from_db()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.commit()
                self._conn.close()
                self._conn = None

    def _init_db(self, db_path: str) -> None:
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS canonical_events (
                tenant_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, fingerprint)
            );
            CREATE TABLE IF NOT EXISTS seen_event_ids (
                tenant_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                PRIMARY KEY (tenant_id, event_id)
            );
            CREATE TABLE IF NOT EXISTS incidents (
                tenant_id TEXT NOT NULL,
                incident_id TEXT NOT NULL,
                status TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, incident_id)
            );
            CREATE TABLE IF NOT EXISTS incident_aliases (
                tenant_id TEXT NOT NULL,
                old_incident_id TEXT NOT NULL,
                current_incident_id TEXT NOT NULL,
                PRIMARY KEY (tenant_id, old_incident_id)
            );
            CREATE TABLE IF NOT EXISTS quarantined_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                raw_line TEXT NOT NULL,
                error TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def _index_event(self, state: _TenantState, ev: CanonicalEvent) -> None:
        if ev.severity != "critical":
            state.by_asset_bucket[(ev.asset_id, ev.event_type, ev.secret_id or "")].append(ev)
        if ev.severity not in ("high", "critical") and ev.event_type != "unusual_outbound":
            state.by_agent_bucket[(ev.agent_id, ev.event_type, ev.secret_id or "")].append(ev)
        state.by_asset_all[ev.asset_id].append(ev)
        if ev.secret_id:
            state.by_secret_all[ev.secret_id].append(ev)

    def _load_from_db(self) -> None:
        if self._conn is None:
            return
        cur = self._conn.cursor()
        for tenant_id, fp, payload_json in cur.execute("SELECT tenant_id, fingerprint, payload_json FROM canonical_events"):
            raw = json.loads(payload_json)
            ev = parse_event_record(
                {
                    "event_id": raw["event_ids"][0],
                    "tenant_id": raw["tenant_id"],
                    "product": raw["product"],
                    "event_type": raw["event_type"],
                    "severity": raw["severity"],
                    "asset_id": raw["asset_id"],
                    "agent_id": raw["agent_id"],
                    "secret_id": raw["secret_id"],
                    "occurred_at": raw["occurred_at"],
                    "received_at": raw["received_at"],
                }
            )
            ev.event_ids = sorted(raw["event_ids"])
            state = self._tenants[tenant_id]
            state.canonical_events[fp] = ev
            self._index_event(state, ev)
        for tenant_id, eid, _ in cur.execute("SELECT tenant_id, event_id, fingerprint FROM seen_event_ids"):
            self._tenants[tenant_id].seen_event_ids.add(eid)
        for tenant_id, old_id, cur_id in cur.execute("SELECT tenant_id, old_incident_id, current_incident_id FROM incident_aliases"):
            self._tenants[tenant_id].incident_aliases[old_id] = cur_id
        for tenant_id, inc_id, _, payload_json in cur.execute("SELECT tenant_id, incident_id, status, payload_json FROM incidents"):
            data = json.loads(payload_json)
            history = [IncidentHistoryEntry(**h) for h in data.get("history", [])]
            inc = Incident(
                incident_id=data["incident_id"],
                tenant_id=data["tenant_id"],
                status=data["status"],
                severity=data["severity"],
                confidence=data["confidence"],
                promotion_rules=data["promotion_rules"],
                title=data["title"],
                assets=data["assets"],
                secrets=data["secrets"],
                products=data["products"],
                event_types=data["event_types"],
                first_occurred_at=data["first_occurred_at"],
                last_occurred_at=data["last_occurred_at"],
                events=data["events"],
                history=history,
                canonical_signature=data.get("canonical_signature", ""),
            )
            self._tenants[tenant_id].incidents[inc_id] = inc
        for tenant_id, state in self._tenants.items():
            for bucket in state.by_asset_bucket:
                self._refresh_asset_periodic_bucket(state, bucket)
            for bucket in state.by_agent_bucket:
                self._refresh_agent_periodic_bucket(state, bucket)
            state.suppressed_periodic_events = self._collect_periodic_map(state)
        for raw_line, error in cur.execute("SELECT raw_line, error FROM quarantined_records"):
            self._quarantined.append({"raw_line": raw_line, "error": error})

    def _persist_tenant(
        self,
        tenant_id: str,
        new_event: CanonicalEvent | None = None,
        new_event_id: str | None = None,
        incidents_changed: bool = True,
    ) -> None:
        if self._conn is None:
            return
        state = self._tenants[tenant_id]
        if new_event is not None:
            ev_payload = {
                "event_ids": sorted(new_event.event_ids),
                "tenant_id": new_event.tenant_id,
                "product": new_event.product,
                "event_type": new_event.event_type,
                "severity": new_event.severity,
                "asset_id": new_event.asset_id,
                "agent_id": new_event.agent_id,
                "secret_id": new_event.secret_id,
                "occurred_at": format_utc_timestamp(new_event.occurred_at),
                "received_at": format_utc_timestamp(new_event.received_at),
            }
            self._conn.execute(
                "INSERT OR REPLACE INTO canonical_events (tenant_id, fingerprint, payload_json) VALUES (?, ?, ?)",
                (tenant_id, new_event.fingerprint, json.dumps(ev_payload)),
            )
        if new_event_id is not None:
            fp = new_event.fingerprint if new_event is not None else ""
            self._conn.execute(
                "INSERT OR IGNORE INTO seen_event_ids (tenant_id, event_id, fingerprint) VALUES (?, ?, ?)",
                (tenant_id, new_event_id, fp),
            )
        if incidents_changed:
            self._conn.execute("DELETE FROM incidents WHERE tenant_id = ?", (tenant_id,))
            for inc_id, inc in state.incidents.items():
                self._conn.execute(
                    "INSERT INTO incidents (tenant_id, incident_id, status, payload_json) VALUES (?, ?, ?, ?)",
                    (tenant_id, inc_id, inc.status, json.dumps(inc.to_dict(include_history=True))),
                )
            self._conn.execute("DELETE FROM incident_aliases WHERE tenant_id = ?", (tenant_id,))
            for old_id, cur_id in state.incident_aliases.items():
                self._conn.execute(
                    "INSERT INTO incident_aliases (tenant_id, old_incident_id, current_incident_id) VALUES (?, ?, ?)",
                    (tenant_id, old_id, cur_id),
                )
        if not self._defer_commit:
            self._conn.commit()

    def _refresh_asset_periodic_bucket(self, state: _TenantState, bucket: tuple[str, str, str]) -> bool:
        """Recompute periodic status for one (asset_id, event_type, secret_id) bucket. Returns True if status changed."""
        was_periodic = bucket in state.periodic_asset_reasons
        grp = state.by_asset_bucket.get(bucket, [])
        if len(grp) < PERIODIC_MIN_EVENTS:
            state.periodic_asset_reasons.pop(bucket, None)
            return was_periodic
        grp.sort(key=lambda e: (e.normalized_occurred_at, e.fingerprint))
        ts_list = [e.normalized_occurred_at.timestamp() for e in grp]
        is_per, med = _is_periodic_sequence(ts_list)
        if is_per:
            asset_id, event_type, secret_id = bucket
            sec_note = f", secret={secret_id}" if secret_id else ""
            state.periodic_asset_reasons[bucket] = (
                f"Suppressed as periodic baseline on ({asset_id}, {event_type}{sec_note}): "
                f"{len(grp)} events at median {int(round(med))}s interval"
            )
            return not was_periodic
        state.periodic_asset_reasons.pop(bucket, None)
        return was_periodic

    def _refresh_agent_periodic_bucket(self, state: _TenantState, bucket: tuple[str, str, str]) -> bool:
        """Recompute periodic status for one (agent_id, event_type, secret_id) bucket. Returns True if status changed."""
        was_periodic = bucket in state.periodic_agent_reasons
        grp = state.by_agent_bucket.get(bucket, [])
        if len(grp) < PERIODIC_MIN_EVENTS:
            state.periodic_agent_reasons.pop(bucket, None)
            return was_periodic
        grp.sort(key=lambda e: (e.normalized_occurred_at, e.fingerprint))
        ts_list = [e.normalized_occurred_at.timestamp() for e in grp]
        is_per, med = _is_periodic_sequence(ts_list)
        if is_per:
            agent_id, event_type, _ = bucket
            state.periodic_agent_reasons[bucket] = (
                f"Suppressed as periodic agent sweep ({agent_id}, {event_type}): "
                f"{len(grp)} low/medium events at median {int(round(med))}s interval"
            )
            return not was_periodic
        state.periodic_agent_reasons.pop(bucket, None)
        return was_periodic

    def _collect_periodic_map(self, state: _TenantState) -> dict[str, str]:
        periodic_reasons: dict[str, str] = {}
        for bucket, reason in state.periodic_asset_reasons.items():
            for ev in state.by_asset_bucket.get(bucket, []):
                periodic_reasons[ev.fingerprint] = reason
        for bucket, reason in state.periodic_agent_reasons.items():
            for ev in state.by_agent_bucket.get(bucket, []):
                if ev.fingerprint not in periodic_reasons:
                    periodic_reasons[ev.fingerprint] = reason
        return periodic_reasons

    def _has_correlation_neighbor(self, state: _TenantState, ev: CanonicalEvent) -> bool:
        """Check whether ev falls within 4h of any other event sharing asset_id or secret_id."""
        t_ev = ev.normalized_occurred_at.timestamp()
        for peer in state.by_asset_all.get(ev.asset_id, ()):
            if peer.fingerprint != ev.fingerprint and abs(peer.normalized_occurred_at.timestamp() - t_ev) <= CORRELATION_WINDOW_SECONDS:
                return True
        if ev.secret_id:
            for peer in state.by_secret_all.get(ev.secret_id, ()):
                if peer.fingerprint != ev.fingerprint and abs(peer.normalized_occurred_at.timestamp() - t_ev) <= CORRELATION_WINDOW_SECONDS:
                    return True
        return False

    def ingest_event(self, raw: str | dict[str, Any], expected_tenant: str | None = None) -> dict[str, Any]:
        """Ingest one event with validation, tenant verification, dedup, and correlation."""
        raw_str = raw if isinstance(raw, str) else json.dumps(raw)
        try:
            event = parse_event_record(raw)
        except Exception as exc:
            with self._lock:
                self._quarantined.append({"raw_line": raw_str[:500], "error": str(exc)})
                if self._conn is not None:
                    self._conn.execute(
                        "INSERT INTO quarantined_records (raw_line, error) VALUES (?, ?)",
                        (raw_str[:500], str(exc)),
                    )
                    if not self._defer_commit:
                        self._conn.commit()
            return {"status": "quarantined", "error": str(exc)}

        if expected_tenant is not None and event.tenant_id != expected_tenant:
            raise PermissionError(
                f"Tenant mismatch: caller authorized for '{expected_tenant}', got '{event.tenant_id}'"
            )

        with self._lock:
            state = self._tenants[event.tenant_id]
            incoming_eid = event.primary_event_id

            # Layer 1: Exact event_id dedup
            if incoming_eid in state.seen_event_ids:
                return {
                    "status": "duplicate_event_id",
                    "tenant_id": event.tenant_id,
                    "event_id": incoming_eid,
                    "fingerprint": event.fingerprint,
                }

            state.seen_event_ids.add(incoming_eid)

            # Layer 2: Semantic content fingerprint dedup (collector retries)
            if event.fingerprint in state.canonical_events:
                existing = state.canonical_events[event.fingerprint]
                old_primary = existing.primary_event_id
                existing.event_ids = sorted(set(existing.event_ids) | {incoming_eid})
                if event.received_at < existing.received_at:
                    existing.received_at = event.received_at
                # Only update incidents if this fingerprint belongs to an existing incident and display fields changed
                in_incident = any(
                    any(e["fingerprint"] == existing.fingerprint for e in inc.events)
                    for inc in state.incidents.values()
                )
                if in_incident and (existing.primary_event_id != old_primary or True):
                    self._recompute_tenant(event.tenant_id, trigger_event=None)
                self._persist_tenant(
                    event.tenant_id,
                    new_event=existing,
                    new_event_id=incoming_eid,
                    incidents_changed=in_incident,
                )
                return {
                    "status": "duplicate_payload_suppressed",
                    "tenant_id": event.tenant_id,
                    "event_id": incoming_eid,
                    "canonical_event_id": existing.primary_event_id,
                    "fingerprint": existing.fingerprint,
                }

            # New canonical event
            state.canonical_events[event.fingerprint] = event
            self._index_event(state, event)

            asset_bucket = (event.asset_id, event.event_type, event.secret_id or "")
            agent_bucket = (event.agent_id, event.event_type, event.secret_id or "")
            asset_changed = False
            agent_changed = False
            if event.severity != "critical":
                asset_changed = self._refresh_asset_periodic_bucket(state, asset_bucket)
            if event.severity not in ("high", "critical") and event.event_type != "unusual_outbound":
                agent_changed = self._refresh_agent_periodic_bucket(state, agent_bucket)

            is_ev_periodic = (
                (event.severity != "critical" and asset_bucket in state.periodic_asset_reasons)
                or (
                    event.severity not in ("high", "critical")
                    and event.event_type != "unusual_outbound"
                    and agent_bucket in state.periodic_agent_reasons
                )
            )
            if is_ev_periodic:
                reason = state.periodic_asset_reasons.get(asset_bucket) or state.periodic_agent_reasons.get(agent_bucket, "")
                state.suppressed_periodic_events[event.fingerprint] = {
                    "fingerprint": event.fingerprint,
                    "reason": reason,
                }
                # If already stably periodic (neither bucket transitioned state), no open incident can change
                if not asset_changed and not agent_changed:
                    # Also update suppressed incident count only if a suppressed incident exists for this bucket
                    has_sup_inc = any(
                        inc.status == "suppressed" and event.asset_id in inc.assets
                        for inc in state.incidents.values()
                    )
                    if not has_sup_inc:
                        self._persist_tenant(event.tenant_id, new_event=event, new_event_id=incoming_eid, incidents_changed=False)
                        return {
                            "status": "ingested",
                            "tenant_id": event.tenant_id,
                            "event_id": incoming_eid,
                            "fingerprint": event.fingerprint,
                            "skew_corrected_seconds": event.skew_corrected_seconds,
                            "incident_ids": [],
                        }
            elif not asset_changed and not agent_changed:
                # Non-periodic event: if it has 0 neighbors within 4h and cannot self-promote, skip full recompute
                can_self_promote = event.severity == "critical" or (
                    event.secret_id is not None and event.severity in ("high", "critical")
                )
                if not can_self_promote and not self._has_correlation_neighbor(state, event):
                    self._persist_tenant(event.tenant_id, new_event=event, new_event_id=incoming_eid, incidents_changed=False)
                    return {
                        "status": "ingested",
                        "tenant_id": event.tenant_id,
                        "event_id": incoming_eid,
                        "fingerprint": event.fingerprint,
                        "skew_corrected_seconds": event.skew_corrected_seconds,
                        "incident_ids": [],
                    }

            affected_incidents = self._recompute_tenant(event.tenant_id, trigger_event=event)
            self._persist_tenant(event.tenant_id, new_event=event, new_event_id=incoming_eid, incidents_changed=True)
            return {
                "status": "ingested",
                "tenant_id": event.tenant_id,
                "event_id": incoming_eid,
                "fingerprint": event.fingerprint,
                "skew_corrected_seconds": event.skew_corrected_seconds,
                "incident_ids": affected_incidents,
            }

    def ingest_jsonl(self, path: str, expected_tenant: str | None = None) -> dict[str, Any]:
        """Ingest a JSONL file line by line without failing on corrupt lines."""
        stats = {"ingested": 0, "duplicates": 0, "quarantined": 0}
        with self._lock:
            self._defer_commit = True
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    for line in handle:
                        stripped = line.strip()
                        if not stripped:
                            continue
                        res = self.ingest_event(stripped, expected_tenant=expected_tenant)
                        st = res["status"]
                        if st == "ingested":
                            stats["ingested"] += 1
                        elif st in ("duplicate_event_id", "duplicate_payload_suppressed"):
                            stats["duplicates"] += 1
                        else:
                            stats["quarantined"] += 1
                if self._conn is not None:
                    self._conn.commit()
            finally:
                self._defer_commit = False
        return stats

    def _build_components(self, events: list[CanonicalEvent]) -> list[list[CanonicalEvent]]:
        """Group non-suppressed tenant events via undirected 4h asset/secret linkage."""
        n = len(events)
        if n == 0:
            return []

        parent = list(range(n))

        def find(x: int) -> int:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a: int, b: int) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        by_asset: dict[str, list[int]] = defaultdict(list)
        by_secret: dict[str, list[int]] = defaultdict(list)
        for idx, ev in enumerate(events):
            by_asset[ev.asset_id].append(idx)
            if ev.secret_id:
                by_secret[ev.secret_id].append(idx)

        for buckets in (by_asset, by_secret):
            for indices in buckets.values():
                if len(indices) < 2:
                    continue
                indices.sort(key=lambda i: (events[i].normalized_occurred_at, events[i].fingerprint))
                for pos in range(len(indices) - 1):
                    i = indices[pos]
                    j = indices[pos + 1]
                    dt = (events[j].normalized_occurred_at - events[i].normalized_occurred_at).total_seconds()
                    if dt <= CORRELATION_WINDOW_SECONDS:
                        union(i, j)

        grouped: dict[int, list[CanonicalEvent]] = defaultdict(list)
        for idx, ev in enumerate(events):
            grouped[find(idx)].append(ev)

        components = list(grouped.values())
        for comp in components:
            comp.sort(key=lambda e: (e.normalized_occurred_at, e.fingerprint))
        components.sort(key=lambda comp: (comp[0].normalized_occurred_at, comp[0].fingerprint))
        return components

    def _evaluate_promotion(self, comp: list[CanonicalEvent]) -> tuple[bool, list[str], str]:
        """Determine whether a correlated component warrants an analyst-facing incident."""
        rules: list[str] = []
        stages_present = {e.event_type for e in comp} & KILL_CHAIN_STAGES
        if len(stages_present) >= 2:
            rules.append("multi_stage_kill_chain")

        if any(e.severity == "critical" for e in comp):
            rules.append("critical_severity")

        secret_events = [e for e in comp if e.secret_id is not None]
        if any(e.severity in ("high", "critical") for e in secret_events) or len(secret_events) >= 2:
            rules.append("high_risk_secret_exposure")

        high_events = [e for e in comp if e.severity == "high"]
        if high_events and len(comp) >= 3:
            by_asset: dict[str, list[CanonicalEvent]] = defaultdict(list)
            for e in comp:
                by_asset[e.asset_id].append(e)
            for asset_evs in by_asset.values():
                if len(asset_evs) >= 3:
                    for i in range(len(asset_evs)):
                        window = [
                            x
                            for x in asset_evs[i:]
                            if (x.normalized_occurred_at - asset_evs[i].normalized_occurred_at).total_seconds()
                            <= HOST_CORROBORATION_WINDOW_SECONDS
                        ]
                        if (
                            len(window) >= 3
                            and any(x.severity in ("high", "critical") for x in window)
                            and len({x.event_type for x in window}) >= 2
                        ):
                            rules.append("corroborated_high_host_activity")
                            break
                if "corroborated_high_host_activity" in rules:
                    break

        if not rules:
            return False, [], "low"

        if "multi_stage_kill_chain" in rules or "critical_severity" in rules:
            confidence = "high"
        else:
            confidence = "medium"

        return True, rules, confidence

    def _explain_component_events(self, comp: list[CanonicalEvent], periodic_note: str | None = None) -> list[dict[str, Any]]:
        """Generate deterministic, human-readable per-event inclusion reasons."""
        explained: list[dict[str, Any]] = []
        seen_stages: set[str] = set()

        for idx, ev in enumerate(comp):
            parts: list[str] = []
            if idx == 0:
                desc = (
                    f"Initial event on asset '{ev.asset_id}' "
                    f"({ev.product}: {ev.event_type}, severity={ev.severity})"
                )
                if ev.secret_id:
                    desc += f" referencing secret '{ev.secret_id}'"
                parts.append(desc)
            else:
                links: list[str] = []
                for prev in comp[:idx]:
                    dt = int((ev.normalized_occurred_at - prev.normalized_occurred_at).total_seconds())
                    if dt > CORRELATION_WINDOW_SECONDS:
                        continue
                    dt_min = round(dt / 60.0, 1)
                    if ev.secret_id and prev.secret_id == ev.secret_id:
                        links.append(
                            f"shared secret '{ev.secret_id}' (+{dt_min}m from {prev.primary_event_id})"
                        )
                    if ev.asset_id == prev.asset_id:
                        links.append(
                            f"shared asset '{ev.asset_id}' (+{dt_min}m from {prev.primary_event_id})"
                        )
                if links:
                    parts.append("Linked via " + "; ".join(links[:3]))
                else:
                    parts.append(f"Transitively connected in component ({ev.product}: {ev.event_type})")

                if ev.event_type in KILL_CHAIN_STAGES and ev.event_type not in seen_stages:
                    parts.append(f"advances kill-chain to '{ev.event_type}'")

            if ev.skew_corrected_seconds > 0:
                parts.append(f"clock skew +{ev.skew_corrected_seconds}s corrected on {ev.agent_id}")
            if ev.lag_seconds > LATE_THRESHOLD_SECONDS:
                parts.append(f"arrived {ev.lag_seconds}s late")
            if len(ev.event_ids) > 1:
                parts.append(f"deduplicated {len(ev.event_ids) - 1} collector retry(s)")
            if periodic_note:
                parts.append(periodic_note)

            seen_stages.add(ev.event_type)
            explained.append(ev.to_dict(reason="; ".join(parts)))
        return explained

    def _build_incident_object(
        self,
        tenant_id: str,
        comp: list[CanonicalEvent],
        status: str,
        rules: list[str],
        confidence: str,
        periodic_note: str | None = None,
    ) -> Incident:
        fps = sorted(e.fingerprint for e in comp)
        sig = hashlib.sha256(f"{tenant_id}:{','.join(fps)}".encode("utf-8")).hexdigest()[:12]
        root_fp = min(fps)
        incident_id = f"inc-{tenant_id}-{root_fp[:10]}"

        max_sev = max(comp, key=lambda e: SEVERITY_RANK[e.severity]).severity
        assets = sorted({e.asset_id for e in comp})
        secrets = sorted({e.secret_id for e in comp if e.secret_id})
        products = sorted({e.product for e in comp})
        event_types = sorted({e.event_type for e in comp})
        first_ts = format_utc_timestamp(min(e.normalized_occurred_at for e in comp))
        last_ts = format_utc_timestamp(max(e.normalized_occurred_at for e in comp))

        if status == "suppressed":
            title = f"[Suppressed Periodic Baseline] {', '.join(event_types)} on {', '.join(assets[:3])}"
        elif "multi_stage_kill_chain" in rules:
            title = f"Multi-stage attack ({' -> '.join(dict.fromkeys(e.event_type for e in comp))}) on {', '.join(assets)}"
        elif secrets:
            title = f"Secret exposure ({', '.join(secrets)}) on {', '.join(assets)}"
        else:
            title = f"Correlated {max_sev} activity ({', '.join(event_types)}) on {', '.join(assets)}"

        explained_events = self._explain_component_events(comp, periodic_note=periodic_note)
        return Incident(
            incident_id=incident_id,
            tenant_id=tenant_id,
            status=status,
            severity=max_sev,
            confidence=confidence,
            promotion_rules=rules,
            title=title,
            assets=assets,
            secrets=secrets,
            products=products,
            event_types=event_types,
            first_occurred_at=first_ts,
            last_occurred_at=last_ts,
            events=explained_events,
            history=[],
            canonical_signature=sig,
        )

    def _recompute_tenant(self, tenant_id: str, trigger_event: CanonicalEvent | None) -> list[str]:
        """Recompute correlated incidents for one tenant and record versioned history diffs."""
        state = self._tenants[tenant_id]
        all_events = sorted(
            state.canonical_events.values(),
            key=lambda e: (e.normalized_occurred_at, e.fingerprint),
        )
        periodic_map = self._collect_periodic_map(state)
        state.suppressed_periodic_events = {
            fp: {"fingerprint": fp, "reason": reason} for fp, reason in periodic_map.items()
        }

        active_events = [e for e in all_events if e.fingerprint not in periodic_map]
        components = self._build_components(active_events)

        desired_incidents: dict[str, Incident] = {}
        for comp in components:
            should_promote, rules, confidence = self._evaluate_promotion(comp)
            if not should_promote:
                continue
            inc = self._build_incident_object(
                tenant_id=tenant_id,
                comp=comp,
                status="open",
                rules=rules,
                confidence=confidence,
            )
            desired_incidents[inc.incident_id] = inc

        prev_incidents = state.incidents
        prev_by_fp: dict[str, Incident] = {}
        for pinc in prev_incidents.values():
            for ev in pinc.events:
                prev_by_fp[ev["fingerprint"]] = pinc

        suppressed_groups: dict[str, list[CanonicalEvent]] = defaultdict(list)
        for ev in all_events:
            if ev.fingerprint in periodic_map and ev.fingerprint in prev_by_fp:
                pinc = prev_by_fp[ev.fingerprint]
                suppressed_groups[pinc.incident_id].append(ev)

        for _, grp_evs in suppressed_groups.items():
            keys = {(e.asset_id, e.event_type, e.secret_id or "") for e in grp_evs}
            full_grp = [
                e for e in all_events if e.fingerprint in periodic_map and (e.asset_id, e.event_type, e.secret_id or "") in keys
            ]
            full_grp.sort(key=lambda e: (e.normalized_occurred_at, e.fingerprint))
            note = periodic_map[full_grp[0].fingerprint]
            sup_inc = self._build_incident_object(
                tenant_id=tenant_id,
                comp=full_grp,
                status="suppressed",
                rules=["periodic_baseline_suppressed"],
                confidence="low",
                periodic_note=note,
            )
            desired_incidents[sup_inc.incident_id] = sup_inc

        now_ts = (
            format_utc_timestamp(trigger_event.received_at)
            if trigger_event is not None
            else (format_utc_timestamp(all_events[-1].received_at) if all_events else "")
        )
        new_incidents: dict[str, Incident] = {}
        affected_ids: list[str] = []

        for inc_id, inc in desired_incidents.items():
            inc_fps = {e["fingerprint"] for e in inc.events}
            overlapping_prev: list[Incident] = []
            seen_prev_ids: set[str] = set()
            for fp in inc_fps:
                p = prev_by_fp.get(fp)
                if p is not None and p.incident_id not in seen_prev_ids:
                    overlapping_prev.append(p)
                    seen_prev_ids.add(p.incident_id)

            if not overlapping_prev:
                inc.history = [
                    IncidentHistoryEntry(
                        version=1,
                        timestamp=now_ts,
                        change_type="created",
                        summary=f"Incident created via {', '.join(inc.promotion_rules)} ({len(inc.events)} event(s))",
                        event_ids_added=[e["event_id"] for e in inc.events],
                        previous_severity=None,
                        new_severity=inc.severity,
                    )
                ]
                if trigger_event and trigger_event.fingerprint in inc_fps:
                    affected_ids.append(inc_id)
            elif len(overlapping_prev) == 1:
                prev = overlapping_prev[0]
                if prev.incident_id != inc.incident_id:
                    state.incident_aliases[prev.incident_id] = inc.incident_id
                inc.history = list(prev.history)
                prev_fps = {e["fingerprint"] for e in prev.events}
                added_fps = inc_fps - prev_fps
                if added_fps:
                    added_eids = [e["event_id"] for e in inc.events if e["fingerprint"] in added_fps]
                    next_ver = (inc.history[-1].version + 1) if inc.history else 1
                    is_late = any(
                        e["arrival_lag_seconds"] > LATE_THRESHOLD_SECONDS
                        for e in inc.events
                        if e["fingerprint"] in added_fps
                    )
                    if prev.status == "open" and inc.status == "suppressed":
                        ctype = "suppressed_as_periodic"
                        summary = (
                            f"Reclassified as periodic baseline noise after {len(inc.events)} regular-cadence events"
                        )
                    elif is_late:
                        max_lag = max(
                            e["arrival_lag_seconds"] for e in inc.events if e["fingerprint"] in added_fps
                        )
                        ctype = "late_event_merged"
                        summary = f"Merged late event(s) {', '.join(added_eids)} (lag up to {max_lag}s)"
                    else:
                        ctype = "event_added"
                        summary = f"Correlated new event(s) {', '.join(added_eids)}"
                    inc.history.append(
                        IncidentHistoryEntry(
                            version=next_ver,
                            timestamp=now_ts,
                            change_type=ctype,
                            summary=summary,
                            event_ids_added=added_eids,
                            previous_severity=prev.severity,
                            new_severity=inc.severity,
                        )
                    )
                    if SEVERITY_RANK[inc.severity] > SEVERITY_RANK[prev.severity]:
                        inc.history.append(
                            IncidentHistoryEntry(
                                version=next_ver + 1,
                                timestamp=now_ts,
                                change_type="severity_escalated",
                                summary=f"Severity escalated from {prev.severity} to {inc.severity}",
                                event_ids_added=added_eids,
                                previous_severity=prev.severity,
                                new_severity=inc.severity,
                            )
                        )
                elif prev.status == "open" and inc.status == "suppressed":
                    next_ver = (inc.history[-1].version + 1) if inc.history else 1
                    inc.history.append(
                        IncidentHistoryEntry(
                            version=next_ver,
                            timestamp=now_ts,
                            change_type="suppressed_as_periodic",
                            summary="Reclassified as periodic baseline noise",
                            event_ids_added=[],
                            previous_severity=prev.severity,
                            new_severity=inc.severity,
                        )
                    )
                if trigger_event and trigger_event.fingerprint in inc_fps:
                    affected_ids.append(inc_id)
            else:
                merged_hist: list[IncidentHistoryEntry] = []
                for p in overlapping_prev:
                    if p.incident_id != inc.incident_id:
                        state.incident_aliases[p.incident_id] = inc.incident_id
                    merged_hist.extend(p.history)
                merged_hist.sort(key=lambda h: (h.timestamp, h.version))
                for idx, entry in enumerate(merged_hist, 1):
                    merged_hist[idx - 1] = IncidentHistoryEntry(
                        version=idx,
                        timestamp=entry.timestamp,
                        change_type=entry.change_type,
                        summary=entry.summary,
                        event_ids_added=entry.event_ids_added,
                        previous_severity=entry.previous_severity,
                        new_severity=entry.new_severity,
                    )
                prev_fps = {e["fingerprint"] for p in overlapping_prev for e in p.events}
                added_eids = [e["event_id"] for e in inc.events if e["fingerprint"] in (inc_fps - prev_fps)]
                prev_max_sev = max(overlapping_prev, key=lambda p: SEVERITY_RANK[p.severity]).severity
                merged_hist.append(
                    IncidentHistoryEntry(
                        version=len(merged_hist) + 1,
                        timestamp=now_ts,
                        change_type="incidents_merged",
                        summary=(
                            f"Merged {len(overlapping_prev)} incidents "
                            f"({', '.join(sorted(p.incident_id for p in overlapping_prev))}) "
                            f"via bridging event(s) {', '.join(added_eids)}"
                        ),
                        event_ids_added=added_eids,
                        previous_severity=prev_max_sev,
                        new_severity=inc.severity,
                    )
                )
                inc.history = merged_hist
                if trigger_event and trigger_event.fingerprint in inc_fps:
                    affected_ids.append(inc_id)

            new_incidents[inc_id] = inc

        state.incidents = new_incidents
        return affected_ids

    def list_incidents(self, tenant_id: str, include_suppressed: bool = False) -> list[dict[str, Any]]:
        """List incidents strictly scoped to a single tenant_id."""
        with self._lock:
            state = self._tenants.get(tenant_id)
            if state is None:
                return []
            results = [
                inc.to_dict(include_history=False)
                for inc in state.incidents.values()
                if include_suppressed or inc.status == "open"
            ]
            results.sort(key=lambda d: (d["first_occurred_at"], d["incident_id"]))
            return results

    def get_incident(self, tenant_id: str, incident_id: str) -> dict[str, Any] | None:
        """Fetch one incident (resolving merge aliases) strictly scoped to tenant_id."""
        with self._lock:
            state = self._tenants.get(tenant_id)
            if state is None:
                return None
            resolved_id = state.incident_aliases.get(incident_id, incident_id)
            inc = state.incidents.get(resolved_id)
            if inc is None:
                return None
            return inc.to_dict(include_history=True)

    def get_stats(self, tenant_id: str | None = None) -> dict[str, Any]:
        """Return summary statistics (for diagnostics / CLI comparison)."""
        with self._lock:
            if tenant_id is not None:
                state = self._tenants.get(tenant_id)
                if state is None:
                    return {"tenant_id": tenant_id, "unique_events": 0, "open_incidents": 0, "suppressed_incidents": 0}
                return {
                    "tenant_id": tenant_id,
                    "unique_events": len(state.canonical_events),
                    "seen_event_ids": len(state.seen_event_ids),
                    "suppressed_periodic_events": len(state.suppressed_periodic_events),
                    "open_incidents": sum(1 for i in state.incidents.values() if i.status == "open"),
                    "suppressed_incidents": sum(1 for i in state.incidents.values() if i.status == "suppressed"),
                }
            return {
                "quarantined_records": len(self._quarantined),
                "tenants": {t: self.get_stats(t) for t in sorted(self._tenants.keys())},
            }
