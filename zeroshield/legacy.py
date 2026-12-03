"""Legacy correlation rule implementation for baseline comparison."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import json
from typing import Any

LEGACY_WINDOW_SECONDS = 30 * 60


def _parse_ts(raw: str) -> datetime:
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    return datetime.fromisoformat(raw).astimezone(timezone.utc)


def run_legacy_rule(path: str, mode: str = "chained", timestamp_field: str = "occurred_at") -> dict[str, list[dict[str, Any]]]:
    """Simulate the original 30-minute high/critical rule per tenant.

    Args:
        path: Path to JSONL file.
        mode: 'chained' (single-linkage) or 'anchor' (30m from first event in group).
        timestamp_field: 'occurred_at' or 'received_at'.
    """
    events: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if obj.get("severity") in ("high", "critical"):
                obj["_ts"] = _parse_ts(obj[timestamp_field])
                events.append(obj)

    by_tenant: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        by_tenant[ev["tenant_id"]].append(ev)

    results: dict[str, list[dict[str, Any]]] = {}
    for tenant_id, tevs in sorted(by_tenant.items()):
        tevs.sort(key=lambda e: (e["_ts"], e["event_id"]))
        groups: list[list[dict[str, Any]]] = []
        if mode == "chained":
            n = len(tevs)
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

            for i in range(n):
                for j in range(i + 1, n):
                    dt = (tevs[j]["_ts"] - tevs[i]["_ts"]).total_seconds()
                    if dt > LEGACY_WINDOW_SECONDS:
                        break
                    same_asset = tevs[i]["asset_id"] == tevs[j]["asset_id"]
                    same_secret = tevs[i].get("secret_id") is not None and tevs[i]["secret_id"] == tevs[j].get("secret_id")
                    if same_asset or same_secret:
                        union(i, j)

            comp: dict[int, list[dict[str, Any]]] = defaultdict(list)
            for i, ev in enumerate(tevs):
                comp[find(i)].append(ev)
            groups = list(comp.values())
        else:
            for ev in tevs:
                placed = False
                for grp in groups:
                    if (ev["_ts"] - grp[0]["_ts"]).total_seconds() <= LEGACY_WINDOW_SECONDS:
                        if any(
                            ev["asset_id"] == g["asset_id"]
                            or (ev.get("secret_id") is not None and ev["secret_id"] == g.get("secret_id"))
                            for g in grp
                        ):
                            grp.append(ev)
                            placed = True
                            break
                if not placed:
                    groups.append([ev])

        results[tenant_id] = [
            {
                "tenant_id": tenant_id,
                "event_count": len(grp),
                "event_ids": [g["event_id"] for g in grp],
                "assets": sorted({g["asset_id"] for g in grp}),
                "secrets": sorted({g["secret_id"] for g in grp if g.get("secret_id")}),
            }
            for grp in groups
        ]
    return results
