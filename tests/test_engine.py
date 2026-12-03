"""Comprehensive verification tests for ZeroShield correlation engine and API."""

from __future__ import annotations

import json
import os
import random
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from zeroshield.api import create_server
from zeroshield.engine import CorrelationEngine
from zeroshield.legacy import run_legacy_rule

EVENTS_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "events.jsonl")


def _http_json(url: str, method: str = "GET", headers: dict[str, str] | None = None, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestZeroShieldEngine(unittest.TestCase):
    def test_events_jsonl_catches_real_attacks_and_suppresses_noise(self) -> None:
        engine = CorrelationEngine()
        stats = engine.ingest_jsonl(EVENTS_PATH)
        self.assertEqual(stats["quarantined"], 1)
        self.assertEqual(stats["duplicates"], 150)
        self.assertEqual(stats["ingested"], 1766)

        acme_incs = engine.list_incidents("acme")
        nw_incs = engine.list_incidents("northwind")
        self.assertLessEqual(len(acme_incs), 10)
        self.assertLessEqual(len(nw_incs), 10)
        self.assertEqual(len(acme_incs), 3)
        self.assertEqual(len(nw_incs), 1)

        # Verify all 3 real multi-stage attacks are captured completely
        acme_event_sets = [set(e["event_id"] for e in inc["events"]) for inc in acme_incs]
        self.assertIn({"evt-00412", "evt-00538", "evt-00635"}, acme_event_sets)  # s-917 Payments attack
        self.assertIn({"evt-01135", "evt-01143", "evt-01154"}, acme_event_sets)  # s-558 HR attack (skew fixed)
        self.assertIn({"evt-00853"}, acme_event_sets)  # chat-44 s-204 secret_in_prompt

        nw_event_sets = [set(e["event_id"] for e in inc["events"]) for inc in nw_incs]
        self.assertIn({"evt-00838", "evt-01239", "evt-01242"}, nw_event_sets)  # s-204 Plant attack (late events)

        # Verify every event has an explanation and every incident has history
        for tenant in ("acme", "northwind"):
            for summary in engine.list_incidents(tenant):
                full = engine.get_incident(tenant, summary["incident_id"])
                self.assertIsNotNone(full)
                self.assertTrue(len(full["history"]) >= 1)
                for ev in full["events"]:
                    self.assertTrue(ev["reason"])

        # Verify noisy ci-runner-shared was retroactively suppressed, not open
        suppressed = [i for i in engine.list_incidents("acme", include_suppressed=True) if i["status"] == "suppressed"]
        self.assertTrue(any("ci-runner-shared" in i["assets"] for i in suppressed))

    def test_order_independence_across_permutations(self) -> None:
        with open(EVENTS_PATH, "r", encoding="utf-8") as handle:
            lines = [ln.strip() for ln in handle if ln.strip()]

        base_engine = CorrelationEngine()
        base_engine.ingest_jsonl(EVENTS_PATH)
        expected = {
            "acme": base_engine.list_incidents("acme"),
            "northwind": base_engine.list_incidents("northwind"),
        }

        # Reverse order + two random shuffles
        orderings = [list(reversed(lines))]
        for seed in (42, 99):
            shuffled = list(lines)
            random.Random(seed).shuffle(shuffled)
            orderings.append(shuffled)

        for perm in orderings:
            eng = CorrelationEngine()
            for ln in perm:
                eng.ingest_event(ln)
            for tenant in ("acme", "northwind"):
                actual = eng.list_incidents(tenant)
                self.assertEqual(actual, expected[tenant])

    def test_idempotency_exact_and_collector_retry(self) -> None:
        eng = CorrelationEngine()
        ev1 = {
            "event_id": "e-100",
            "tenant_id": "t1",
            "product": "DevSecShield",
            "event_type": "secret_exposure",
            "severity": "high",
            "asset_id": "repo-a",
            "agent_id": "ag-1",
            "secret_id": "sec-1",
            "occurred_at": "2026-12-01T10:00:00Z",
            "received_at": "2026-12-01T10:00:20Z",
        }
        r1 = eng.ingest_event(ev1)
        self.assertEqual(r1["status"], "ingested")

        # Exact same event_id re-sent
        r2 = eng.ingest_event(ev1)
        self.assertEqual(r2["status"], "duplicate_event_id")

        # Collector retry: new event_id, +120s received_at, identical content
        ev_retry = dict(ev1, event_id="e-101", received_at="2026-12-01T10:02:20Z")
        r3 = eng.ingest_event(ev_retry)
        self.assertEqual(r3["status"], "duplicate_payload_suppressed")

        incs = eng.list_incidents("t1")
        self.assertEqual(len(incs), 1)
        self.assertEqual(incs[0]["event_count"], 1)
        self.assertEqual(incs[0]["events"][0]["event_id"], "e-100")
        self.assertEqual(incs[0]["events"][0]["alias_event_ids"], ["e-101"])

    def test_late_events_and_bridging_merge_history(self) -> None:
        eng = CorrelationEngine()
        # Stage 1 arrives on time
        r1 = eng.ingest_event(
            {
                "event_id": "x-1",
                "tenant_id": "t1",
                "product": "DevSecShield",
                "event_type": "secret_exposure",
                "severity": "high",
                "asset_id": "repo-x",
                "agent_id": "ag-1",
                "secret_id": "sec-x",
                "occurred_at": "2026-12-01T10:00:00Z",
                "received_at": "2026-12-01T10:00:30Z",
            }
        )
        inc_id = r1["incident_ids"][0]
        snap1 = eng.get_incident("t1", inc_id)
        self.assertEqual(snap1["severity"], "high")
        self.assertEqual([h["change_type"] for h in snap1["history"]], ["created"])

        # Stage 3 arrives first (5h late, critical on app-x without secret_id -> separate incident until stage 2 bridges)
        r3 = eng.ingest_event(
            {
                "event_id": "x-3",
                "tenant_id": "t1",
                "product": "AIMesh Firewall",
                "event_type": "unusual_outbound",
                "severity": "critical",
                "asset_id": "app-x",
                "agent_id": "ag-3",
                "secret_id": None,
                "occurred_at": "2026-12-01T10:20:00Z",
                "received_at": "2026-12-01T15:20:00Z",
            }
        )
        inc3_id = r3["incident_ids"][0]
        self.assertEqual(len(eng.list_incidents("t1")), 2)

        # Stage 2 arrives 5h late, sharing sec-x AND app-x -> bridges both into one incident!
        eng.ingest_event(
            {
                "event_id": "x-2",
                "tenant_id": "t1",
                "product": "AIGuardX",
                "event_type": "secret_in_prompt",
                "severity": "high",
                "asset_id": "app-x",
                "agent_id": "ag-2",
                "secret_id": "sec-x",
                "occurred_at": "2026-12-01T10:10:00Z",
                "received_at": "2026-12-01T15:21:00Z",
            }
        )
        self.assertEqual(len(eng.list_incidents("t1")), 1)
        # Both previous incident IDs still resolve cleanly via alias/canonical lookup!
        merged_from_1 = eng.get_incident("t1", inc_id)
        merged_from_3 = eng.get_incident("t1", inc3_id)
        self.assertEqual(merged_from_1["incident_id"], merged_from_3["incident_id"])
        self.assertEqual(merged_from_1["event_count"], 3)
        self.assertEqual(merged_from_1["severity"], "critical")
        self.assertIn("incidents_merged", [h["change_type"] for h in merged_from_1["history"]])

    def test_tenant_isolation_and_http_api(self) -> None:
        eng = CorrelationEngine()
        server = create_server(
            eng,
            host="127.0.0.1",
            port=0,
            api_keys={"k-acme": "acme", "k-nw": "northwind"},
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        try:
            # Unauthenticated fails
            code, _ = _http_json(f"{base}/incidents")
            self.assertEqual(code, 401)

            # Acme tries to inject northwind event -> 403
            code, _ = _http_json(
                f"{base}/events",
                method="POST",
                headers={"Authorization": "Bearer k-acme"},
                body={
                    "event_id": "n-1",
                    "tenant_id": "northwind",
                    "product": "DevSecShield",
                    "event_type": "secret_exposure",
                    "severity": "high",
                    "asset_id": "repo-n",
                    "agent_id": "ag-n",
                    "secret_id": "shared-sec",
                    "occurred_at": "2026-12-01T10:00:00Z",
                    "received_at": "2026-12-01T10:00:10Z",
                },
            )
            self.assertEqual(code, 403)

            # Acme posts acme event with shared secret name
            code, res_a = _http_json(
                f"{base}/events",
                method="POST",
                headers={"Authorization": "Bearer k-acme"},
                body={
                    "event_id": "a-1",
                    "tenant_id": "acme",
                    "product": "DevSecShield",
                    "event_type": "secret_exposure",
                    "severity": "high",
                    "asset_id": "repo-a",
                    "agent_id": "ag-a",
                    "secret_id": "shared-sec",
                    "occurred_at": "2026-12-01T10:00:00Z",
                    "received_at": "2026-12-01T10:00:10Z",
                },
            )
            self.assertEqual(code, 202)
            acme_inc_id = res_a["incident_ids"][0]

            # Northwind posts northwind event with same secret name
            code, res_n = _http_json(
                f"{base}/events",
                method="POST",
                headers={"Authorization": "Bearer k-nw"},
                body={
                    "event_id": "n-1",
                    "tenant_id": "northwind",
                    "product": "AIGuardX",
                    "event_type": "secret_in_prompt",
                    "severity": "high",
                    "asset_id": "app-n",
                    "agent_id": "ag-n",
                    "secret_id": "shared-sec",
                    "occurred_at": "2026-12-01T10:02:00Z",
                    "received_at": "2026-12-01T10:02:10Z",
                },
            )
            self.assertEqual(code, 202)
            nw_inc_id = res_n["incident_ids"][0]
            self.assertNotEqual(acme_inc_id, nw_inc_id)

            # Cross-tenant read returns 404
            code, _ = _http_json(f"{base}/incidents/{acme_inc_id}", headers={"Authorization": "Bearer k-nw"})
            self.assertEqual(code, 404)

            # Own-tenant list & read returns only own data
            code, nw_list = _http_json(f"{base}/incidents", headers={"Authorization": "Bearer k-nw"})
            self.assertEqual(code, 200)
            self.assertEqual(nw_list["count"], 1)
            self.assertEqual(nw_list["incidents"][0]["incident_id"], nw_inc_id)

            code, acme_detail = _http_json(f"{base}/incidents/{acme_inc_id}", headers={"Authorization": "Bearer k-acme"})
            self.assertEqual(code, 200)
            self.assertEqual(acme_detail["tenant_id"], "acme")
            self.assertTrue(acme_detail["events"][0]["reason"])
            self.assertTrue(len(acme_detail["history"]) >= 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_generalization_on_synthetic_day2_tenant(self) -> None:
        eng = CorrelationEngine()
        # 1. Periodic noisy runner on brand-new tenant 'globex' (every 180s for 2h = 40 events)
        for i in range(40):
            hh = (i * 3) // 60
            mm = (i * 3) % 60
            eng.ingest_event(
                {
                    "event_id": f"gx-noise-{i}",
                    "tenant_id": "globex",
                    "product": "DevSecShield",
                    "event_type": "secret_exposure",
                    "severity": "high",
                    "asset_id": "runner-z",
                    "agent_id": "ag-loop",
                    "secret_id": "sec-loop",
                    "occurred_at": f"2026-12-02T{hh:02d}:{mm:02d}:00Z",
                    "received_at": f"2026-12-02T{hh:02d}:{mm:02d}:10Z",
                }
            )

        # 2. Slow low/medium attack with +3h skewed agent on stage 2
        eng.ingest_event(
            {
                "event_id": "gx-atk-1",
                "tenant_id": "globex",
                "product": "DevSecShield",
                "event_type": "secret_exposure",
                "severity": "low",
                "asset_id": "repo-billing",
                "agent_id": "ag-1",
                "secret_id": "sec-xyz",
                "occurred_at": "2026-12-02T05:00:00Z",
                "received_at": "2026-12-02T05:00:15Z",
            }
        )
        eng.ingest_event(
            {
                "event_id": "gx-atk-2",
                "tenant_id": "globex",
                "product": "AIGuardX",
                "event_type": "secret_in_prompt",
                "severity": "medium",
                "asset_id": "app-99",
                "agent_id": "ag-skew",
                "secret_id": "sec-xyz",
                "occurred_at": "2026-12-02T09:30:00Z",  # +3h clock skew -> true time 06:30:00Z
                "received_at": "2026-12-02T06:30:20Z",
            }
        )
        eng.ingest_event(
            {
                "event_id": "gx-atk-3",
                "tenant_id": "globex",
                "product": "AIMesh Firewall",
                "event_type": "unusual_outbound",
                "severity": "low",
                "asset_id": "app-99",
                "agent_id": "ag-3",
                "secret_id": None,
                "occurred_at": "2026-12-02T08:10:00Z",
                "received_at": "2026-12-02T08:10:05Z",
            }
        )

        incs = eng.list_incidents("globex")
        self.assertEqual(len(incs), 1)
        self.assertEqual(incs[0]["event_count"], 3)
        self.assertEqual({e["event_id"] for e in incs[0]["events"]}, {"gx-atk-1", "gx-atk-2", "gx-atk-3"})

    def test_sqlite_persistence_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test.db")
            eng1 = CorrelationEngine(db_path=db_path)
            eng1.ingest_jsonl(EVENTS_PATH)
            expected_acme = eng1.list_incidents("acme")
            expected_nw = eng1.list_incidents("northwind")
            eng1.close()

            eng2 = CorrelationEngine(db_path=db_path)
            self.assertEqual(eng2.list_incidents("acme"), expected_acme)
            self.assertEqual(eng2.list_incidents("northwind"), expected_nw)
            eng2.close()

    def test_comparison_with_legacy_rule(self) -> None:
        eng = CorrelationEngine()
        eng.ingest_jsonl(EVENTS_PATH)
        legacy_chained = run_legacy_rule(EVENTS_PATH, mode="chained", timestamp_field="occurred_at")
        legacy_anchor = run_legacy_rule(EVENTS_PATH, mode="anchor", timestamp_field="occurred_at")

        # Legacy produces far too many incidents and misses s-917 entirely
        self.assertGreater(len(legacy_chained["acme"]), 10)
        self.assertGreater(len(legacy_anchor["acme"]), 50)
        self.assertGreater(len(legacy_anchor["northwind"]), 30)

        legacy_acme_eids = {eid for grp in legacy_chained["acme"] for eid in grp["event_ids"]}
        self.assertNotIn("evt-00412", legacy_acme_eids)
        self.assertNotIn("evt-00538", legacy_acme_eids)
        self.assertNotIn("evt-00635", legacy_acme_eids)

        # New engine keeps counts <= 10/tenant and finds s-917
        new_acme = eng.list_incidents("acme")
        new_nw = eng.list_incidents("northwind")
        self.assertLessEqual(len(new_acme), 10)
        self.assertLessEqual(len(new_nw), 10)
        new_acme_eids = {e["event_id"] for inc in new_acme for e in inc["events"]}
        self.assertTrue({"evt-00412", "evt-00538", "evt-00635"}.issubset(new_acme_eids))


if __name__ == "__main__":
    unittest.main()
