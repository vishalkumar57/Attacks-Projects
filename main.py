"""CLI entry point for ZeroShield incident correlation."""

from __future__ import annotations

import argparse
import json
import sys

from zeroshield.api import create_server
from zeroshield.engine import CorrelationEngine
from zeroshield.legacy import run_legacy_rule


def cmd_analyze(args: argparse.Namespace) -> int:
    engine = CorrelationEngine(db_path=args.db)
    try:
        stats = engine.ingest_jsonl(args.file)
        print("=== INGESTION SUMMARY ===")
        print(json.dumps({"ingestion": stats, "engine": engine.get_stats()}, indent=2))
        for tenant_id in sorted(engine.get_stats()["tenants"].keys()):
            incs = engine.list_incidents(tenant_id, include_suppressed=args.include_suppressed)
            print(f"\n=== TENANT '{tenant_id}' INCIDENTS ({len(incs)}) ===")
            for inc in incs:
                full = engine.get_incident(tenant_id, inc["incident_id"])
                print(json.dumps(full, indent=2))
    finally:
        engine.close()
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    engine = CorrelationEngine()
    stats = engine.ingest_jsonl(args.file)
    legacy_chained = run_legacy_rule(args.file, mode="chained", timestamp_field="occurred_at")
    legacy_anchor = run_legacy_rule(args.file, mode="anchor", timestamp_field="occurred_at")

    print(f"File: {args.file}")
    print(f"Ingestion: {stats}, Quarantined: {engine.get_stats()['quarantined_records']}")
    print("\nTenant     | Legacy (30m anchor) | Legacy (30m chained) | ZeroShield (New)")
    print("-----------+---------------------+----------------------+-----------------")
    tenants = sorted(set(legacy_chained.keys()) | set(engine.get_stats()["tenants"].keys()))
    for tenant in tenants:
        n_anchor = len(legacy_anchor.get(tenant, []))
        n_chain = len(legacy_chained.get(tenant, []))
        n_new = len(engine.list_incidents(tenant, include_suppressed=False))
        print(f"{tenant:<10} | {n_anchor:<19} | {n_chain:<20} | {n_new:<15}")

    for tenant in tenants:
        print(f"\n--- {tenant}: ZeroShield Active Incidents ---")
        for inc in engine.list_incidents(tenant):
            eids = [e["event_id"] for e in inc["events"]]
            print(f"  {inc['incident_id']} | sev={inc['severity']} | conf={inc['confidence']} | rules={inc['promotion_rules']} | events={eids}")
            print(f"    title: {inc['title']}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    engine = CorrelationEngine(db_path=args.db)
    if args.preload:
        stats = engine.ingest_jsonl(args.preload)
        print(f"Preloaded {args.preload}: {stats}", flush=True)
    server = create_server(engine, host=args.host, port=args.port)
    print(f"ZeroShield API listening on http://{args.host}:{args.port}", flush=True)
    print("Demo keys: 'acme-api-key' (tenant=acme), 'northwind-api-key' (tenant=northwind)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...", flush=True)
    finally:
        server.server_close()
        engine.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="ZeroShield security event correlation engine")
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyze a JSONL file and print correlated incidents")
    p_analyze.add_argument("file", help="Path to events JSONL file")
    p_analyze.add_argument("--db", default=None, help="Optional SQLite DB path")
    p_analyze.add_argument("--include-suppressed", action="store_true", help="Include suppressed periodic incidents")
    p_analyze.set_defaults(func=cmd_analyze)

    p_compare = sub.add_parser("compare", help="Compare legacy rule vs ZeroShield engine on a JSONL file")
    p_compare.add_argument("file", help="Path to events JSONL file")
    p_compare.set_defaults(func=cmd_compare)

    p_serve = sub.add_parser("serve", help="Run the tenant-scoped HTTP API server")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host")
    p_serve.add_argument("--port", type=int, default=8080, help="Bind port")
    p_serve.add_argument("--db", default="zeroshield.db", help="SQLite persistence path")
    p_serve.add_argument("--preload", default=None, help="Optional JSONL file to ingest at startup")
    p_serve.set_defaults(func=cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
