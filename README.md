# ZeroShield — Incident Correlation Engine

Deterministic, explainable, tenant-isolated security event correlation engine built with zero external dependencies (Python 3.12 standard library + SQLite).

## Quickstart

**Run it (starts the tenant-scoped HTTP API preloaded with `events.jsonl`):**
```bash
python main.py serve --preload events.jsonl --port 8080
```

**Test it (runs the full automated test suite):**
```bash
python -m unittest discover -s tests -v
```

### Other CLI Commands
* **Compare legacy 30-minute rule vs. new engine**:
  ```bash
  python main.py compare events.jsonl
  ```
* **Run batch analysis and print full JSON incidents + reasons + history**:
  ```bash
  python main.py analyze events.jsonl
  ```

---

## HTTP API (Tenant-Scoped)

Default API keys (`Authorization: Bearer <key>` or `X-API-Key: <key>`):
* `acme-api-key` -> `acme`
* `northwind-api-key` -> `northwind`

Override via `ZEROSHIELD_API_KEYS='{"my-key":"my-tenant"}'`.

* `POST /events` — Ingest a single event JSON object (enforces `event.tenant_id == caller_tenant`, returns `403` on mismatch).
* `GET /incidents` — List active incidents for the caller's tenant (`?include_suppressed=true` includes auto-suppressed periodic baselines).
* `GET /incidents/<incident_id>` — Read a single incident with per-event `reason` explanations and append-only `history`. Resolves alias IDs created when late events merge earlier incidents. Returns `404` for other tenants' IDs.
* `GET /health` — Health check.

---

## Where This Solution Would Fail (Known Limits)

1. **Attacks sharing neither `asset_id` nor `secret_id`**: Without user IDs, source/dest IPs, or network topology in the telemetry schema, lateral movement between unrelated host names cannot be linked.
2. **Ultra-slow attacks (>4h per hop)**: Gaps exceeding the 4-hour correlation window between consecutive stages split the attack.
3. **Backward agent clock skew**: Only physically impossible *future* timestamps (`occurred_at > received_at + 300s`) are auto-corrected. A sensor clock running 2 hours *slow* is indistinguishable from a 2-hour offline delay on sparse events.
4. **High-jitter or infrequent automated jobs**: Scheduled tasks firing fewer than 6 times, spanning under 1 hour, or varying by >10% of median interval are not suppressed as periodic baselines.
5. **Mimicry inside a suppressed cadence**: If an attacker triggers the exact same `(asset_id, event_type, secret_id)` on a suppressed periodic asset without triggering `critical` severity or a new kill-chain stage, it would be suppressed.

---

## Project Documents

* [workflow.md](file:///d:/project1/Attacks-Projects/workflow.md) — End-to-end architecture diagram, reasoning, bad long-run alternatives, and scaling plan
* [INVESTIGATION.md](file:///d:/project1/Attacks-Projects/INVESTIGATION.md) — Raw data audit, legacy rule failure analysis, and real attack evidence
* [DECISIONS.md](file:///d:/project1/Attacks-Projects/DECISIONS.md) — Three hardest decisions, stakeholder conflict resolutions, scale-out, and safe rollout
* [CUSTOMER.md](file:///d:/project1/Attacks-Projects/CUSTOMER.md) — Non-technical update for the customer security lead (<=150 words)
* [WRONG_TURNS.md](file:///d:/project1/Attacks-Projects/WRONG_TURNS.md) — Log of wrong turns and lessons learned
* [AI_NOTE.md](file:///d:/project1/Attacks-Projects/AI_NOTE.md) — AI usage, useful answer, and rejected/corrected answer
