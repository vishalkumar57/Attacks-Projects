# ZeroShield Incident Correlation Workflow & Architecture

This document defines our end-to-end engineering approach for turning noisy, messy multi-product security events into accurate, explainable, tenant-isolated incidents—along with the reasoning behind every choice, tempting alternatives rejected as harmful in the long run, and how the architecture scales to thousands of requests per second across hundreds of tenants.

---

## 1. Problem Context & What the Data Taught Us

ZeroShield ingests raw security telemetry from four products (`AIMesh Firewall`, `ThreatShield`, `AIGuardX`, `DevSecShield`) across multiple customers (`acme`, `northwind`). Investigating the raw collector export ([events.jsonl](file:///d:/project1/Attacks-Projects/events.jsonl), 1,917 lines) revealed seven realities that broke the legacy rule (*"group `high` and `critical` events for the same customer sharing an asset or secret within 30 minutes"*):

1. **Dirty collector input**: Line 1917 is truncated mid-JSON (`{"event_id": "evt-9`). Uncleaned streams can contain corrupt lines or missing fields.
2. **Collector retries with new IDs**: 150 events are exact semantic duplicates (`0` duplicate `event_id`s, but identical payloads re-sent exactly `+120s` later under a fresh `event_id`).
3. **Agent clock skew**: `agent-31` (`acme`) emits `occurred_at` ~2 hours *in the future* relative to `received_at` across all 42 events, which fragments a single 15-minute attack (`s-558` / `hr-03`) into disconnected incidents.
4. **Disconnected / late-arriving sites**: `northwind` events `evt-01239` and `evt-01242` arrive ~5 hours late (`15:15Z`/`15:17Z` vs `10:15Z`/`10:21Z` occurrence), long after stage 1 (`evt-00838` at `10:10Z`) was processed.
5. **High-severity periodic automation noise**: `ci-runner-shared` (`acme`, 457 `high` events at an exact `204s` cadence) and `backup-01` (`northwind`, 107 `high` events at an exact `900s` cadence) generate hundreds of high-severity alerts without an actual compromise.
6. **Multi-stage low/medium attacks**: A real 3-stage kill chain on `acme` (`repo-payments` -> `pay-07`, secret `s-917`) uses only `medium` and `low` events spaced `89 min` and `81 min` apart—completely missed by the `high/critical` + `30 min` rule.
7. **Cross-tenant identifier collisions**: Secret label `s-204` appears in both `acme` (`evt-00853`) and `northwind` (`evt-00838`, `evt-01239`). Any correlation that is not strictly tenant-scoped risks leaking or merging customer incidents.

---

## 2. System Workflow & Architecture Diagram

```mermaid
flowchart TD
    A["Security Agents / Collectors<br/>(HTTP POST /events or JSONL batch)"] --> B["1. Auth & Tenant Gatekeeper<br/>Bind caller to single tenant_id"]
    B --> C["2. Schema & Timestamp Validator"]
    C -- "Malformed / Invalid" --> D["Quarantine / Dead-Letter Log<br/>(non-fatal counter + audit)"]
    C -- "Valid Event" --> E["3. Two-Layer Idempotent Deduplicator<br/>L1: event_id | L2: canonical payload hash"]
    E -- "Duplicate / Retry" --> F["Record Alias ID & Return 200 OK<br/>(no duplicate incident/event)"]
    E -- "Unique Canonical Event" --> G["4. Clock-Skew Normalizer<br/>Detect future occurred_at > received_at + 300s<br/>Snap skew to timezone bucket (e.g. +7200s)"]
    G --> H["5. Periodic Baseline Detector<br/>Per-tenant (asset/agent, event_type) cadence check<br/>(>=6 events, >=1h span, low interval jitter)"]
    H -- "Matches benign cadence<br/>(no critical / new stage)" --> I["Suppress as Periodic Baseline<br/>(retroactively resolve candidate if promoted earlier)"]
    H -- "Actionable Signal" --> J["6. Tenant-Scoped Correlation Graph<br/>Union-Find over normalized_occurred_at<br/>Edges: shared secret_id OR asset_id within 4h"]
    J --> K["7. Deterministic Incident Promoter<br/>Promote component if: multi-stage kill chain,<br/>critical event, or non-periodic high secret leak"]
    K --> L["8. Versioned Incident Store & Audit History<br/>Deterministic incident_id + per-event reason<br/>Append-only revision history on late merges"]
    L --> M["Tenant-Scoped Query API<br/>GET /incidents | GET /incidents/{id}"]
```

### Pipeline Stages Explained

1. **Auth & Tenant Gatekeeper**: Every API call is authenticated and bound to a single `tenant_id` (derived from caller credentials/header token, never trusted blindly across tenants). All storage keys, caches, and graph edges are prefixed by `tenant_id`.
2. **Schema & Timestamp Validator**: Parses JSON safely, enforces required fields and UTC ISO-8601 timestamps, and routes malformed lines (like truncated line 1917) to a dead-letter quarantine record rather than crashing ingestion.
3. **Two-Layer Idempotent Deduplicator**:
   - *Layer 1*: `event_id` uniqueness per tenant handles network/client retries of the exact same submission.
   - *Layer 2*: Canonical content fingerprint `SHA-256(tenant_id, product, event_type, severity, asset_id, agent_id, secret_id, occurred_at)` catches collector retries that mint a new `event_id` 120 seconds later.
   - Canonical events are keyed by their fingerprint, and `event_ids` are stored in sorted order so the final state is **100% invariant to arrival order**.
4. **Clock-Skew Normalizer**: Preserves raw `occurred_at` for auditability and computes `normalized_occurred_at`. If `occurred_at - received_at > 300s` (physically impossible without forward clock skew), it computes the nearest 30-minute (`1800s`) timezone offset (`+7200s` for `agent-31`) and subtracts it. Because this depends only on the event's own timestamps, it is stateless and order-independent.
5. **Periodic Baseline Detector**: Within each `tenant_id`, groups events by `(asset_id, event_type)` and `(agent_id, event_type)`. If a stream has `>= 6` deduplicated events spanning `>= 1 hour` where `>= 80%` of consecutive inter-arrival gaps fall within `±10%` (or `±15s`) of the median interval—and contains no `critical` event or multi-stage progression—it is classified as an automated periodic baseline (e.g., scheduled backups or CI test runners). If earlier events from that stream initially created a candidate incident, arriving events trigger **retroactive suppression** with an explicit `history` entry.
6. **Tenant-Scoped Correlation Graph (Order-Independent)**: For non-suppressed events of a tenant, builds an undirected graph where two events are connected if they share a non-null `secret_id` within `4 hours` (14,400s) OR share an `asset_id` within `4 hours` (using `normalized_occurred_at`). Connected components are extracted deterministically (sorted by canonical fingerprint).
7. **Deterministic Incident Promoter**: Evaluates each connected component against explicit, explainable rules:
   - **Kill-chain progression**: Contains `>= 2` distinct attack stages from `{secret_exposure, secret_in_prompt, unusual_outbound}` (catches Attack #1 `s-917` even though all events are `medium`/`low` and spaced ~85 min apart!).
   - **Critical severity**: Contains any `critical` event.
   - **High-risk secret leak**: Contains a non-periodic `secret_id` with `severity >= high` (or `>= 2` distinct events on the same `secret_id`).
   - **Multi-signal host escalation**: Contains `>= 1 high` event plus `>= 2` additional distinct `event_type`s on the same asset within `60 minutes`.
   Components not meeting any promotion threshold remain suppressed as background host/policy noise.
8. **Versioned Incident Store & Audit History**:
   - Deterministic `incident_id` derived from `tenant_id` + canonical sorted root event fingerprint (`inc-<tenant>-<hash12>`), guaranteeing identical IDs on replay or reordered delivery.
   - Every included event carries an explicit `reason` string (e.g., `"Linked via shared secret s-558 within 8m of evt-01135; clock skew +7200s corrected on agent-31"`).
   - Every state change (`created`, `event_added`, `late_event_merged`, `severity_escalated`, `suppressed_as_periodic`) appends an immutable revision record to `history` with `version`, `timestamp`, `change_type`, and `summary`.

---

## 3. Core Decisions & Reasoning

| Decision | Choice Made | Why This Is Right |
| :--- | :--- | :--- |
| **Correlation Logic** | **Deterministic rule + graph engine** (not AI/LLM) | Compliance requires 100% explainability and reproducibility (*"same events must always give the same answer"*). Rules + Union-Find are deterministic, auditable per-event, sub-millisecond, and have zero hallucination or drift risk. |
| **Event Ordering Guarantee** | **Normalized `occurred_at` + Order-independent component recomputation** | Recomputing affected tenant components from deduplicated canonical events guarantees that shuffled delivery, replays, and 5-hour-late offline events converge to the **exact same final incidents**. |
| **Time Window & Severity** | **4-hour correlation window across ALL severities (`low`–`critical`)**, gated by kill-chain/promotion rules | Dropping `low`/`medium` or capping at `30 min` misses slow multi-stage exfiltration (`s-917`). Including all severities in the graph *without* promoting single low/medium events catches slow kill chains while suppressing random host noise. |
| **Late Events vs. Immutability** | **Versioned incidents with append-only `history`** | Freezing incidents after first read would miss late critical stages (`plant-02` arriving 5h late). Mutating silently angers analysts. Versioning preserves every snapshot/diff so analysts see *what* changed and *why*. |
| **Noise Filtering** | **Dynamic cadence detection** (zero hardcoded asset/secret IDs) | Works on any customer and any new day's file. Automatically suppresses 204s CI noise and 15m backup noise without risking blind spots from static allowlists. |
| **Multi-tenancy** | **Strict `tenant_id` partitioning at Auth, Storage, Dedup, and Graph layers** | Prevents cross-tenant secret collisions (`s-204`) from ever leaking or merging data between customers. |

---

## 4. Bad Long-Run Alternatives (What We Rejected & Why)

These choices can look attractive for a quick demo or MVP, but cause severe operational, compliance, or correctness failures in the long run:

1. **Using an LLM / AI Classifier to Group Events**
   - *Why tempting*: Product manager asked for it (*"Customers love AI"*); handles fuzzy text without writing rules.
   - *Why bad long-run*: Non-deterministic (violates Compliance's *"same events always give same answer"*), cannot reliably detect exact 204s/900s mathematical cadences across 457 events, blows past the 5-second SLA and token budgets at scale, leaks context if prompts aren't strictly isolated per tenant, and produces post-hoc rationalizations rather than verifiable causal links.
2. **Hardcoding Noisy Assets or Secrets (`ci-runner-shared`, `backup-01`, `s-000`, `agent-31`)**
   - *Why tempting*: Immediately reduces the 1,916-event file to 3–4 clean incidents in 10 lines of code.
   - *Why bad long-run*: Breaks on day 2 when a customer deploys `backup-02` or a new CI runner, and creates a dangerous **security blind spot** if a real attacker later compromises `backup-01` using a different attack stage.
3. **Freezing Incidents After First Read (No Late-Event Merging)**
   - *Why tempting*: Literally satisfies Support's complaint (*"customers get angry when an incident changes after they have read it"*).
   - *Why bad long-run*: Forces 5-hour-late offline events (`evt-01239`, `evt-01242`) into orphaned, incomplete half-incidents or drops them altogether. Analysts miss the link between a repo secret leak and plant exfiltration. Versioned `history` + read-receipt "updated since last viewed" flags solve the UX problem without breaking security accuracy.
4. **Deduplicating Only by `event_id`**
   - *Why tempting*: Standard idempotency pattern; trivial `PRIMARY KEY (tenant_id, event_id)`.
   - *Why bad long-run*: Fails completely against collector retries that re-assign a new `event_id` (`150` duplicates in `events.jsonl`), doubling alert counts and inflating severity/burst heuristics.
5. **Grouping by `received_at` (Server Ingestion Time)**
   - *Why tempting*: Immune to agent clock skew (`agent-31`) and makes sliding-window streaming trivial (no watermarks or out-of-order state).
   - *Why bad long-run*: Completely fails when sites go offline for hours (`plant-02` arrives 5h after `repo-plant`), splitting one attack across separate windows and breaking determinism whenever network delays vary.
6. **Suppressing `low` and `medium` Events at Ingestion**
   - *Why tempting*: Instantly cuts event volume by ~70% (`1,327` of `1,916` events) and saves storage/CPU.
   - *Why bad long-run*: Permanently blinds the engine to stealthy, low-severity multi-stage attacks (`s-917` on `repo-payments` -> `pay-07`) and deprives `high` host alerts of corroborating reconnaissance signals (`port_scan` -> `login_failure`).
7. **Single Global Unpartitioned Graph / Shared In-Memory State**
   - *Why tempting*: Simple singleton service for 2 tenants and ~2,000 events/day.
   - *Why bad long-run*: One noisy tenant (a misconfigured CI loop) exhausts memory/locks for all tenants, any missing `tenant_id` filter causes cross-tenant data leaks (`s-204`), and single-node memory cannot scale horizontally.

---

## 5. Scaling to Thousands of Requests/sec & Hundreds of Clients

At **5,000+ events/second** across **hundreds of tenants**, a single-process SQLite/in-memory engine breaks quickly. Here is how the design scales horizontally—and what breaks first if you don't adapt it.

### What Breaks First (in Order)
1. **Full Component Re-evaluation & Unbounded Asset Graphs**: Scanning all events of a tenant or running $O(N^2)$ pairwise graph building on high-volume assets (like a `ci-runner` emitting 100s of events/sec) causes CPU spikes and lock contention.
2. **Single-Database Write Contention**: A single SQLite file or unsharded Postgres primary saturates on IOPS/row locks during synchronous `POST /events` writes (5,000 inserts + dedup lookups + incident updates/sec).
3. **Synchronous HTTP Request Path**: Doing correlation + periodic cadence math inside the `POST /events` HTTP handler pushes tail latency (`p99`) above the 5-second SLA during traffic bursts.
4. **Noisy-Neighbor Tenants**: One customer with a runaway script can fill queues and starve hundreds of other customers.

### Target Scalable Architecture

1. **Decoupled Ingestion & Partitioned Streaming (`tenant_id` Shard Key)**
   - Stateless API Gateway validates auth/schema, returns `202 Accepted` (or writes to Kafka/Redpanda partitioned by `hash(tenant_id)`), keeping `POST /events` under ~20ms.
   - Because all correlation is strictly per-tenant, **partitioning by `tenant_id`** gives linear horizontal scaling with zero cross-partition coordination.
2. **Per-Tenant Rate Limiting & Fair Queuing (Noisy-Neighbor Isolation)**
   - Enforce per-tenant token buckets at the edge and separate heavy/bursty tenants onto dedicated Kafka partitions or worker pools so one tenant's storm never delays another tenant's 5-second SLA.
3. **Bounded Sliding-Window State (Incremental Union-Find + TTL Compaction)**
   - Replace full-day scans with a **4-hour sliding index** (plus a **24-hour late-arrival archive index** in Redis / RocksDB / partitioned Postgres) keyed by `(tenant_id, secret_id)` and `(tenant_id, asset_id)`.
   - Lookup is $O(1)$ per incoming event: check dedup Bloom/Redis filter -> fetch active anchors within `±4h` of `normalized_occurred_at` -> union/merge only those local components.
4. **Streaming Periodic Baseline Sketches**
   - Instead of re-scanning all historical events for cadence detection, maintain compact **per-`(tenant_id, asset_id, event_type)` ring buffers** (last 16 timestamps + Welford variance / quantized histogram of deltas). Once flagged as periodic, subsequent matching events are O(1) suppressed at ingestion before touching the correlation graph.
5. **CQRS Storage Split (Hot State vs. Immutable Audit Log)**
   - **Write path**: Append-only event log + Redis/RocksDB hot state for active 24h dedup & correlation windows.
   - **Read path (`GET /incidents`)**: Materialized read-optimized views in sharded PostgreSQL (Row-Level Security + `tenant_id` partition key) updated asynchronously within <1–2 seconds of ingestion, keeping reads fast and isolated.
6. **Late-Event Rehydration**
   - Events arriving >24h late trigger a targeted lookup in cold/warm partitioned storage (Parquet/S3 or time-partitioned Postgres by `(tenant_id, occurred_day)`) for that specific `secret_id` or `asset_id` only, avoiding full-tenant scans.
