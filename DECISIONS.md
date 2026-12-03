# Architecture & Engineering Decisions

## 1. System Design

```mermaid
flowchart LR
    A["Collectors / POST /events"] --> B["Auth & Tenant Guard<br/>(API key -> tenant_id)"]
    B --> C["Validator & Quarantine<br/>(malformed -> DLQ)"]
    C --> D["2-Layer Dedup<br/>L1: event_id<br/>L2: content hash"]
    D --> E["Clock-Skew Normalizer<br/>(future >300s -> -30m bucket)"]
    E --> F["Periodic Baseline Filter<br/>(>=6 evs, >=1h, low jitter)"]
    F --> G["4h Tenant Graph<br/>(Union-Find: asset/secret)"]
    G --> H["Deterministic Promoter<br/>(kill-chain / critical / secret)"]
    H --> I["Versioned SQLite Store<br/>+ Append-Only History"]
    I --> J["GET /incidents<br/>GET /incidents/{id}"]
```

Every stage is strictly partitioned by `tenant_id`. Events are validated, deduplicated by both `event_id` and canonical content fingerprint, corrected for forward clock skew, checked against dynamic per-tenant periodic baselines, linked into 4-hour undirected components over shared `asset_id` or `secret_id`, and promoted only when multi-stage or high-risk rules fire. Each incident stores deterministic per-event `reason` strings and an immutable `history` log.

---

## 2. Three Hardest Decisions

### Decision 1: Deterministic Rule + Graph Engine vs. AI/LLM Grouping
* **Options**: (a) LLM/embedding clustering, (b) deterministic rules + Union-Find graph, (c) deterministic grouping + optional LLM summary.
* **Choice**: **(b) Pure deterministic rule + graph engine.**
* **Reason**: Compliance requires identical outputs for identical inputs and verifiable per-event reasons. LLMs are non-deterministic, slow under burst load, and bad at detecting exact 204s/900s periodic cadences.
* **What would change my mind**: Unstructured natural-language telemetry where deterministic fields (`event_type`, `asset_id`, `secret_id`) do not exist—even then, AI would only extract structured tags, not make final grouping decisions.

### Decision 2: Late Offline Events vs. Immutable Incidents
* **Options**: (a) Freeze incidents once read (drop/split late events), (b) silently overwrite existing incidents, (c) merge late events via `normalized_occurred_at` and record append-only versioned `history`.
* **Choice**: **(c) Merge late events + append-only `history` + ID aliases.**
* **Reason**: Freezing misses the 5-hour-late `plant-02` attack stages (`evt-01239`, `evt-01242`). Silent overwrites confuse analysts. Versioning preserves the original snapshot trail (`created` -> `late_event_merged` -> `severity_escalated`) and keeps prior incident IDs resolvable.
* **What would change my mind**: A hard regulatory contract requiring closed tickets to never reopen; in that case we would spawn a linked follow-up incident referencing the frozen parent.

### Decision 3: Correlation Window, Severity Inclusion, and Noise Suppression
* **Options**: (a) Tune the old 30-min `high/critical` rule, (b) static allowlist of noisy assets (`ci-runner-shared`, `backup-01`), (c) 4-hour all-severity graph + dynamic cadence detection + multi-signal promotion.
* **Choice**: **(c) 4-hour all-severity graph + dynamic cadence detection + promotion rules.**
* **Reason**: Dropping `low/medium` or capping at 30 minutes completely misses the slow `s-917` Payments attack (`89m`/`81m` gaps). Static allowlists fail on day 2 and create blind spots if an attacker actually hits `backup-01`. Dynamic cadence suppression + kill-chain promotion catches slow attacks while suppressing periodic and random host noise.
* **What would change my mind**: If attacks routinely span multiple days (>4h per hop) or if legitimate periodic jobs have high jitter (>20%), requiring a wider graph window or explicit maintenance-window metadata.

---

## 3. Handling Conflicting Stakeholder Requests

* **Customer Security Lead (*<=10 incidents/day, never miss a real attack*)**: Achieved `3` (`acme`) and `1` (`northwind`) active incidents/day with 100% recall on all 3 real kill chains. However, I will explicitly state we cannot promise zero misses against novel attacks that share no asset or secret trail.
* **Product Manager (*<5s latency, use AI*)**: Ingestion and correlation execute in milliseconds (<50ms per event), meeting the 5-second SLA. I rejected AI for grouping because it violates Compliance's determinism requirement; if desired later, AI can safely generate read-only analyst summaries *after* deterministic correlation.
* **Support Lead (*late offline events, no surprise edits*)**: Late events merge deterministically by corrected occurrence time while appending clear `history` entries (`late_event_merged`, `severity_escalated`), so analysts always see what changed and why.
* **Compliance Lead (*explainable and reproducible*)**: Every event carries a structured `reason`, every incident carries `promotion_rules` and `history`, and arrival-order permutations yield identical final incidents.

---

## 4. What I Chose Not to Build

* **No AI/LLM clustering** (non-deterministic, costly, unnecessary for structured telemetry).
* **No dashboard UI** (excluded by specification; API + CLI suffice).
* **No hardcoded IDs or static noise blocklists** (would fail on a second day's data).
* **No backward clock-skew guessing** (a 2-hour-slow clock looks identical to a 2-hour offline delay; only physically impossible future timestamps `occurred_at > received_at + 300s` are auto-corrected).
* **No distributed broker/Postgres cluster in code** (kept zero-dependency stdlib + SQLite so it runs with one command; scale-out path is designed below).

---

## 5. Scaling to 5,000 Events/Second (What Breaks First)

1. **What breaks first**:
   * *Full-tenant recomputation* (`_recompute_tenant`) scans all canonical events of a tenant on each event—CPU degrades quadratically under sustained volume.
   * *SQLite single-writer lock* saturates well below 5,000 writes/sec.
   * *Synchronous correlation inside HTTP `POST /events`* will breach the 5-second `p99` SLA during spikes or noisy-neighbor bursts.
2. **How the design changes**:
   * **Kafka / Redpanda partitioned by `tenant_id`**: API gateway validates + enqueues in <20ms (`202 Accepted`), isolating tenants and scaling workers horizontally.
   * **Bounded sliding state (Redis / RocksDB)**: Maintain only a 4-hour active anchor index `(tenant_id, asset_id/secret_id)` for $O(1)$ incremental Union-Find merges, plus a cold-storage lookup for rare >24h late events.
   * **O(1) streaming periodic ring buffers**: Track the last 16 timestamps per `(tenant_id, asset_id, event_type)` so confirmed periodic jobs are dropped at the edge without touching the graph.
   * **CQRS read store**: Sharded PostgreSQL with Row-Level Security (`tenant_id`) serves `GET /incidents` independently from write ingestion.

---

## 6. Safe Release, Monitoring, and Rollback

* **Safe Release**: Run in **shadow mode** first—replay live collector traffic into the new engine alongside the legacy rule, verify incident counts (`<= 10/tenant/day`), check zero crashes on dirty lines, and compare recall. Then canary by tenant (internal tenant -> `northwind` -> `acme`) behind a feature flag.
* **Noticing Mistakes**: Alert on (a) `open_incidents > 10/tenant/day` (noise regression), (b) `0` incidents across all tenants for 48h (over-suppression), (c) `quarantined` rate spike (schema drift), (d) `p99` ingestion-to-incident latency `> 2s`, and (e) cross-tenant assertion failures in synthetic canary probes.
* **Undo / Rollback**: Flip the tenant routing feature flag back to the legacy rule immediately (keeping raw events in an immutable append-only log). Database changes follow additive expand-and-contract migrations, allowing zero-downtime code rollback and deterministic state rebuild by replaying raw events.
