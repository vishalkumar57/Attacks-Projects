# Investigation Report: [events.jsonl](file:///d:/project1/Attacks-Projects/events.jsonl)

I analyzed all **1,917 lines** of raw collector output in [events.jsonl](file:///d:/project1/Attacks-Projects/events.jsonl) before writing the correlation engine. Below are the data quality defects, why the legacy rule fails, and the real attacks found with event-ID proof.

---

## 1. Dataset Overview

* **Lines**: `1,917` (`1,916` valid JSON events + `1` truncated line)
* **Tenants**: `acme` (`1,370` events), `northwind` (`546` events)
* **Products**: `AIMesh Firewall` (`760`), `ThreatShield` (`651`), `AIGuardX` (`277`), `DevSecShield` (`228`)
* **Event Types**: `policy_block` (`471`), `port_scan` (`440`), `login_failure` (`431`), `secret_in_prompt` (`236`), `secret_exposure` (`228`), `unusual_outbound` (`110`)
* **Severities**: `low` (`941`), `medium` (`386`), `high` (`587`), `critical` (`2`)

---

## 2. What Is Wrong With the Data

1. **Truncated Collector Record (1 bad line)**
   * **Line 1917** ends mid-field: `{"event_id": "evt-9`. Any naive `json.loads()` loop without per-line error handling crashes on the last line.
2. **Collector Retries With New `event_id`s (150 duplicate events)**
   * There are `0` duplicate `event_id` values, yet **150 events** are exact semantic duplicates where every operational field (`tenant_id`, `product`, `event_type`, `severity`, `asset_id`, `agent_id`, `secret_id`, `occurred_at`) matches an earlier event, while `event_id` is new and `received_at` is **exactly `+120s`** later.
   * *Proof*: `evt-00012` (`rec=00:12:16Z`) & `evt-00014` (`rec=00:14:16Z`); `evt-01076` (`rec=13:14:45Z`) & `evt-01078` (`rec=13:16:45Z`); `evt-00136` (`rec=01:47:21Z`) & `evt-00140` (`rec=01:49:21Z`). Deduplication reduces `1,916` valid events to **`1,766` unique events**.
3. **Agent Clock Skew (`agent-31` on `acme`, 42 events)**
   * All `42` events from `agent-31` report `occurred_at` roughly **+2 hours ahead** of `received_at` (lag between `-7,197s` and `-7,062s`).
   * *Proof*: `evt-00026` (`occurred_at=2026-11-30T02:20:00Z`, `received_at=2026-11-30T00:20:44Z`), `evt-01793` (`occurred_at=2026-12-01T00:26:00Z`, `received_at=2026-11-30T22:26:24Z`), and attack event `evt-01143` (`occurred_at=2026-11-30T16:08:00Z`, `received_at=2026-11-30T14:08:33Z`).
4. **Disconnected Site / Late Arrivals (`northwind`, 2 events)**
   * `evt-01239` (`occurred_at=10:15:00Z`, `received_at=15:15:00Z`) arrived **5 hours (`18,000s`) late**.
   * `evt-01242` (`occurred_at=10:21:00Z`, `received_at=15:17:00Z`) arrived **4 hours 56 minutes (`17,760s`) late**.
5. **High-Severity Automated Periodic Noise (3 streams, 605 raw events)**
   * `acme` / `ci-runner-shared` (`agent-14`, `secret_id=s-000`): `457` raw (`420` deduped) `high` events alternating `secret_in_prompt` and `secret_exposure` at an exact **204-second** interval all day (`419/419` consecutive deltas = `204s`).
   * `northwind` / `backup-01` (`agent-23`): `107` raw (`96` deduped) `high` `unusual_outbound` events at an exact **900-second (15-minute)** interval (`95/95` consecutive deltas = `900s`, firing at `:02/:17/:32/:47` every hour).
   * `acme` / `hr-10`..`hr-18` (`agent-31`): `41` raw (`40` deduped) `low` `policy_block` events rotating across hosts at an exact **2,040-second (34-minute)** interval (`39/39` consecutive deltas = `2040s`).
6. **Random Background Host Noise (`agent-15` & `agent-25`)**
   * `acme` `agent-15`: `865` raw events across `281` `acme-host-*` hosts (~20–42/hour), including `13` isolated `high` events (`12` unique + `1` retry `evt-01078`). None involve secrets or `unusual_outbound`.
   * `northwind` `agent-25`: `436` raw events across `220` `northwind-host-*` hosts (~7–28/hour), including `5` isolated `high` events.
7. **Cross-Tenant Secret Label Collision (`s-204`)**
   * Secret label `s-204` exists in **both** `acme` (`evt-00853`, `chat-44`, `10:17:00Z`) and `northwind` (`evt-00838` `repo-plant` `10:10:00Z`, `evt-01239` `plant-02` `10:15:00Z`). Any correlation without strict `tenant_id` boundaries merges customers.

---

## 3. What Is Wrong With the Old Rule

Old rule: *"Group high and critical events from the same customer if they share an asset or secret and are within 30 minutes of each other."*

Simulating the old rule on [events.jsonl](file:///d:/project1/Attacks-Projects/events.jsonl) exposes four fatal flaws:

* **Swamps analysts with periodic noise**:
  * With **30-minute anchor windows**, the old rule produces **`101` incidents (`63` `acme`, `38` `northwind`)** on `occurred_at` (or `105` on `received_at`)—splitting `ci-runner-shared` into `48` incidents and `backup-01` into `31` incidents, well above the `<= 10 incidents/day` budget.
  * Even with **chaining (single-linkage)**, it still produces **`24` incidents (`17` `acme`, `7` `northwind`)**—exceeding `10/day` for `acme`, turning `ci-runner-shared` into a single `457`-event mega-incident and `backup-01` into a `107`-event mega-incident, plus `17` isolated host/other alerts.
* **Misses real low/medium slow attacks**: Completely drops `acme`'s Payments kill chain (`s-917`: `medium` -> `medium` -> `low` spaced `89 min` and `81 min` apart).
* **Fractures skewed-clock attacks**: Because `agent-31` has a `+2h` skew, `evt-01143` (`occurred_at=16:08Z`) falls >30 min away from `evt-01135` (`14:00Z`) and `evt-01154` (`14:15Z`), splitting one `acme` HR attack into **3 separate incidents** when evaluated by `occurred_at`.
* **Fractures late-arriving attacks**: If evaluated by `received_at`, `northwind`'s `evt-01239`/`evt-01242` (`15:15Z`/`15:17Z`) fail to join `evt-00838` (`10:10Z`), splitting one Plant attack into 2 incidents.

---

## 4. Which Attacks Are Real (With Proof & Confidence)

### Attack 1: `acme` — Payments Secret Exposure & Exfiltration (`95%` confidence — Real Attack)
* **Kill Chain**: `DevSecShield` (`secret_exposure`) -> `AIGuardX` (`secret_in_prompt`) -> `AIMesh Firewall` (`unusual_outbound`)
* **Evidence**:
  1. `evt-00412` | `05:02:00Z` | `medium` | `secret_exposure` | `repo-payments` | `secret=s-917` | `agent-11`
  2. `evt-00538` | `06:31:00Z` | `medium` | `secret_in_prompt` | `pay-07` | `secret=s-917` | `agent-12` (+89m)
  3. `evt-00635` | `07:52:00Z` | `low` | `unusual_outbound` | `pay-07` | `secret=null` | `agent-13` (+81m)
* **Why real**: Cross-product progression linking a leaked repo secret (`s-917`) to prompt misuse and subsequent anomalous outbound traffic from the same host (`pay-07`). **Missed 100% by the old rule.**

### Attack 2: `acme` — HR Secret Exposure & Critical Exfiltration (`99%` confidence — Real Attack)
* **Kill Chain**: `DevSecShield` (`secret_exposure`) -> `AIGuardX` (`secret_in_prompt`) -> `AIMesh Firewall` (`unusual_outbound`, `critical`)
* **Evidence**:
  1. `evt-01135` | `14:00:00Z` (`rec=14:00:41Z`) | `high` | `secret_exposure` | `repo-hr` | `secret=s-558` | `agent-11`
  2. `evt-01143` | `16:08:00Z` raw / **`14:08:00Z` skew-corrected** (`rec=14:08:33Z`) | `high` | `secret_in_prompt` | `hr-03` | `secret=s-558` | `agent-31`
  3. `evt-01154` | `14:15:00Z` (`rec=14:15:23Z`) | `critical` | `unusual_outbound` | `hr-03` | `secret=null` | `agent-13`
* **Why real**: Complete 3-stage kill chain within 15 minutes ending in a `critical` exfiltration alert on `hr-03`. **Split into 3 fragments by the old rule due to clock skew.**

### Attack 3: `northwind` — Plant Secret Exposure & Critical Exfiltration (`99%` confidence — Real Attack)
* **Kill Chain**: `DevSecShield` (`secret_exposure`) -> `AIGuardX` (`secret_in_prompt`) -> `AIMesh Firewall` (`unusual_outbound`, `critical`)
* **Evidence**:
  1. `evt-00838` | `10:10:00Z` (`rec=10:10:54Z`) | `high` | `secret_exposure` | `repo-plant` | `secret=s-204` | `agent-21`
  2. `evt-01239` | `10:15:00Z` (`rec=15:15:00Z`, **5h late**) | `high` | `secret_in_prompt` | `plant-02` | `secret=s-204` | `agent-22`
  3. `evt-01242` | `10:21:00Z` (`rec=15:17:00Z`, **4h56m late**) | `critical` | `unusual_outbound` | `plant-02` | `secret=null` | `agent-23`
* **Why real**: Complete 3-stage kill chain within 11 minutes ending in `critical` `unusual_outbound` on `plant-02`, masked by a 5-hour site outage.

### Watchlist / Policy Incident: `acme` — Secret Pasted Into AI Chat (`60%` confidence — Likely Accidental Leak / Single-Stage)
* **Evidence**: `evt-00853` | `10:17:00Z` | `high` | `secret_in_prompt` | `chat-44` | `secret=s-204` | `agent-12`
* **Assessment**: Unlike `ci-runner-shared`, this is a one-off `high` `secret_in_prompt` on a chat asset from `agent-12` (which only fired twice all day—once for `s-917` and once here). There is no corresponding `secret_exposure` or `unusual_outbound` on `chat-44`, so it is likely an employee pasting a secret into an AI prompt rather than full exfiltration—still worth surfacing (`3` total incidents for `acme`, well under `10/day`).

### Non-Attacks (Confirmed Noise)
* `ci-runner-shared` (`acme`, `457` events): Exact 204s periodic CI/canary test loop (`s-000`).
* `backup-01` (`northwind`, `107` events): Exact 900s scheduled backup transfer.
* `hr-10`..`hr-18` (`acme`, `41` events): Exact 2040s periodic `low` policy checks.
* `acme-host-*` (`865` events) & `northwind-host-*` (`436` events): Uniform background host telemetry with isolated `port_scan`/`login_failure`/`policy_block` alerts and no secret or outbound exfiltration stages.
