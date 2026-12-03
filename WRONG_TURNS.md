# Log of Wrong Turns & Lessons Learned

1. **Initial JSONL Parser Crashed on Line 1917**
   * *What we tried*: Assumed every line in `events.jsonl` was valid JSON during initial exploration (`json.loads` without `try/except`).
   * *What failed*: Crashed immediately on line 1917 (`{"event_id": "evt-9`), a truncated collector record.
   * *Lesson*: Never trust raw collector feeds; quarantine malformed lines at ingestion and track a quarantine counter instead of failing the batch.

2. **Deduplicating Only by `event_id` Missed 150 Collector Retries**
   * *What we tried*: Initially checked only `event_id` uniqueness.
   * *What failed*: `events.jsonl` had `0` duplicate `event_id`s, yet `150` events were identical retries emitted `+120s` later with brand-new `event_id`s.
   * *Lesson*: Collectors can re-mint IDs on retry; idempotency requires a deterministic semantic content fingerprint in addition to `event_id` checks.

3. **Grouping Periodic Noise Solely by `(asset_id, event_type)` Missed Rotating Sweeps**
   * *What we tried*: Built periodic cadence detection only per `(tenant_id, asset_id, event_type)`.
   * *What failed*: Caught `ci-runner-shared` and `backup-01`, but missed `agent-31`'s benign 34-minute `policy_block` sweep rotating round-robin across `hr-10..hr-18` (only 4–5 events per host).
   * *Lesson*: Added a secondary low/medium cadence check grouped by `(tenant_id, agent_id, event_type)`, while preserving `high`/`critical` events like `evt-01143` (`secret_in_prompt`) on the same agent.

4. **Using `min(event_id)` for `incident_id` Broke Alias Stability Across Late Merges**
   * *What we tried*: Initially thought of naming incidents solely from the first-arriving `event_id`.
   * *What failed*: Out-of-order delivery or late bridging events (`evt-01239` linking `evt-00838` and `evt-01242`) would either produce order-dependent IDs or break prior URLs (`GET /incidents/<id>`).
   * *Lesson*: Derived deterministic `incident_id`s from the minimum canonical event fingerprint in the component *and* stored an `incident_aliases` mapping so both order-independence and prior-URL lookups hold simultaneously.
