# Meta layers: collapse analytics and governance topology

Two optional layers in the governed controller stack. They sit in front of the
decision step and can only make a decision **stricter**:

```
Meta governance -> Topological diagnostics -> Collapse analytics
  -> Governance decision (stack.py, ALLOW < REVIEW < BLOCK, tighten-only)
  -> Audit / proof / attestation (signed hash chain, anchoring) -> Action
```

- `src/governed_stack/collapse.py`: `CollapseMonitor`, `CollapseConfig`, `analyse()`
- `src/governed_stack/gov_topology.py`: `TopologyMonitor`, `diagnose()`
- Wiring: `GovernedStack(..., collapse_monitor=None, topology_monitor=None)`

Both default to `None`. With both absent, `stack.py` behaves exactly as before.
On the reference scenario the envelopes and audit rows are byte-identical to
main (signatures excluded), with the same audit head.

## What the stack does with them

1. It runs the ops layer, HAIS, Haven2, the solvers and the anchor guard as before.
2. It calls `check(context)` on each monitor that is present. `context` holds
   the stack's audit storage and the engine's `risk_review_threshold`.
3. Each layer gives a floor. The stack uses the stricter of the floor the layer
   reports and the floor its level implies: `OK` gives none, `WARN` gives
   REVIEW, `COLLAPSE` or `BLOCK` gives BLOCK, and an unknown level gives BLOCK.
   The floor goes through the existing tighten-only `_tighten`.
4. The following all give **BLOCK**, with score `0.0` and reason `invalid_input`:
   - an exception;
   - a floor other than `None`, `"REVIEW"` or `"BLOCK"`, spelled exactly;
   - a score that isn't an exact `float` in [0, 1];
   - an unknown reason code;
   - a summary that won't serialise as JSON (NaN, inf);
   - a layer reporting `invalid_input`.
5. A linked audit row records the result:
   - It is `stack_tightened` if the decision changed, and `stack_meta_checked`
     if it didn't. That row is written only when a monitor is configured.
   - The result goes in both the signed intent and the metadata: the per-layer
     summaries (level, signals, config hash, result hash), `pre_meta_decision`
     and the combined record below.
   - The envelope gets `audit.meta_layers` and `audit.meta_record`.

### Combined record (one per decision)

```json
{"chain_head": "...", "decision": "REVIEW", "health_score": 0.75,
 "reasons": ["approval_drift"], "rule_hash": "...", "topology_score": 1.0}
```

- `decision`: the final stack decision after the floors are applied. If the
  linked write itself fails, the envelope copy shows the resulting BLOCK.
- `health_score`: from the collapse layer, or `null` when no collapse monitor
  is configured. The formula is below.
- `topology_score`: from the topology layer, or `null` when no topology monitor
  is configured.
- `rule_hash`:
  - main has no stored rule-set hash yet, so this is
    `sha256("policy-rules-v1:" + canonical JSON)` over three things: the ops
    engine's active `PolicySpec` (after any `reload_policy_spec`), its
    `risk_block_threshold`, `risk_review_threshold`,
    `integrity_block_threshold` and `max_actions_per_user_per_hour`, and the
    stack's `CAP_THROTTLE`.
  - If it can't be computed, the value is `null` and the decision is BLOCK.
  - It will be replaced by the rule-manifest hash when that lands. The field
    name stays the same.
- `chain_head`: the audit chain head the linked row was appended after, i.e.
  that row's `prev_hash`. It never refers to the row itself.
- `reasons`: snake_case codes:
  - `approval_drift`, `review_rubber_stamp`, `review_backlog`,
    `review_concentration`, `review_approval_ratio`, `margin_erosion`;
  - `delegation_cycle`, `rule_cycle`, `forbidden_reachable`;
  - `invalid_input`;
  - `insufficient_data`, which is informational and sets no floor.
- Serialise it with `GovernedStack.meta_record_json()`, which gives sorted
  keys, no whitespace, and no NaN or inf.

**Scores are informational only.** The decision comes from the floors. A high
score never loosens anything: a WARN with `health_score = 1.0` is still REVIEW.

## Collapse analytics

The monitor checks the health of recent decisions. It reads the stack's own
`audit_log` and `review_queue` (`source="audit"`, the default), or values fed
in-process (`source="memory"`).

Decision rows are every audit row except links (`stack_tightened`,
`stack_meta_checked`), human resolutions (`reviewed_*`), failure traces and
`halted`. A link replaces the decision of the row it overrides with
`pre_meta_decision`, so the monitor never measures its own floor. Without that,
a WARN would turn new decisions into REVIEWs, the ALLOW rate would drop, and
the signal would clear itself.

| signal | measures | fires | level |
|---|---|---|---|
| `approval_drift` | ALLOW rate in the last `window`=50 decisions vs the `baseline`=200 before them | rise >= `drift_delta_warn`=0.10 **and** two-proportion z >= `drift_z_min`=3.0 | WARN; COLLAPSE if rise >= `drift_delta_collapse`=0.25 |
| `review_rubber_stamp` | share of the last `review_window`=50 resolved reviews resolved in < `min_review_dwell_s`=30 s (`resolved_at - created_at`) | >= `rubber_stamp_frac_warn`=0.5 | WARN; COLLAPSE at >= 0.9 |
| `review_approval_ratio` | share of those reviews approved | >= `review_approval_warn`=0.98 | WARN |
| `review_concentration` | share of approvals in that window made by the busiest reviewer (`review_queue.resolved_by`) | >= `review_concentration_warn`=0.8, needs >= `min_concentration_approvals`=10 approvals | WARN |
| `review_backlog` | pending + resolving reviews | >= `backlog_warn`=50 | WARN; COLLAPSE at >= `backlog_collapse`=200 |
| `margin_erosion` | for ALLOWs with a `risk_signal`: margin = `risk_review_threshold - risk_signal` | recent mean margin <= 0.5x baseline mean, or >= 50% of recent ALLOWs within `margin_near`=0.05 of the threshold, or baseline mean <= 0 | WARN; COLLAPSE when recent/baseline <= 0.25 |

Minimum data:
- `approval_drift` needs >= `min_window`=20 recent and >= `min_baseline`=50
  baseline decisions.
- The review signals need >= `min_reviews`=10 resolved reviews.
- `margin_erosion` needs >= `min_margin_samples`=20 scored ALLOWs. Its baseline
  comparison also needs 20 baseline ALLOWs. The near-threshold check runs
  without a baseline.

If there isn't enough data, the result is OK with an `insufficient_data:...`
note. No baseline is made up.

**Level** is the maximum over the fired signals. **health_score** is `0.0` on
invalid input. Otherwise it is the product over fired signals of 0.75 for each
WARN and 0.25 for each COLLAPSE, rounded to 6 places. With nothing fired it is
1.0.

**Config.** `CollapseConfig` is a frozen dataclass:
- Ints must be exact `int` >= 1, and floats must be exact finite `float`, so
  `min_review_dwell_s=30` is rejected and `30.0` is required.
- The ordering constraints are checked at construction (for example
  warn <= collapse).
- They are checked again on every `analyse()`, so a config poked with
  `object.__setattr__` gives COLLAPSE.
- `config_hash()` is sha256 over the canonical JSON and is logged with every
  result.

**Bad input gives COLLAPSE.** This covers:
- numbers: NaN, inf, `bool`, float subclasses (including a `__float__` that
  returns NaN), `Fraction`, strings, and ints too large for a float;
- decision labels other than exactly `ALLOW`/`REVIEW` (any spelling of `BLOCK`
  folds to BLOCK, as in `decision_norm`);
- reviews: a review resolved before it was created, or an empty reviewer name;
- a negative or non-int pending count;
- an unreadable link row, or a missing storage or threshold in audit mode.

### Limits

- **A slow drift can stay inside the window.** The baseline is the 200
  decisions just before the recent 50. A rise spread over more than about 250
  decisions moves both windows together, and no signal fires. There is no
  long-term or fixed baseline.
- **Thresholds are defaults, not calibrated.** The z-test assumes independent
  decisions, which bursty traffic breaks.
- **There's no hysteresis.** The floor can switch on and off from one decision
  to the next near a threshold.
- **Cached decisions are counted once.** The ops engine can return a cached
  decision for an identical intent without writing a new row. The link rows
  for those decisions point at the same ops row.
- **Only recent rows are read.** The audit loader reads the last
  3 x (window + baseline) rows. A link whose target is older than that is
  ignored.
- **The chain isn't verified on each check.** A tampered DB could feed it a
  healthy-looking history. Run `verify_chain` and anchoring separately.
- **Margin erosion only sees `risk_signal` vs `risk_review_threshold`.** These
  are the only score and threshold the stack records per row. It does not see
  HAIS cap margins.
- **A meta-layer REVIEW floor can't be resolved by a human.** It isn't added to
  `review_queue` (the same as every other stack tightening).

## Governance topology

`diagnose(delegation, rule_deps, capabilities, forbidden_actions, allowed)` runs
on the configuration, not on individual requests.

- `delegation_cycle`: a directed cycle (including a self-loop) in the
  agent -> agent delegation graph.
- `rule_cycle`: a directed cycle in the rule or policy dependency graph.
- `forbidden_reachable`: an agent reaches a forbidden action without being
  explicitly allowed it. It can reach the action directly or through any chain
  of delegations. The finding reports one shortest path.

Cycles are found with an iterative Tarjan SCC, which is linear time and has no
recursion limit. `compute_graph_topology` (components, cyclomatic number) is
reused for statistics only. A nonzero cyclomatic number is not a directed cycle
(a diamond has one), so it is never used as a decision input.

**Any finding gives BLOCK.** There is no REVIEW level. **A malformed graph
gives BLOCK** (`malformed_graph` finding, reason `invalid_input`, score 0). That
covers:
- a non-mapping graph;
- targets that aren't a list, tuple or set (a bare string is rejected);
- a non-`str` label, including `str` subclasses;
- an agent or rule label outside `[A-Za-z0-9_.:@-]{1,128}`;
- an action label outside `[a-z0-9_.:-]{1,128}`, so `Delete_DB`, `delete db`
  and Cyrillic lookalikes are malformed rather than silently different;
- more than 10,000 nodes or 100,000 edges.

**topology_score** is 0.0 if the graph is malformed, and otherwise
1 / (1 + number of findings).

`TopologyMonitor` takes a snapshot of the configuration when it is built.
Mutating the caller's dicts afterwards has no effect.

### Limits

- **It checks the configuration it is given, not what agents actually do.** A
  delegation that happens at runtime but is missing from the graph isn't seen.
- **Action names are compared exactly after the label check.** No synonym or
  semantic matching is done: `remove_database` is not `delete_db`.
- **Reachability is plain graph reachability.** It does not model conditions
  on delegation, such as time limits or approvals.
- **The rule-dependency graph must be supplied by the caller.** The repo has no
  rule manifest yet that would produce it.

## Tests and negative controls

- `tests/test_meta_collapse.py`, `tests/test_meta_gov_topology.py`,
  `tests/test_meta_stack_layers.py` (area `meta_layers` in
  `scripts/run_all_works_tests.py`).
- `scripts/mutation_cases_meta_layers.py` holds mutants that each loosen one
  thing: floor ignored, exception gives ALLOW, NaN accepted, inexact types
  accepted, thresholds inverted, cycle or self-loop undetected, delegation not
  followed, malformed gives OK, and so on. Run them with
  `python scripts/mutation_check.py --case <id>`. Every one must turn the three
  test files red.
