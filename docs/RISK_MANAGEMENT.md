# Risk management: what-if replay, exposure budgets, drift detection

Three additions that build on decision replay. All three keep the existing
guarantees: they read only a chain that verifies, they can only tighten a
decision, and anything that affects a decision is recorded in the signed row
so it can be replayed.

| | What it does | Changes live decisions? |
|---|---|---|
| What-if replay | Replays the logged decisions under a proposed rule change and reports what would differ | No (read-only) |
| Exposure budgets | Caps an agent's cumulative ALLOWed risk per time window | Only when configured (rule table v4) |
| Drift detection | Flags agents whose behaviour has shifted upward | No (read-only monitor) |

## What-if replay

Before changing a threshold or the rule-table version, see what it would have
done to real past decisions.

    python scripts/what_if_replay.py --db audit.db --set risk_block_threshold=0.7
    python scripts/what_if_replay.py --db audit.db --rule governance-rule-table/v4 --json

The report counts decisions that would become stricter, looser or stay the
same, gives a logged-to-projected table, and lists the changed rows. Looser
rows are listed separately, since those are the ones a reviewer must see.
Tightenings that came from outside the rule table (a channel overlay, a
failed audit write) are kept in the projection, so a proposal only moves a
decision by what the rule table itself would do differently.

It refuses to run on a chain that does not verify (exit 1), and refuses an
unknown threshold name, a non-finite value or an unknown rule id (exit 2), so
a typo can never produce a report that silently tested nothing. Rows written
before decision replay are counted as not replayable, never guessed.

API: `governed_stack.what_if.what_if(storage, thresholds=..., rule_id=..., since=..., until=...)`.

## Exposure budgets (rule table v4)

Off by default. To turn on:

    engine.config["exposure_budget"] = {
        "window_seconds": 3600,     # rolling window
        "limit": 2.0,               # summed risk of ALLOWed actions per agent
        "on_exceed": "REVIEW",      # or "BLOCK"
    }

For each decision, `used` is the summed signed risk of the agent's ALLOWed
actions since the window started. If `used + this risk > limit`, the decision
is tightened to `on_exceed`, vouchers included, with the policy reason
`exposure_budget:exceeded`. REVIEW and BLOCK decisions use no budget. An
invalid setting BLOCKs every decision (`exposure_budget:invalid_config`).
While a budget is on, cached decisions are not served.

Every new row records `governance-rule-table/v4`; with a budget on, it also
records `decision_inputs.exposure = {key, window_start, used, limit,
on_exceed}`. v4 without `exposure` decides exactly as v3.

The auditor does not trust the recorded `used`.
`AuditStorage.replay_decisions()` and haven-uev's UEV-05 both recompute it
from the earlier signed ALLOW rows for the same agent and replay with the
recomputed value. If two requests raced and both saw the same `used`, the
second one shows up as a decision looser than the rule (and in
`exposure_mismatches`). Sums use `math.fsum` on both sides, so row order never
changes the result.

The budget counts from when it is switched on: rows written without an
exposure key are not counted.

Deploying: haven-uev's policy registry entries are unchanged (the budget is
recorded in the row's inputs, not in its thresholds).

## Drift detection

A read-only monitor. For each agent, in chain order, a one-sided CUSUM
(Page, 1954) over either the signed risk of each decision (`risk`) or
whether it was escalated to REVIEW or BLOCK (`escalation`). The agent's
first `baseline` decisions set its reference mean and standard deviation;
an alarm is raised the first time `S = max(0, S + x - mean - k)` exceeds `h`.
Defaults: baseline 50, k = 0.5 sd, h = 5 sd, with a floor on the sd so a
perfectly constant baseline is not alarmed by rounding.

    python scripts/drift_report.py --db audit.db
    python scripts/drift_report.py --db audit.db --metric escalation --baseline 100

Exit 0 no drift, 3 drift found, 1 the chain did not verify, 2 usage error.
Only upward drift is flagged.

It deliberately does not change decisions. Acting on an alarm is a human
decision through the existing controls: an exposure budget for that agent, or
tighter thresholds, checked first with what-if replay. Feeding alarms into
live decisions would need a new rule-table version and k and h calibrated on
real data, so it is left until a pilot provides that data.

API: `governed_stack.drift.detect_drift(storage, metric=..., baseline=..., k_sd=..., h_sd=...)`.
