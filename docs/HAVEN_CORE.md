# Haven core: domain policy + dynamic envelope

`src/governed_stack/haven_core/` is a governed decision layer for proposals of
the form `(domain, action, risk_score, legality_score, safety_score,
human_required)`. It replaces the decision logic of the earlier toy Haven core
(PORE / SESG / Alex / RAOS), which had four fail-opens:

| # | Toy core behaviour | Haven core |
|---|---|---|
| 1 | `human_required` was self-declared: weapons "Fire Command" at risk 0.99 with the flag off was APPROVE | The engine's domain table decides; high-stakes domains always need a human. The proposal's flag can only tighten. A keyword list of high-stakes action words also tightens to REVIEW. |
| 2 | RAOS oversight level was computed but never applied | Tier above `AUTOMATED` gives at least REVIEW |
| 3 | `+0.40 * risk` in the score, so approval needed risk >= 0.45 | Score uses `0.40 * (1 - risk)` |
| 4 | NaN / out-of-range scores gave APPROVE; strings raised | Scores must be plain `float`/`int` (not `bool`, not a subclass), finite, in [0, 1]; otherwise BLOCK with a reason code. `evaluate` never raises. |

## Stages (tighten-only)

The final decision is `decision_norm.tighten` over every stage, so it is the
strictest one. Decisions are `ALLOW` / `REVIEW` / `BLOCK`.

* **domain** (`domain_policy.py`): `DomainPolicyTable`. Unknown domains get
  `REVIEW` (or `BLOCK` if configured); `ALLOW` is rejected at construction.
  Per-domain thresholds must be at or above the global floor (legality 0.80,
  safety 0.85, score 0.75).
* **envelope** (`envelope.py`): input validation, composite score, oversight
  tier, and dynamic thresholds. `EnvelopeContext(recent_denials, confidence)`
  can only raise thresholds; confidence below 0.5 gives REVIEW on its own.
* **declared**: the proposal's `human_required`. `True`, or anything that is
  not exactly `False`, adds REVIEW.

`HavenResult.policy_version` is `haven-core-policy/0.1+sha256:<16 hex>`, a hash
of the table, floors and envelope constants. It is a stub for a later rule
versioning system, not a signed or stored policy history.

## Limits

* The action-word screen is a word list, not a classifier. It only tightens.
* Bio domains are sent to REVIEW here; bio content screening is GovernedBio's
  job, not this module's.
* This module is not wired into `GovernedStack.govern` or the audit chain yet.
* With the default weights, any risk >= 0.80 already fails the score check, so
  the tier rule and the score rule overlap; both are tested independently.
