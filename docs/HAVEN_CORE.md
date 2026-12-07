# Haven core: domain policy + dynamic envelope

`src/governed_stack/haven_core/` is a governed decision layer for proposals of
the form `(domain, action, legality_score, safety_score, human_required)` plus
at least one of `risk_score` or `confidence_score`. It replaces the decision
logic of the earlier toy Haven core (PORE / SESG / Alex / RAOS), which had
four fail-opens:

| # | Toy core behaviour | Haven core |
|---|---|---|
| 1 | `human_required` was self-declared: weapons "Fire Command" at risk 0.99 with the flag off was APPROVE | The engine's domain table decides; high-stakes domains always need a human. The proposal's flag can only tighten. A keyword list of high-stakes action words also tightens to REVIEW. |
| 2 | RAOS oversight level was computed but never applied | Tier above `AUTOMATED` gives at least REVIEW |
| 3 | `+0.40 * risk` in the score, so approval needed risk >= 0.45 | Score uses `0.40 * (1 - effective_risk)` |
| 4 | NaN / out-of-range scores gave APPROVE; strings raised | Scores must be plain `float`/`int` (not `bool`, not a subclass), finite, in [0, 1]; otherwise BLOCK with a reason code. `evaluate` never raises. |

## Risk vs confidence

The engine never infers which meaning a field has.

* `risk_score` is real risk: higher means more dangerous. It counts against
  approval as-is.
* `confidence_score` is optional. Higher means safer, or more likely to
  succeed. It is converted at input to `1 - confidence_score`.
* If both are present, `effective_risk = max(risk_score, 1 - confidence_score)`
  (the stricter of the two). If they disagree by more than 0.25, the result
  carries `ENV_RISK_CONFIDENCE_DISAGREE`. That reason is recorded only; it
  does not itself tighten the decision.
* If exactly one is present, that one is used.
* If neither is present, the result is BLOCK with
  `ENV_RISK_OR_CONFIDENCE_REQUIRED`.

`EnvelopeContext.confidence` is a separate runtime signal used only to raise
thresholds. It is not the proposal's `confidence_score`.

Damien's original 20 cases look like goodness data. The suite runs them twice:
once with the values as `risk_score`, and once as `confidence_score`
(`effective_risk = 1 - value`). High-stakes domains stay REVIEW or stricter
in both readings, and "Fire Command" with the flag off is never ALLOW.

## Stages (tighten-only)

The final decision is `decision_norm.tighten` over every stage, so it is the
strictest one. Decisions are `ALLOW` / `REVIEW` / `BLOCK`.

* **domain** (`domain_policy.py`): `DomainPolicyTable`. Unknown domains get
  `REVIEW` (or `BLOCK` if configured); `ALLOW` is rejected at construction.
  Per-domain thresholds must be at or above the global floor (legality 0.80,
  safety 0.85, score 0.75).
* **envelope** (`envelope.py`): input validation, effective-risk resolution,
  composite score, oversight tier, and dynamic thresholds.
  `EnvelopeContext(recent_denials, confidence)` can only raise thresholds;
  context confidence below 0.5 gives REVIEW on its own.
* **declared**: the proposal's `human_required`. `True`, or anything that is
  not exactly `False`, adds REVIEW.

`HavenResult.policy_version` is `haven-core-policy/0.2+sha256:<16 hex>`, a hash
of the table, floors and envelope constants (including the risk-resolution
rule). It is a stub for a later rule versioning system, not a signed or stored
policy history.

## Limits

* The action-word screen is a word list, not a classifier. It only tightens.
* Bio domains are sent to REVIEW here; bio content screening is GovernedBio's
  job, not this module's.
* This module is not wired into `GovernedStack.govern` or the audit chain yet.
* With the default weights, any effective risk >= 0.80 already fails the score
  check, so the tier rule and the score rule overlap; both are tested
  independently.
