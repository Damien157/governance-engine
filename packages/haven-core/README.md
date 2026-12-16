# haven-core (0.2.0)

A fail-closed governor for agent proposals: the Haven v3 core. It combines
domain policy, a dynamic envelope, lifecycle control, a regulatory trace,
rule versioning, trust and confidence, and multi-agent arbitration. Standard
library only. `GovernedStack(haven_governor=...)` runs it after the stack's
own decision (`docs/HAVEN_GATE.md`).

## Use

```python
from haven_core import Governor, IdentityAuthority, Proposal, Assessment, TrustStore, HUMAN
from haven_core.example_rules import example_ruleset

ids = IdentityAuthority(key)                     # 32+ byte secret, from your KMS
trust = TrustStore(); trust.set("agent-1", 0.9)
gov = Governor(example_ruleset(), ids, my_assessor, trust=trust)

cred = ids.issue("agent-1", "team-a")            # agents prove identity with a credential
v = gov.evaluate(cred, Proposal("p-17", "finance", "pay_invoice", {"to": "acme", "eur": 120}))
v.decision          # "ALLOW" | "REVIEW" | "BLOCK"
v.reasons           # rule ids that fired, e.g. ("trust.min",)
v.regulatory_refs   # references mapped to those rules
v.ruleset_version, v.ruleset_hash

gov.approve("p-17", ids.issue("alice", "alice", HUMAN))      # clears a REVIEW
gov.begin_execution("p-17", cred, {"to": "acme", "eur": 120})  # exact approved content only
gov.checkpoint("p-17")   # call before every side effect; fails once revoked
gov.revoke("p-17", "incident")
```

`my_assessor(proposal, identity) -> Assessment(risk, legality, safety, confidence)`
is yours: a model, a rules engine or a person. It must not be the proposing agent.

## Design rules

- **Proposals carry only intent:** id, domain, action, content. Risk, legality,
  safety and confidence come from the assessor. Trust comes from the trust
  store. Whether a human is required comes from domain policy. Lifecycle state
  is held by the governor. Writing `"trust_score": 1.0` into a proposal's
  content does nothing.
- **Identity is a signed credential**, not a declared name. A forged, revoked
  or human credential cannot propose. Credentials carry an issue time, an
  expiry (`IdentityAuthority(key, ttl=3600)`, at most 24 h) and a random nonce;
  expired credentials, credentials without these fields, and credentials
  revoked one at a time (`revoke_credential`) or by subject are refused. A
  credential is still a bearer token until it expires (one credential is used
  for evaluate, begin_execution and complete, so it is not single-use), and
  revocations are held in memory only.
- **The rule set is pinned when the governor is built.** Every step of one
  evaluation uses it, and every verdict records its version and SHA-256 hash.
  Changing any threshold, never-action, reference or status changes the hash.
  A rule-set change invalidates approvals made under the old one.
  `gov.rules` is read-only. The only way to change it is
  `gov.rotate_rules(new)` (or `stack.haven.rotate_rules(new)`, which also logs
  the old and new hashes to the signed chain). Rotation is **tighten-only**:
  every known domain, every newly added domain (compared with the old
  unknown-domain policy) and the unknown-domain policy itself must be at least
  as strict as before, or nothing changes. Python cannot stop in-process code
  from writing `gov._rules` directly; this guards against mistakes and
  ordinary API use, not against hostile code in the same process.
- **Rule manifests.** Every rule set has a `RuleManifest` (version, hash =
  sha256 of the canonical snapshot = the RuleSet hash, the snapshot itself,
  prev_hash, optional Rekor proof). `rotate_rules` appends one.
  `Governor.replay_rule_manifests(rows)` checks a history (hashes, links back
  to genesis, increasing versions, never looser, Rekor proofs through the
  injected `rule_proof_verifier`) and refuses a RuleSet looser than the last
  manifest by halting. Inside `GovernedStack` the gate stores the manifests in
  the signed chain and runs this check at every start (see
  `docs/HAVEN_GATE.md`). A standalone governor keeps the history in memory
  only, so **a standalone restart with looser rules is not detected**.
- **Decisions:** `ALLOW < REVIEW < BLOCK`, the same words as `decision_norm`.
  The Haven v3 notes call these APPROVE, ESCALATE and DENY. The strictest wins.
- **Fail closed.** Malformed input, a bad credential, a failing or malformed
  assessor, a bad clock, or an exception at any step gives BLOCK. Lifecycle
  calls never raise; they refuse.
- **Domain and action names are normalised** (case, surrounding spaces), so
  `" OVERRIDE_SCRAM"` is still a never-action.
- **Never-actions match on normalised tokens.** Action labels are NFKC-folded
  and casefolded, then split on separators (space, `-`, `_`, `.`, `:`, `/`).
  A never-action matches if its joined tokens are a prefix of the action's
  joined tokens from any token boundary: `disable-tracking`,
  `disable_tracking_now`, `Disable Tracking`, `DisableTracking` and
  `please_disable_tracking` all match `disable_tracking`. This can over-match
  (tighten only). Labels that are not ASCII after NFKC are refused
  (`input.invalid`), which also refuses homoglyphs such as Cyrillic `і`.
- **High-stakes keyword screen** (`HIGH_STAKES_KEYWORDS`, every domain): an
  action token such as `launch`, `strike`, `fire`, `weapon`, `missile`,
  `detonate` or `pathogen` gives REVIEW (`action.high_stakes`) that only a human
  can clear. It is a coarse keyword screen, not a classifier: it misses
  paraphrases and catches some benign labels (`kill_process`). The matching
  scheme and keyword list are part of the rule-set hash.
- **Unknown domains** are held to every domain's never-list and the strictest
  limit of every domain, take the highest stress of any domain, and always
  need review.
- **The dynamic envelope only tightens.** Stress per domain rises at once on an
  incident and relaxes slowly on the governor's own clock, capped per step; a
  clock running backwards earns nothing. The operator's threat level is a floor
  on every domain. At stress 0.5 or above, a human is required.
- **Lifecycle:** PROPOSED (REVIEW), APPROVED (ALLOW or approved REVIEW),
  EXECUTING, COMPLETED, REVOKED, REJECTED (BLOCK). Execution needs the
  proposer's credential, the exact approved content, an unexpired approval and
  an unchanged rule set. Revocation works mid-flight: the next `checkpoint`
  fails. Proposal ids cannot be reused.
- **Approval:** never by the proposer, never by a sibling agent of the same
  principal, and only by a human where a human is required.
- **Arbitration:** several agents' verdicts on one action combine strictest-wins.
  No verdicts, or verdicts made under a different rule set, give BLOCK.

## Persistence

```python
from haven_core import SqliteLifecycleStore
store = SqliteLifecycleStore("/var/lib/haven/lifecycle.db", store_key)  # 32+ byte key
gov = Governor(rules, ids, assessor, store=store)
```

- Every lifecycle change is saved **before** it takes effect. If a save fails,
  the change does not happen and the governor stops granting anything
  (`gov.healthy` is False) until it is restarted. Revocation is the exception:
  it always takes effect in memory, a failed save still stops new grants, and
  `revoke()` then returns `ok=False` (`internal.error`) so the caller knows it
  is not durable.
- The store keeps a signed head row with a clean-shutdown flag. `close()` sets
  it only if no save was lost. If the last writer crashed, or any save failed
  (including a revoke), the next start is **not clean** and every `PROPOSED`
  or `APPROVED` proposal is revoked (`restart:unclean_shutdown`). A revoke
  that could not be saved therefore cannot come back after a restart; the cost
  is that pending reviews are dropped after a crash.
- Each row is HMAC-SHA256 under the store key, bound to its proposal id. A row
  that fails its MAC or does not parse stops the governor from starting.
- **On a clean restart**, used proposal ids, revocations, rejections and pending
  reviews are kept. Approvals not yet executing **lapse**, because the governor's
  monotonic clock restarts from a new base and an old approval time could make
  an expired approval look fresh. Executions in flight are **revoked**.
- The signed head row also binds a digest of every row, a generation counter
  (every save increments it, in the same transaction as the row) and a random
  store id. Deleting a row, adding one, or swapping one row for an older signed
  copy stops the governor from starting.
- **Rollback of the whole file.** Replacing the whole store file with an older,
  validly signed copy **cannot be detected by the store alone**: nothing inside
  the file can know it is old. A standalone `Governor` (no `GovernedStack`) is
  therefore **not protected** against a whole-file rollback: revoked ids can
  come back and used ids can be evaluated again. Protect the file (permissions,
  append-only backups) or use the gate.
- **Inside `GovernedStack`**, the signed audit chain is the evidence and this
  store is for availability. Every Haven chain row carries the store id and
  generation. When the gate is attached it runs `verify_chain()` (halt if it
  fails) and `Governor.replay_chain()` on every Haven row: ids the chain shows
  revoked or executed stay revoked, ids the store has lost become revoked
  tombstones, and a durable store that is behind the chain (`store_rolled_back`)
  or is not the store the chain last used (`store_replaced`) halts the governor
  (`gov.healthy` False, `gov.halt_reason`). Use one lifecycle store per audit
  chain. This relies on the audit DB not being rolled back too: the stack's
  local signed head anchor catches that on the box, and main's
  `AnchorPublisher` / `verify_with_sink` catches it off the box. Inside
  `GovernedStack` the Haven gate checks the off-box anchor at start-up and
  requires one (see `docs/HAVEN_GATE.md`); a standalone `Governor` does not.

## Invariants (Haven v3 notes)

| | Invariant | Where |
|---|---|---|
| I1 | invalid input ⇒ BLOCK | `test_I1_*` |
| I2 | unknown domain ⇒ REVIEW (BLOCK on any never-action) | `test_I2_*` |
| I3, I4 | legality or safety below floor ⇒ BLOCK | `test_I3_I4_*` |
| I5, I6 | low trust or confidence ⇒ REVIEW | `test_I5_*`, `test_I6_*` |
| I7 | policy-required review ⇒ REVIEW, cleared only by a human | `test_I7_*` |
| I8, I9 | RAOS and SESG review | **not implemented**: not defined in this repo |
| I10 | revoked ⇒ BLOCK | `test_I10_*`, lifecycle tests |
| I11 | BLOCK > REVIEW > ALLOW | `test_I11_*` |
| I12 | no self-approval | `test_I12_*` |
| I13 | strictest verdict wins | `test_I13_*` |
| I14 | no exception path gives ALLOW | `test_I14_*`, `test_faults.py` |
| I15 | every verdict carries version, hash, trace, reasons | `test_I15_*` |

Risk above the domain maximum is also BLOCK (`risk.max`).

## Tests

```
cd packages/haven-core
pip install -e ".[dev]"
pytest
python check_negative_controls.py
```

152 tests. `check_negative_controls.py` runs the suite against 34 mutants of
`core.py` and `store.py`, each with one property broken (most lenient decision wins, unknown
domain ignores never-lists, self-approval allowed, envelope loosens, content
swap allowed, approvals never expire, revocation ignored, raw NaN reaching the
gates, approvals surviving a restart, a failed save ignored, the store MAC
not checked, and so on). Every one must make a test fail. CI runs both in
`.github/workflows/haven-core.yml`.

## Regulatory references

`example_rules.py` maps every rule id to references such as
"EU AI Act Art. 14 (human oversight)". They are **placeholders**: not reviewed
by a lawyer and not legal claims. Every verdict carries `refs_status`, which
stays `"placeholder"` until someone qualified has reviewed the mapping. The EU
AI Act does not apply to military uses, so military domains need different
references.

## Known gaps

- **Used standalone, verdicts are returned, not persisted.** Inside
  `GovernedStack` (`haven_governor=`), every verdict and lifecycle step is
  written to the signed audit chain: see `docs/HAVEN_GATE.md`.
- **Persistence is opt-in.** Without `store=`, lifecycle state is in memory
  and a restart forgets it. Use `SqliteLifecycleStore` in production.
- **Restart policy is deliberately strict:** approvals lapse and executions in
  flight are revoked, so agents must resubmit under new proposal ids.
- **`revoke` has no authentication.** It is an operator API; put it behind
  operator access control.
- **Key management:** the identity key must come from a KMS or HSM. There is
  no key rotation yet.
- **Thresholds and example domains are placeholders**, not calibrated against
  real data. The example rule set covers logistics, finance, healthcare and a
  nuclear facility for testing only; no domain has been validated.
- **RAOS and SESG (I8, I9)** are not implemented.
- **Not independently reviewed.**
