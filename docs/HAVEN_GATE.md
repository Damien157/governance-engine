# Haven gate (haven-core inside GovernedStack)

`GovernedStack(..., haven_governor=gov)` runs a `haven_core.Governor` after the
stack's own decision. Without `haven_governor`, nothing changes.

```python
env = await stack.govern(intent, token, haven={
    "credential": agent_credential,   # from haven_core.IdentityAuthority.issue
    "domain": "finance",
    "proposal_id": "p-17",            # optional; generated as stack-<uuid> if absent
})
env["decision"]   # strictest of the stack's decision and Haven's verdict
env["haven"]      # proposal_id, decision, reasons, regulatory_refs, refs_status,
                  # ruleset_version, ruleset_hash, lifecycle_state, audit_entry_id,
                  # anchor_status

stack.haven.approve("p-17", human_credential)      # clears a Haven REVIEW
stack.haven.begin_execution("p-17", agent_credential, HavenGate.content_for(intent))
stack.haven.checkpoint("p-17")                     # before every side effect
stack.haven.complete("p-17", agent_credential)
stack.haven.revoke("p-17", "incident")
stack.haven.rotate_rules(new_ruleset)              # tighten-only; logged with old and new hash
```

## Upgrade notes

**Off-box anchor required (breaking).** Existing deployments without an
off-box anchor will halt with `anchor:required` after this merge; set
`gov.allow_unanchored_haven = True` deliberately to opt out. To keep the full
guarantees, configure `gov.offbox_anchor` with a `publisher` (see below): the
gate needs it to anchor every revoke. An anchor configured with only a sink
and a verifier can check the log but cannot anchor a revoke, so a revoke on it
halts the governor (`anchor:revoke_unanchorable`).

## Guarantees

- **Tighten-only.** Final decision = strictest(stack, Haven). Haven cannot
  turn a stack BLOCK or REVIEW into ALLOW.
- **Signed record of every verdict.** One audit row per call, `result =
  "haven_gate"`, linked to the stack's entry (`haven_for`), carrying the
  rule-set version and hash, Haven's reasons and references, the stack and
  final decisions, the lifecycle state and a SHA-256 of the content (not the
  content itself). Lifecycle steps are rows with `result = "haven_lifecycle"`.
  Both sit in the same hash chain, so `verify_chain()` covers them.
- **Fail closed.**
  - Missing or bad Haven inputs: Haven BLOCK (`haven:input.invalid` or
    `haven:identity.invalid`).
  - Any exception in the gate: BLOCK, `haven_gate_error`.
  - Verdict row cannot be written: BLOCK, `haven_audit_write_failed`, and the
    proposal is revoked.
  - An approval or execution start that cannot be logged does not stand: the
    proposal is revoked and the call returns `ok: False`.
- **Stack not ALLOW means not executable.** If the stack's own decision is not
  ALLOW, the Haven proposal is revoked at once, so Haven's lifecycle cannot be
  used to run an action the stack refused. A stack REVIEW is resolved through
  the stack's own voucher flow, then re-governed under a new proposal id.

## Start-up replay (rollback and lost revokes)

Every Haven row carries the lifecycle store's `store_id` and
`store_generation`. When the gate is attached to a stack it:

1. runs `verify_chain()`; if the chain does not verify, the governor is
   halted (`gov.healthy` False, `gov.halt_reason == "audit_chain_invalid"`);
2. passes every Haven row to `Governor.replay_chain()`: ids the chain shows
   revoked or executed stay revoked whatever the store says, ids the store has
   lost become revoked tombstones, and a durable store whose generation is
   behind the chain (`store_rolled_back`) or which is not the store the chain
   last used (`store_replaced`) halts the governor. Any error halts.

Use one lifecycle store per audit chain. This relies on the audit DB itself
not being rolled back. The local signed head anchor (`verify_chain`) catches
that on the box when the local anchor is intact; when an off-box anchor is
configured, the gate also checks it before replaying (next section).

## Off-box anchor (required, checked, and written on every revoke)

An off-box anchor is **required**. A governor with no `offbox_anchor`
configured is halted when the gate attaches (`halt_reason` `anchor:required`,
every verdict BLOCK). Without one, an audit DB rolled back together with its
local anchor and the lifecycle store passes the start-up checks, and a
proposal revoked after the snapshot comes back approved. This is a behaviour
change: deployments that built a gate without an anchor must now configure one
or opt out (below).

Configure it on the governor before building the stack (so `stack.py` is
unchanged):

```python
gov = haven_core.Governor(rules, identities, assessor)
gov.offbox_anchor = OffboxAnchorCheck(
    sink=sink,                       # or publisher=anchor_publisher
    anchor_verifier=AnchorPublicKey(anchor_public_pem),
    chain_id="c1",
    rekor=RekorCheck(rekor_public_pem=pinned, reference_source=RekorClient()),  # optional
    state=AnchorStateStore(state_path),                                        # optional
    on_unreachable="halt",           # default; "continue" keeps going
)
stack = GovernedStack(config=..., haven_governor=gov)
```

After `verify_chain()` and before the replay, the gate calls main's
`verify_with_sink` (anchor signatures and linkage, every anchored head at its
row position, truncation, the #35 local anchor; with `rekor`, every receipt
and a fresh query to Rekor for the newest entry signed by the anchor key;
with `state`, the verifier-side high-water mark). The gate adds no crypto.
Rows written after the newest anchor are normal and are not a failure.

The governor is halted (reason starts with `anchor:`, every verdict BLOCK) if:

- an anchored head is past the end of the local chain or not at its position
  (rollback or fork), or the fresh Rekor reference is newer than, or differs
  from, the local receipts;
- an anchor signature or Rekor receipt fails verification;
- the high-water mark went backwards, or is missing or corrupt;
- the sink or the Rekor reference cannot be read, unless
  `on_unreachable="continue"`. Only a store that did not answer
  (`audit_anchor.AnchorUnavailable`: timeout, no connection) or an unavailable
  Rekor reference counts as unreachable. A sink that answered with something
  unusable (a corrupt or malformed line, a refused request, any other error)
  halts even with `"continue"`;
- the configuration is not an `OffboxAnchorCheck`, names a Rekor reference or
  high-water mark without a sink and anchor key, or the check raises.

`stack.haven.offbox_anchor_status["status"]` is:

| status | meaning |
|---|---|
| `unanchored_opt_in` | no off-box anchor configured and the operator opted out (below): local checks only |
| `anchored` | the local chain agrees with the newest off-box anchor |
| `anchor_unreachable` | sink unavailable (`AnchorUnavailable`) or Rekor reference unavailable, and `on_unreachable="continue"` |
| `halt` | the governor was halted (including `anchor:required`: no anchor configured, no opt-out) |

### The anchor is checked, not just configured

The log head is verified against the latest anchor (main's `verify_with_sink`):

- at start-up, before the replay;
- again before every `approve` and every `begin_execution`, because an
  approval depends on the log's history (a rolled-back log would hide a
  revoke). A mismatch halts the governor and the step returns `ok=False` with
  the `anchor:...` reason; nothing is approved or started.
- at start-up, a revoke the newest anchor does not cover is anchored first
  (next section).

### Every revoke is anchored

After a revoke has been logged, the gate publishes an anchor of the new head
through the configured `publisher` and verifies that the newest anchor covers
the revoke row. So a rollback to just before a revoke, even to a state that
was anchored earlier, ends in `truncated_past_anchor` and a halt.

If the anchor cannot be written and verified (`anchor:revoke_unanchored:...`),
there is no publisher (`anchor:revoke_unanchorable`), or the revoke row could
not be logged (`anchor:revoke_unlogged`), the governor is halted (every
verdict BLOCK) and `revoke` returns `ok=False` with `revoked_unanchored: true`.
The proposal stays revoked, because a revoke only ever tightens. This covers
`stack.haven.revoke`, `gov.revoke` and `Governor.revoke(gov, ...)`. It does not
cover the internal revokes the gate makes itself when a proposal was never
approved (the stack did not ALLOW, or Haven asked for review and the verdict
row could not be written): the verdict row carries the decision. A quiet revoke
of an already approved proposal halts the governor instead (below).
The opt-out skips anchoring.

A revoke can be in the chain without an anchor when the publish failed. A
restart with a working sink must not turn that into a healthy start, because
the log could then be rolled back to before the revoke. So when the gate
attaches, if any successful `haven_lifecycle` revoke row comes after the newest
anchor's `row_count`, it publishes a fresh anchor and verifies that it covers
the head. If that fails (no publisher, sink down, anchor does not cover the
head) the governor halts with `anchor:unanchored_revoke` (the underlying reason
is kept in `offbox_anchor_status["cause"]`). Failed revoke attempts (`ok=False`)
do not count.

A `begin_execution` or `approve` whose audit row cannot be written is undone
(the proposal is revoked and the call returns `ok=False`). That revoke has no
row and no anchor, so the governor is halted too (reason
`haven_audit_write_failed:approve` or `haven_audit_write_failed:begin_execution`);
the same applies to a verdict row that cannot be written for a proposal that
was already APPROVED (`haven_audit_write_failed`) or a gate error after
approval (`haven_gate_error`). Only proposals that were never approved (the stack
did not ALLOW, or Haven asked for review) are revoked quietly without halting.

### Deliberate opt-out

For a deployment that really has nowhere to anchor (a test rig, a single-box
trial), set the opt-out on the governor instance before building the stack:

```python
gov.allow_unanchored_haven = True     # exactly True
```

- The value must be exactly `True`. `1`, `"yes"`, `"True"` and other truthy
  values do not count.
- The gate reads it from the instance's own `__dict__` only. A class attribute
  (`Governor.allow_unanchored_haven = True`) or a value inherited from a
  subclass does not count.
- It is read once, when the gate attaches. Setting it afterwards cannot lift a
  halt.
- It only covers "no anchor configured". A configured anchor that fails still
  halts, opt-out or not.
- With the opt-out the gate runs with local checks only. Its status is
  `unanchored_opt_in`. Every signed Haven row (`haven_gate`, `haven_lifecycle`,
  `haven_rules`) then carries `"unanchored_opt_in": true`, `haven_gate` rows and
  `env["haven"]` also carry `anchor_status`, so an auditor (haven-uev
  included) can see from the chain alone that the deployment was unanchored.
  Anchored deployments write no such field.

The high-water mark only helps if the agent cannot write it (keep it on the
verifier's host). Without a fresh Rekor reference, a rollback of the DB, its
local anchor and a file or git anchor store together is only caught by the
high-water mark.

## Direct governor mutations

Once a governor is attached to a stack, calling its mutating methods on the
governor object itself no longer skips the audit log:

- `approve`, `begin_execution`, `complete`, `revoke` and `rotate_rules` are
  routed through the gate's logged step, exactly like `stack.haven.<step>`.
  They return the governor's `StepResult` (`ok`, `state`, `reason`).
- `evaluate`, `replay_chain`, `replay_rule_manifests` and
  `mark_rules_anchored` halt the governor
  (`direct_governor_mutation:<name>`) and change nothing. Use
  `stack.govern(..., haven=...)` to evaluate.

Unbound calls are guarded too. Calling the class method on an attached
governor (`Governor.revoke(gov, ...)`, `type(gov).approve(gov, ...)`) takes the
same path as `gov.revoke(...)`: routed methods are logged through the gate,
refused methods halt the governor. Attaching a gate marks the governor with
its gate and wraps the `Governor` class methods; a governor that was never
attached is unchanged (the wrapper calls the original). If the per-instance
guard has been removed (`del gov.__dict__["revoke"]`), an unbound call is
refused and halts the governor (`direct_governor_mutation_unbound:<name>`).

The guard is not a seal against code in the same process: it can still write
private attributes, remove the gate marker `_haven_gate_owner`, or restore the
original class methods. See the known gaps.

## Rule manifests (rule-set history)

Every rule change is logged as a `result = "haven_rules"` row carrying a
**rule manifest**:

| field | meaning |
|---|---|
| `version` | integer, strictly increasing (gaps allowed) |
| `hash` | sha256 of `snapshot`; equal to the `RuleSet` hash |
| `snapshot` | the exact canonical rules JSON the hash is computed from |
| `prev_hash` | the previous manifest's hash; `null` only for genesis |
| Rekor proof | optional: a later `haven_rules` `proof` row with a Rekor receipt over `hash` |

The first start on a chain logs the genesis manifest. `stack.haven.rotate_rules`
logs the next one (a rotation whose manifest cannot be logged halts the
governor). At every start the gate checks, from the verified chain:

- each manifest parses and its snapshot hashes to its hash;
- the first has no `prev_hash` and every later one links to the one before;
- versions strictly increase;
- each rule set is at least as strict as the one before;
- every Rekor proof verifies offline (see below);
- the `RuleSet` passed to `Governor(...)` is the last one, or at least as strict
  as it everywhere (same comparison as `rotate_rules`), in which case it is
  logged as a `restart_rotation` manifest.

Anything else (looser rules, a broken link, a version that does not go up, a
hash mismatch, a malformed row, a bad or unverifiable proof) halts the
governor: `gov.halt_reason` starts with `rules:` and every verdict is BLOCK.

**Rekor.** `stack.haven.anchor_rule_manifest(anchor_signing_key, RekorClient())`
sends a digest-only `hashedrekord` over the manifest hash (main's
`build_hashedrekord`), verifies the receipt offline and logs it.
`Governor(..., rule_proof_verifier=rekor_rule_proof_verifier(anchor_public_pem))`
checks receipts with main's `verify_receipt` (entry digest, anchor key and
signature, Merkle inclusion, signed checkpoint, SET) against the pinned
`config/rekor/rekor.sigstore.dev.pub`. A proof present in the chain with no
verifier configured halts. **A manifest without a proof is allowed** and is
reported as unanchored (`gov.rules_anchored` False). A proof for an older
manifest does not anchor the current one. The start-up check is offline: it
does not query Rekor for newer entries.

A snapshot written by older code with a shorter high-stakes keyword list is
accepted and rebuilt with the current list (which can only make the
comparison stricter); a snapshot with keywords this code does not screen, or
another matching scheme, halts.

## Anchoring

Haven rows are ordinary rows in the stack's hash chain, so `AnchorPublisher`
and `verify_with_sink` cover them with no extra configuration.
`tests/test_haven_gate_anchor.py` checks that, after an anchor is published,
editing a Haven row, deleting Haven rows, or re-running the same traffic
without Haven and re-signing with the local audit key all fail verification.

## Known gaps

- Haven lifecycle state is in memory unless the governor is built with
  `store=SqliteLifecycleStore(path, key)` (see `packages/haven-core/README.md`).
- `stack.haven.revoke` is an operator call; put it behind operator access control.
- A standalone `Governor` (no stack) keeps its rule history in memory only, so
  it cannot detect a restart with a looser `RuleSet`; inside the stack it can.
- A standalone `Governor` (no stack) cannot detect a whole-file rollback of
  its SQLite store; see `packages/haven-core/README.md`.
- Direct `stack.haven.governor.*` lifecycle calls, unbound
  `Governor.<method>(gov, ...)` calls and rule rotations are routed through
  the gate (or refused). What is left is code in the same process: it can
  write private attributes, delete the `_haven_gate_owner` marker or put the
  original methods back on the `Governor` class, and so bypass the guard.
  The guard stops mistakes and casual bypasses, not hostile in-process code.
- The anchor is only as good as where it lives: an attacker who can write the
  sink or hold the anchor key can anchor a rewritten log. Keep the sink and
  the anchor key off the agent's box (main's anchoring notes apply).
- A revoke whose anchor write fails halts the governor and stays revoked. At
  the next start the gate anchors it before it grants anything (and halts with
  `anchor:unanchored_revoke` if it cannot), so a rollback past it is caught
  once the sink works again. Until that restart the revoke is unanchored.
- Internal revokes of never-approved proposals (above) are not anchored.
- `begin_execution` and `complete` rows are not anchored, so a rollback to the
  last anchor can make a used proposal id usable again (the lifecycle store's
  own state and the audit chain after the anchor are lost together). Only
  revokes are anchored.
- Each `approve` and `begin_execution` verifies the whole chain against the
  anchor, so its cost grows with the log (about 30 ms at 316 rows and 137 ms at
  1,531 rows in review measurements).
- With `on_unreachable="continue"` the Rekor "reference unavailable" case is
  still matched by name (any exception type); only the sink side was
  tightened to `AnchorUnavailable`.
- A deployment that sets `gov.allow_unanchored_haven = True` runs on the local
  checks only (status `unanchored_opt_in`): a rollback of the audit DB
  together with its local anchor is not caught at start-up. The opt-out is
  visible in every verdict row, but nothing stops an operator choosing it.
- Early stack BLOCKs (invalid intent shape) return before the gate runs, so
  they carry no Haven row.
