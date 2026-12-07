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
                  # ruleset_version, ruleset_hash, lifecycle_state, audit_entry_id

stack.haven.approve("p-17", human_credential)      # clears a Haven REVIEW
stack.haven.begin_execution("p-17", agent_credential, HavenGate.content_for(intent))
stack.haven.checkpoint("p-17")                     # before every side effect
stack.haven.complete("p-17", agent_credential)
stack.haven.revoke("p-17", "incident")
```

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
- Early stack BLOCKs (invalid intent shape) return before the gate runs, so
  they carry no Haven row.
