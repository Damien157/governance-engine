# govkit v7: merged with the other environment's review (single copy for the PR)

Three fixes carried over from the other environment's ledger.py:

| # | Change | Tests |
|---|---|---|
| 1 | A cached (repeated) entry_id reuses its commitment only for the SAME quantised risk; otherwise `risk_commitment_error: entry already committed to a different risk`, and no risk proof is made on that call | r20 |
| 2 | A lost race is retried (up to 5 times, short backoff) with a fresh head: the unique link index firing, or "database is locked/busy". A duplicate entry_id is never retried. Note: as before, a failed write rolls back any transaction the caller had open on that connection | r21 (2) |
| 3 | `verify_chain(..., allow_newer=True)` (and `engine.verify_commitment_chain`): prefix mode. The anchored head must still sit at its position; records added since are allowed and reported as `records_after_anchor`. Default stays exact (`allow_newer=False`): "the chain ends at this anchor" | r22 (2) |

Decision on 3: exact by default (fail-closed, means exactly what it says); prefix mode is opt-in
for checks between anchors. The off-box verifier (`govkit/anchoring.py`) already uses prefix
semantics with a `max_unanchored_rows` limit, so live monitoring has no false alarms either way.

All 5 new tests fail on v6 and pass now. Totals: 187 unit/hardening/vectors/differential;
real engine 14; anchoring 9.

Correction to the comparison note: the key id is derived from the DER SubjectPublicKeyInfo
(PEM is parsed to DER first), not from PEM text, since v5.

---

# govkit v6: commitment-chain anchoring, signed-claim payload shapes, engine-rule pin

## Anchoring the commitment chain head (spec item 6)
- `govkit/anchoring.py`: `CommitmentChainAnchor` and `engine.commitment_anchor(sink, anchor_key)`.
  Reuses `governed_stack.audit_anchor` unchanged: the same signed checkpoint records, sinks
  (Rekor / git ref / S3 Object Lock), sequence validation, divergence check, Rekor receipt and
  fresh rollback checks. Only the snapshot is new (govkit's commitment table).
- chain_id `govkit_risk_commitments:<db file>`; shares a sink with audit-log anchors safely.
- Anchor key: P-256, must differ from the engine key (hard failure); should differ from the
  audit-log anchor key, because Rekor's rollback check is per key (`other_anchor_pems` refuses sharing).
- `tests/test_govkit_anchoring.py` (real engine + the repo's FakeRekor, 9 tests): tail deletion,
  full rewrite with the engine key, tampered anchor, unreadable sink, no anchors, shared sink,
  key separation, Rekor receipts + rollback. With the compare / Rekor checks disabled, the three
  attack tests fail, so they test something real.

## Signed-claim payloads (spec item 8)
- Exact shapes for `policy_redaction` and `review_approval` (`security.signed_payload_problem`),
  checked by both verifiers (`signed payload has the wrong shape`) and by the engine before it
  signs, so it never signs a payload no verifier accepts.
- PII rules are de-duplicated; `resolve_review(..., **kwargs)` now passes the engine's
  `voucher_ttl_seconds` through (it was silently dropped).
- Tests: r18/r19 (15), differential: 2000 payload variants agree. Vectors: +2 valid signed
  bundles and +2 signed shape violations (same TEST key).

## Engine-rule pin (spec item 7)
- Real-engine test runs the engine's own `_decide` at the boundaries; fails if its risk rule stops
  matching `engine_allows` (checked: flipping the rule makes it fail).

Totals: 182 unit/hardening/vectors/differential; real engine 14; anchoring 9.

---

# govkit: spec round (v5): format fixes, test vectors, second verifier

Unit + hardening + vectors + differential: 162 passed. Real engine: 13 passed (adds a
cross-check of the second verifier on real-engine bundles).

## Format fixes (found by writing the spec)
| # | Change | Tests |
|---|---|---|
| 1 | `created_at` is integer milliseconds in both signed records; floats refused even when signed | r14 |
| 2 | Key id = `sha256:` + 32 hex of SHA-256 over **DER** SubjectPublicKeyInfo (PEM formatting can't change it) | r15 |
| 3 | Thresholds must be exactly on the 1/100000 grid (0.123456 refused, not rounded) | r16 |
| 4 | Verifier type-checks `created_at`, `audit_ref`, `prev_record_hash` in the commitment (`malformed commitment fields`) | r17 |

All 8 r14-r17 tests fail on v4 and pass now.

## Test vectors
- `vectors/govkit_v3_vectors.json` (made by `tools/make_vectors.py`): group constants, a transcript
  challenge, quantisation/threshold cases, a seeded proof that regenerates byte for byte, 1 valid
  bundle and 10 invalid ones with the reference reason, and a **TEST-ONLY** published key.
- `security.TestVectorRng` + optional `rng=` on the provers: for vectors only, never production.
- `tests/test_vectors.py`: the reference reproduces every vector (15 tests).

## Second verifier
- `independent_verifier/govkit_verify_indep.py`: written from the spec, no shared code (own JSON
  encoder, Euler's criterion, plain pow, own transcript). Standard library only, ~1.9 s per bundle.
- `tests/test_differential.py`: both verifiers agree on every verdict and reason across vectors,
  honest bundles of all claim types, 3000 random JSON values and hundreds of fuzzed bundles.
- It found two spec gaps, both fixed: DEL (0x7F) is escaped by the encoder; and the reason for a
  malformed proof is now always `range proof does not verify` (both implementations).
- Limit: same author as the spec and reference. A verifier from someone who has only read the spec
  is still the stronger check.

## Still open
Rekor anchoring of the commitment chain head; specifying the two signed-claim payloads; a test that
runs the real `_decide` at boundaries; optional lower-bound proof; constant-time prover; external review.

---

# govkit: hardening round (test_hardening.py)

`tests/test_hardening.py` (your suite, unchanged): 41 of 75 failed on v3, all 75 pass now.
Full unit run: 134 passed. Real engine (`test_govkit_real_engine.py`): 12 passed, including a new
key-rotation test on the real persisted key.

| Area | Change |
|---|---|
| Key ids + keyrings | Every signed record carries `key_id` = `sha256:` + first 32 hex of SHA-256(public key PEM). Same key after a restart -> same id. `verify_bundle` takes one verify function or a keyring `{key_id: verify}`; unknown key ids are refused |
| Signature encoding | One spelling only: lowercase, even-length hex, no whitespace, length-capped. `bytes.fromhex` used to accept uppercase and spaces |
| Exact shapes | Bundle, envelopes, attestation body, commitment body, risk public inputs, proof and each bit proof must have exactly their known keys. Nothing unsigned (e.g. an `alg` field) or unchecked can ride along |
| Versions + schemes | `v` must be exactly the int 1 for both record types, even when correctly signed. Commitment scheme must match. Claim text in public inputs is checked |
| Resource limits | Proof list lengths are checked before any parsing (a million entries is refused at once). Thresholds are range-checked before multiplying (1e308, 10**400) |
| Startup | Engine refuses a bad `risk_review_threshold` (nan, inf, 1.0, bool, string, ...) before the base engine opens files |
| Key injection | `ZKEnhancedGovernanceEngine(config, crypto=...)` or `config["crypto"]`, passed through to the base engine's `crypto=` (never left in config) |
| Engine rule | `security.engine_allows(risk, t)` = `not (risk > t)`, written once and used by the ledger's consistency guard |
| Test stub | Accepts `crypto=` like the real engine; malformed risk (bool, string, nan, out of [0, 1]) is BLOCK, matching fail-closed |

Note: records written before this round have no `key_id` and won't verify as bundles. Nothing was deployed.

---

# govkit: real-engine round (scheme v3)

Run against the real `certified_governance_unified.py` (governance-engine main, fd5ca56):
`tests/test_govkit_real_engine.py`, 11 tests, all pass. 4 of them fail on the previous version.
Unit suite: 59 pass.

| # | Problem found on the real engine | Fix |
|---|---|---|
| A | Engine sends to REVIEW only when `risk > threshold`, so risk == 0.5 is ALLOWed, but the old claim "risk < 0.5" refused its proof | Claim is now **"risk <= threshold"** (scheme v3). Exact **ceil** quantisation: ceil(x) <= T iff x <= T. Thresholds now [0, 1) ("<= 1" is vacuous). Consistency guard rewritten for the engine's real rule `not (risk > t)`. v2 bundles are refused (none were deployed). Test stub now uses the engine's rule too |
| B | Engine caches ALLOWs and returns the same entry_id; govkit tried to recommit and surfaced a raw UNIQUE error | Existing commitment is reused (`risk_commitment_reused: true`); proofs and policy attestations are idempotent (same entry + threshold -> same attestation id) |
| C | `audit_ref` was always empty: the engine's result doesn't carry `entry_hash` | Read from the engine's `audit_log` by entry id; the signed commitment now names its audit row |
| D | In the repo, `from certified_governance import ...` resolves to the older v1.0 engine in hais/ | ledger imports `certified_governance_unified` first, falls back to `certified_governance` |

---

# govkit: second-review fixes

All 44 existing tests still pass; 13 new regression tests (r7–r12). 12 of the 13 fail
against the previous code; r12 pins documented behaviour.

| # | Problem | Fix | Tests |
|---|---------|-----|-------|
| 1 | (superseded by A: floor -> ceil) Decision compared the raw float, commitment used `round()`: risk 0.499996 was ALLOWed at 0.5 but its proof was refused | `security.quantize_risk()` = exact `floor(Fraction(risk) * scale)`; floor(x) < T holds exactly when x < T. Engine also refuses to commit (fails closed) if the integer would disagree with its own `risk < t` at any threshold it uses, so no proof can contradict a decision | r7 (4 tests, incl. a sweep around 0.1 / 0.29 / 0.5 / 0.7) |
| 2 | Deleting the newest commitment left `verify_chain()` valid | `head()` / `commitment_chain_head()` to anchor off-box; `verify_chain(expected_head=, expected_records=)`; result carries `truncation_checked` | r8 |
| 3 | `verify_chain()` raised on a corrupt row | Each row checked inside try; returns `valid: False` with the row's seq | r9 (4 cases) |
| 4 | Two writers could fork the chain | `BEGIN IMMEDIATE` around read-head + insert; unique index on `json_extract(body, '$.prev_record_hash')` (works on old tables, no migration); start-up refuses an already-forked table | r10 (2 tests) |
| 5 | `inf` raised OverflowError, not ClaimRefused | Covered by `quantize_risk` (finite check) | r11, r7 |
| – | A rejected review verifies as `valid` | Documented: valid = "engine said this"; read `payload["approved"]` | r12 |

## Still to do / residuals

- **Anchoring is not wired up.** `head()` gives the values; they still need to go to the Rekor anchoring and be passed back on verify. Until then, truncation is only caught when a caller supplies the anchor.
- **The consistency guard hard-codes the engine's rule `risk > threshold -> REVIEW`** (checked against `_decide` in certified_governance_unified.py). If that rule changes, `_check_consistent` must change with it.
- **Thresholds added to `zk_allowed_thresholds` after an entry was committed were not checked for that entry.** The only possible disagreement is risk exactly equal to such a threshold whose float sits just below its decimal value; the proof's statement is still true of the stored value.
- **The new index also rejects non-JSON writes to `body`.** That is a side benefit, but anything that writes that table by hand must write valid JSON.
- New commitments use floor, older ones used round. Old proofs stay sound because they are about the committed integer.
- Not done (optional): `key_id` in signed bodies for key rotation.
