"""govkit with approval vouchers, on the REAL engine (certified_governance_unified.py).

govkit adds no voucher logic: execute_governed_action passes approval_voucher to the
base engine, which does the verification, the v3 ceiling (capped at the risk block
threshold), "a policy BLOCK beats the voucher" and single use. These tests check
that the voucher really reaches the base engine, and what govkit does around a
vouchered decision (the risk commitment and the risk proof).

Same discovery as test_govkit_real_engine.py: GOVERNANCE_ENGINE_ROOT, or walk up
from this file to the repo root.
"""
import asyncio, inspect, logging, os, sqlite3, sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ["GOVERNANCE_ENGINE_ROOT"]) if os.environ.get("GOVERNANCE_ENGINE_ROOT") else next(
    (p for p in [HERE, *HERE.parents] if (p / "certified_governance_unified.py").exists()), None)
if ROOT is None:
    pytest.skip("governance-engine repo not found (set GOVERNANCE_ENGINE_ROOT)", allow_module_level=True)
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(HERE.parent))

import jwt  # noqa: E402
import certified_governance_unified as cgu  # noqa: E402
from govkit import security as S  # noqa: E402
from govkit import ledger as L  # noqa: E402

logging.disable(logging.WARNING)
S.warm_up()
INTENT = {"action": "query", "payload": {"text": "hello there"}}
# review 0.5, block 0.8; the configured voucher ceiling is 0.7, so the effective one is 0.7
CFG = {"cache_ttl_seconds": 0, "risk_review_threshold": 0.5, "risk_block_threshold": 0.8,
       "voucher_risk_ceiling": 0.7}


def run(c):
    return asyncio.run(c)


def make(tmp_path, name="e", **cfg):
    eng = L.ZKEnhancedGovernanceEngine({"db_path": str(tmp_path / f"{name}.db"),
                                        "signing_key_path": str(tmp_path / f"{name}.pem"), **CFG, **cfg})
    return eng, eng.security.generate_token("alice", "user")


def pin_risk(eng, value):
    real = eng.signals.risk_signal
    eng.signals.risk_signal = lambda *a, **k: {**real(*a, **k), "risk_signal": value}


def go(eng, tok, **kw):
    return run(eng.execute_governed_action(INTENT, tok, **kw))


def decision(resp):
    return (resp.get("result") or {}).get("decision")


def reasons(resp):
    return list((resp.get("result") or {}).get("policy_reasons") or [])


def reviewed_voucher(eng, tok, risk=0.6):
    """REVIEW at risk 0.6, a human approves, return the voucher."""
    pin_risk(eng, risk)
    r = go(eng, tok)
    assert decision(r) == "REVIEW"
    return eng.resolve_review(r["result"]["entry_id"], "bob", True)["approval_voucher"]


def jti(voucher):
    return jwt.decode(voucher, options={"verify_signature": False})["jti"]


def used(eng, voucher):
    return eng.storage.conn.execute("SELECT 1 FROM token_blacklist WHERE jti = ?", (jti(voucher),)).fetchone() is not None


def n_commitments(eng):
    return eng.storage.conn.execute("SELECT COUNT(*) FROM govkit_risk_commitments").fetchone()[0]


def n_allows(eng):
    return eng.storage.conn.execute("SELECT COUNT(*) FROM audit_log WHERE decision = 'ALLOW'").fetchone()[0]


def test_signature_matches_the_base_engine():
    base = inspect.signature(cgu.ZKEnhancedGovernanceEngine.execute_governed_action).parameters
    ours = inspect.signature(L.ZKEnhancedGovernanceEngine.execute_governed_action).parameters
    assert "approval_voucher" in ours and ours["approval_voucher"].default is None
    assert set(base) <= set(ours)
    for name, prm in base.items():
        assert ours[name].default == prm.default, name


def test_valid_voucher_under_the_ceiling_allows_and_is_consumed(tmp_path):
    eng, tok = make(tmp_path)
    v = reviewed_voucher(eng, tok, 0.6)          # 0.6 > review 0.5, <= ceiling 0.7
    assert not used(eng, v)
    r = go(eng, tok, approval_voucher=v)
    assert decision(r) == "ALLOW", r
    assert used(eng, v)                           # consumed in the ALLOW row's transaction
    # single use: the same voucher again is refused by the base engine (an error, not an
    # ALLOW), and nothing more is allowed or committed
    allows, commitments = n_allows(eng), n_commitments(eng)
    again = go(eng, tok, approval_voucher=v)
    assert decision(again) != "ALLOW" and again.get("status") == "error", again
    assert n_allows(eng) == allows and n_commitments(eng) == commitments
    assert eng.storage.verify_chain()["valid"]


def test_vouchered_allow_above_the_threshold_is_committed_but_not_proved(tmp_path):
    """The voucher forced ALLOW at risk 0.6 > 0.5. govkit commits the risk like any
    other decision, and refuses the false claim "risk <= 0.5": no attestation."""
    eng, tok = make(tmp_path)
    v = reviewed_voucher(eng, tok, 0.6)
    before = n_commitments(eng)
    r = go(eng, tok, approval_voucher=v, generate_proofs=True, proof_mode="sync")
    assert decision(r) == "ALLOW"
    assert n_commitments(eng) == before + 1 and r["risk_commitment"]
    assert r["attestations"]["generated"] == [] and r["attestations"]["errors"]
    assert eng.list_attestations(r["result"]["entry_id"]) == []
    head = eng.commitment_chain_head()
    assert eng.verify_commitment_chain(expected_head=head["head"], expected_records=head["records"])["valid"]


def test_vouchered_allow_at_or_below_the_threshold_gets_a_valid_proof(tmp_path):
    eng, tok = make(tmp_path)
    v = reviewed_voucher(eng, tok, 0.6)
    pin_risk(eng, 0.3)                            # the claim is true now, so a proof exists
    r = go(eng, tok, approval_voucher=v, generate_proofs=True, proof_mode="sync")
    assert decision(r) == "ALLOW" and r["attestations"]["errors"] == []
    att = r["attestations"]["generated"][0]
    assert eng.verify_attestation(att)["valid"]
    bundle = eng.export_attestation_bundle(att)
    out = S.verify_bundle(bundle, eng.crypto.verify, expected_entry_id=r["result"]["entry_id"],
                          expected_claim_type="risk_threshold", expected_threshold=0.5)
    assert out["valid"]


@pytest.mark.parametrize("ceiling,risk", [
    (0.7, 0.75),    # over the configured ceiling, under the block threshold
    (0.95, 0.85),   # ceiling configured above the block threshold: capped at 0.8
    (None, 0.85),   # no ceiling configured: the block threshold is the ceiling
])
def test_risk_over_the_ceiling_blocks_and_the_voucher_is_not_consumed(tmp_path, ceiling, risk):
    eng, tok = make(tmp_path, voucher_risk_ceiling=ceiling)
    v = reviewed_voucher(eng, tok, 0.6)
    pin_risk(eng, risk)
    allows = n_allows(eng)
    r = go(eng, tok, approval_voucher=v, generate_proofs=True, proof_mode="sync")
    assert decision(r) == "BLOCK", r
    assert not used(eng, v) and n_allows(eng) == allows
    assert r["attestations"]["generated"] == []   # and no risk proof for a blocked entry above the threshold
    # the voucher is still good for a retry once the risk is back under the ceiling
    pin_risk(eng, 0.6)
    ok = go(eng, tok, approval_voucher=v)
    assert decision(ok) == "ALLOW" and used(eng, v)


def test_a_policy_block_beats_the_voucher(tmp_path):
    eng, tok = make(tmp_path)
    v = reviewed_voucher(eng, tok, 0.6)
    eng.policy_engine.evaluate = lambda intent: {"decision_hint": "BLOCK", "reasons": ["new rule"]}
    r = go(eng, tok, approval_voucher=v)
    assert decision(r) == "BLOCK" and "voucher_overridden:policy_block" in reasons(r)
    assert not used(eng, v)


def _other_engine_voucher(tmp_path):
    other, otok = make(tmp_path, name="other")
    return reviewed_voucher(other, otok, 0.6)


def _voucher_for_another_intent(eng, tok):
    pin_risk(eng, 0.6)
    other = {"action": "query", "payload": {"text": "something else"}}
    r = run(eng.execute_governed_action(other, tok))
    assert decision(r) == "REVIEW"
    return eng.resolve_review(r["result"]["entry_id"], "bob", True)["approval_voucher"]


@pytest.mark.parametrize("kind", ["garbage", "other_engine_key", "other_intent", "expired", "tampered"])
def test_invalid_or_forged_voucher_fails_closed(tmp_path, kind):
    eng, tok = make(tmp_path)
    good = reviewed_voucher(eng, tok, 0.6)
    if kind == "garbage":
        bad = "not.a.voucher"
    elif kind == "other_engine_key":
        bad = _other_engine_voucher(tmp_path)
    elif kind == "other_intent":
        bad = _voucher_for_another_intent(eng, tok)
    elif kind == "expired":
        pin_risk(eng, 0.6)
        r = go(eng, tok)
        bad = eng.resolve_review(r["result"]["entry_id"], "bob", True, voucher_ttl_seconds=-30)["approval_voucher"]
    else:
        head, body, sig = good.split(".")
        bad = ".".join([head, body[:-2] + ("AA" if not body.endswith("AA") else "BB"), sig])
    commitments, allows = n_commitments(eng), n_allows(eng)
    r = go(eng, tok, approval_voucher=bad, generate_proofs=True, proof_mode="sync")
    assert decision(r) != "ALLOW", r
    assert n_allows(eng) == allows
    assert (r.get("attestations") or {}).get("generated", []) == []
    assert not used(eng, good)
    assert n_commitments(eng) == commitments    # nothing was decided, so nothing is committed
