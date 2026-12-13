"""Fail-closed decision normalisation on the remaining decision-carrying models.

BioPolicyResult is covered in test_bio_decision_norm.py. This file covers
BioGovernResult, DecisionEnvelope (pydantic) and DraftPayload: a decision spelled
"block", " BLOCK " or "Block" is BLOCK, and anything unknown (including a
mis-spelt "review" or "allow") is BLOCK, keeping any hard-block error_code.
"""

from __future__ import annotations

import dataclasses

import pytest

from governed_stack.bio_semantic_judge import BioGovernResult
from governed_stack.contracts import DecisionEnvelope, normalize_envelope
from governed_stack.decision_norm import UNKNOWN_DECISION_ERROR, UNKNOWN_DECISION_REASON
from governed_stack.sealed_mail import DraftPayload

# Spellings of BLOCK that stay BLOCK silently, and values that are unknown.
BLOCK_SPELLINGS = ["block", " BLOCK ", "Block"]
UNKNOWN = ["review", "allow", "MAYBE", "", None]
EXACT = ["ALLOW", "ALLOW_CANDIDATE", "REVIEW", "BLOCK"]
HARD = "GOV_BIO_DUAL_USE"


def _bgr(decision, *, code=None, reasons=None):
    return BioGovernResult(
        decision=decision,
        bio_reasons=list(reasons if reasons is not None else ["r"]),
        error_code=code,
        voucher_honored=False,
        review_enqueued=False,
        env={},
        judgement=None,  # type: ignore[arg-type]
        judgement_entry_id=None,
    )


def _payload(**kw):
    base = dict(
        to=("a@b.com",), subject="s", body="b", cc=(), entry_id="e1", content_sha256="x"
    )
    base.update(kw)
    return DraftPayload(**base)


# --------------------------------------------------------------------------- #
# BioGovernResult
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("v", BLOCK_SPELLINGS)
def test_bio_govern_result_block_spelling_is_silent_block(v):
    r = _bgr(v)
    assert r.decision == "BLOCK"
    assert r.bio_reasons == ["r"] and r.error_code is None


@pytest.mark.parametrize("v", UNKNOWN)
def test_bio_govern_result_unknown_is_block_with_reason_and_code(v):
    r = _bgr(v)
    assert r.decision == "BLOCK"
    assert r.bio_reasons == ["r", UNKNOWN_DECISION_REASON]
    assert r.error_code == UNKNOWN_DECISION_ERROR


@pytest.mark.parametrize("v", BLOCK_SPELLINGS + UNKNOWN)
def test_bio_govern_result_keeps_hard_block_code(v):
    r = _bgr(v, code=HARD)
    assert r.decision == "BLOCK" and r.error_code == HARD


def test_bio_govern_result_does_not_alias_callers_reasons():
    reasons = ["r"]
    _bgr("MAYBE", reasons=reasons)
    assert reasons == ["r"]


@pytest.mark.parametrize("v", ["ALLOW", "REVIEW", "BLOCK"])
def test_bio_govern_result_canonical_values_untouched(v):
    r = _bgr(v, code="GOV_X")
    assert (r.decision, r.bio_reasons, r.error_code) == (v, ["r"], "GOV_X")


# --------------------------------------------------------------------------- #
# DecisionEnvelope
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("v", BLOCK_SPELLINGS)
def test_envelope_block_spelling_is_silent_block(v):
    e = DecisionEnvelope(decision=v, reasons=["x"])
    assert e.decision == "BLOCK"
    assert e.reasons == ["x"] and e.error_code is None


@pytest.mark.parametrize("v", UNKNOWN)
def test_envelope_unknown_is_block_with_reason_and_code(v):
    e = DecisionEnvelope(decision=v, reasons=["x"])
    assert e.decision == "BLOCK"
    assert e.reasons == ["x", UNKNOWN_DECISION_REASON]
    assert e.error_code == UNKNOWN_DECISION_ERROR


def test_envelope_unknown_with_no_reasons_field_still_records_reason():
    e = DecisionEnvelope.model_validate({"decision": "MAYBE"})
    assert e.decision == "BLOCK" and e.reasons == [UNKNOWN_DECISION_REASON]


@pytest.mark.parametrize("v", BLOCK_SPELLINGS + UNKNOWN)
def test_envelope_keeps_hard_block_code(v):
    e = DecisionEnvelope(decision=v, reasons=["x"], error_code="GOV_POLICY_BLOCK")
    assert e.decision == "BLOCK" and e.error_code == "GOV_POLICY_BLOCK"


@pytest.mark.parametrize("v", EXACT)
def test_envelope_canonical_values_untouched(v):
    e = DecisionEnvelope(decision=v, reasons=["x"], error_code=None, extra_key=1)
    assert e.decision == v and e.reasons == ["x"] and e.error_code is None
    assert e.model_extra == {"extra_key": 1}


def test_envelope_does_not_alias_callers_reason_list():
    reasons = ["x"]
    DecisionEnvelope(decision="MAYBE", reasons=reasons)
    assert reasons == ["x"]


@pytest.mark.parametrize("v", UNKNOWN)
def test_normalize_envelope_unknown_is_block(v):
    out = normalize_envelope({"decision": v, "reasons": ["x"]})
    assert out["decision"] == "BLOCK"
    assert UNKNOWN_DECISION_REASON in out["reasons"]
    assert out["error_code"] == UNKNOWN_DECISION_ERROR


@pytest.mark.parametrize("v", BLOCK_SPELLINGS + UNKNOWN)
def test_normalize_envelope_is_block_even_when_the_envelope_is_invalid(v):
    # A malformed sibling field makes model validation fail; the raw decision
    # must still not leak through un-normalised.
    out = normalize_envelope({"decision": v, "reasons": "not-a-list"})
    assert out["decision"] == "BLOCK"


# --------------------------------------------------------------------------- #
# DraftPayload
# --------------------------------------------------------------------------- #


def test_draft_payload_default_stays_allow():
    p = _payload()
    assert p.decision == "ALLOW" and p.kind == "draft"
    assert p.as_dict()["decision"] == "ALLOW"


@pytest.mark.parametrize("v", BLOCK_SPELLINGS + UNKNOWN)
def test_draft_payload_malformed_decision_is_block(v):
    p = _payload(decision=v)
    assert p.decision == "BLOCK"
    assert p.as_dict()["decision"] == "BLOCK"


@pytest.mark.parametrize("v", ["REVIEW", "BLOCK"])
def test_draft_payload_exact_denials_kept(v):
    assert _payload(decision=v).decision == v


def test_draft_payload_replace_renormalises():
    p = dataclasses.replace(_payload(), decision="allow")
    assert p.decision == "BLOCK"


@pytest.mark.parametrize("v", BLOCK_SPELLINGS + UNKNOWN)
def test_draft_payload_mutated_decision_is_block_in_as_dict(v):
    p = _payload()
    object.__setattr__(p, "decision", v)  # frozen: only reachable this way
    assert p.as_dict()["decision"] == "BLOCK"
