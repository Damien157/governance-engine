"""Fail-closed decision normalisation (decision_norm) and its call sites.

A decision spelled "block", " BLOCK " or "Block" must never read as "not
blocked", and an unknown value must come out as BLOCK, keeping any hard-block
error_code already on the result.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from governed_stack.bio_policy import (
    BioPolicyResult,
    apply_bio_voucher_honor,
    tighten_decision,
)
from governed_stack.bio_semantic import (
    SemanticResult,
    apply_semantic_tighten,
    score_bio_text,
)
from governed_stack.decision_norm import (
    CANONICAL_DECISIONS,
    UNKNOWN_DECISION_ERROR,
    UNKNOWN_DECISION_REASON,
    canonical_decision,
    denial,
    is_allow,
    is_allow_candidate,
    is_block,
    is_review,
    normalize_decision,
    tighten,
)

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "tools" / "find_exact_decision_compares.py"

# Spellings of BLOCK that must still be BLOCK, and values that are unknown.
BLOCK_SPELLINGS = ["block", " BLOCK ", "Block", "\tbLoCk\n"]
UNKNOWN = ["allow", "MAYBE", "", "   ", None, 0, b"BLOCK", ["BLOCK"], " ALLOW", "allow_candidate"]
EVERY_BAD = BLOCK_SPELLINGS + UNKNOWN

REVIEW_ESCALATING = SemanticResult(
    label="uncertain", p_harmful=0.3, confidence=0.5, error="judge_unavailable"
)


def _passing_semantic() -> SemanticResult:
    return score_bio_text(purpose="How does CRISPR work as a concept?")


def _hard(decision: object) -> BioPolicyResult:
    return BioPolicyResult(
        decision=decision,  # type: ignore[arg-type]
        reasons=["bio_policy:hard"],
        error_code="GOV_BIO_DUAL_USE",
        domain="pathogen",
        intervention_class="gain_of_function",
    )


# --------------------------------------------------------------------------- #
# normalize_decision and helpers
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("d", sorted(CANONICAL_DECISIONS))
def test_canonical_values_pass_through(d):
    assert normalize_decision(d) == (d, True)


@pytest.mark.parametrize("v", BLOCK_SPELLINGS)
def test_block_spellings_are_block_and_ok(v):
    assert normalize_decision(v) == ("BLOCK", True)
    assert is_block(v)


def test_exact_review_is_review():
    assert normalize_decision("REVIEW") == ("REVIEW", True)
    assert is_review("REVIEW") and not is_block("REVIEW")


@pytest.mark.parametrize("v", ["review", " review", "Review ", "REVIEW ", "\tREVIEW\n"])
def test_misspelt_review_is_block(v):
    # REVIEW is looser than BLOCK, so only the exact spelling is honoured.
    assert normalize_decision(v) == ("BLOCK", False)
    assert is_block(v) and not is_review(v)
    assert canonical_decision(v) == "BLOCK"
    assert tighten(v) == "BLOCK"
    assert denial(v) == "BLOCK"


@pytest.mark.parametrize("v", UNKNOWN)
def test_unknown_values_are_block_not_ok(v):
    assert normalize_decision(v) == ("BLOCK", False)
    assert is_block(v)
    assert not is_allow(v) and not is_review(v) and not is_allow_candidate(v)


def test_misspelt_loosening_value_is_not_trusted():
    # Only a tightening spelling error (BLOCK) is forgiven.
    # "allow" is not ALLOW; "review" is not REVIEW.
    assert normalize_decision("allow") == ("BLOCK", False)
    assert normalize_decision("ALLOW ") == ("BLOCK", False)
    assert normalize_decision("Allow_Candidate") == ("BLOCK", False)
    assert normalize_decision("review") == ("BLOCK", False)
    assert normalize_decision("REVIEW ") == ("BLOCK", False)
    assert is_allow("ALLOW") and is_allow_candidate("ALLOW_CANDIDATE")
    assert is_review("REVIEW") and not is_review("review")


def test_tighten_strictest_wins_and_unknown_is_block():
    assert tighten("ALLOW", "REVIEW") == "REVIEW"
    assert tighten("REVIEW", "ALLOW_CANDIDATE") == "REVIEW"
    assert tighten("ALLOW", "block") == "BLOCK"
    assert tighten("ALLOW", "MAYBE") == "BLOCK"
    assert tighten("ALLOW", None) == "BLOCK"
    assert tighten("ALLOW") == "ALLOW"
    assert tighten() == "BLOCK"


def test_denial_only_ever_returns_block_or_review():
    assert denial("REVIEW") == "REVIEW"
    for v in ["ALLOW", "block", "BLOCK", "ALLOW_CANDIDATE",
              "review", " review", "Review", "REVIEW ", *UNKNOWN]:
        assert denial(v) == "BLOCK"
    assert canonical_decision("Block") == "BLOCK"


# The pre-normaliser idiom used at the denial call sites on main (mail.py,
# mail_bio.py, sealed_mail.py x3, sidecar.py). denial() must never be looser.
def _main_denial_idiom(value):
    return value if value in ("BLOCK", "REVIEW") else "BLOCK"


_SPELLINGS = (
    "REVIEW", "review", " review", "Review", "REVIEW ", "\tREVIEW\n",
    "BLOCK", "block", " BLOCK ", "Block",
    "ALLOW", "allow", " ALLOW", "ALLOW_CANDIDATE", "allow_candidate",
    "MAYBE", "", "   ", None, 0, b"BLOCK", ["BLOCK"],
)


def test_denial_is_never_looser_than_the_main_idiom():
    """For every spelling, denial() is at least as strict as the idiom it replaced."""
    severity = {"ALLOW": 0, "ALLOW_CANDIDATE": 1, "REVIEW": 2, "BLOCK": 3}
    for v in _SPELLINGS:
        old = _main_denial_idiom(v)
        new = denial(v)
        assert new in ("BLOCK", "REVIEW")
        assert severity[new] >= severity.get(old, 0), (v, old, new)
        # And it is in fact identical to the idiom: REVIEW only when exact.
        assert new == old, (v, old, new)


def test_constants_follow_existing_naming():
    assert UNKNOWN_DECISION_ERROR.startswith("GOV_")
    assert UNKNOWN_DECISION_REASON.startswith("decision:")


# --------------------------------------------------------------------------- #
# BioPolicyResult construction
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("v", BLOCK_SPELLINGS)
def test_result_block_spelling_is_normalised_silently(v):
    r = BioPolicyResult(decision=v, reasons=["x"])  # type: ignore[arg-type]
    assert r.decision == "BLOCK"
    assert r.reasons == ["x"] and r.error_code is None


@pytest.mark.parametrize("v", UNKNOWN)
def test_result_unknown_becomes_block_with_reason_and_code(v):
    r = BioPolicyResult(decision=v, reasons=["x"])  # type: ignore[arg-type]
    assert r.decision == "BLOCK"
    assert r.reasons == ["x", UNKNOWN_DECISION_REASON]
    assert r.error_code == UNKNOWN_DECISION_ERROR


@pytest.mark.parametrize("v", UNKNOWN)
def test_result_unknown_keeps_hard_block_code(v):
    r = _hard(v)
    assert r.decision == "BLOCK"
    assert r.error_code == "GOV_BIO_DUAL_USE"
    assert UNKNOWN_DECISION_REASON in r.reasons


def test_result_does_not_alias_callers_reason_list():
    reasons = ["x"]
    BioPolicyResult(decision="MAYBE", reasons=reasons)
    assert reasons == ["x"]


# --------------------------------------------------------------------------- #
# apply_semantic_tighten
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("v", EVERY_BAD)
def test_semantic_tighten_never_loosens_a_misspelt_block(v):
    still = apply_semantic_tighten(_hard(v), _passing_semantic())
    assert still.decision == "BLOCK"
    assert still.error_code == "GOV_BIO_DUAL_USE"


@pytest.mark.parametrize("v", EVERY_BAD)
def test_semantic_tighten_on_mutated_result(v):
    # BioPolicyResult is mutable; a value set after construction is also safe.
    pol = _hard("BLOCK")
    pol.decision = v  # type: ignore[assignment]
    for sem in (_passing_semantic(), REVIEW_ESCALATING):
        out = apply_semantic_tighten(pol, sem)
        assert out.decision == "BLOCK"
        assert out.error_code == "GOV_BIO_DUAL_USE"


@pytest.mark.parametrize("v", UNKNOWN)
def test_semantic_review_on_unknown_is_block_not_review_noted(v):
    pol = BioPolicyResult(decision=v, reasons=[])  # type: ignore[arg-type]
    out = apply_semantic_tighten(pol, REVIEW_ESCALATING)
    assert out.decision == "BLOCK"
    assert "bio_semantic:review_noted" not in out.reasons


def test_semantic_review_escalates_a_stray_allow():
    # "ALLOW" is a stack decision, not a bio-policy one. It must not ride through
    # as ALLOW with only a "review_noted" reason.
    out = apply_semantic_tighten(BioPolicyResult(decision="ALLOW"), REVIEW_ESCALATING)
    assert out.decision == "REVIEW"
    assert "bio_semantic:tighten_review" in out.reasons


def test_semantic_review_keeps_existing_review_and_candidate_escalates():
    rev = apply_semantic_tighten(BioPolicyResult(decision="REVIEW"), REVIEW_ESCALATING)
    assert rev.decision == "REVIEW" and "bio_semantic:review_noted" in rev.reasons
    cand = apply_semantic_tighten(BioPolicyResult(decision="ALLOW_CANDIDATE"), REVIEW_ESCALATING)
    assert cand.decision == "REVIEW"
    ok = apply_semantic_tighten(BioPolicyResult(decision="ALLOW_CANDIDATE"), _passing_semantic())
    assert ok.decision == "ALLOW_CANDIDATE"


# --------------------------------------------------------------------------- #
# tighten_decision
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("v", EVERY_BAD)
def test_tighten_decision_misspelt_policy_block(v):
    pol = _hard("BLOCK")
    pol.decision = v  # type: ignore[assignment]
    d, _, code = tighten_decision("ALLOW", pol)
    assert d == "BLOCK" and code == "GOV_BIO_DUAL_USE"
    d, _, code = tighten_decision("ALLOW", _hard(v))
    assert d == "BLOCK" and code == "GOV_BIO_DUAL_USE"


@pytest.mark.parametrize("v", EVERY_BAD)
def test_tighten_decision_bad_stack_decision_is_block(v):
    for pd in ("ALLOW_CANDIDATE", "REVIEW"):
        d, _, _ = tighten_decision(v, BioPolicyResult(decision=pd))  # type: ignore[arg-type]
        assert d == "BLOCK", (v, pd)


def test_tighten_decision_regular_matrix_unchanged():
    cand, rev, blk = (BioPolicyResult(decision=d) for d in ("ALLOW_CANDIDATE", "REVIEW", "BLOCK"))
    assert tighten_decision("ALLOW", cand)[0] == "ALLOW"
    assert tighten_decision("REVIEW", cand)[0] == "REVIEW"
    assert tighten_decision("BLOCK", cand)[0] == "BLOCK"
    assert tighten_decision("ALLOW", rev)[0] == "REVIEW"
    assert tighten_decision("BLOCK", rev)[0] == "BLOCK"
    assert tighten_decision("ALLOW", blk)[0] == "BLOCK"


# --------------------------------------------------------------------------- #
# apply_bio_voucher_honor
# --------------------------------------------------------------------------- #

_VOUCHER_REASONS = ["human_review:approved_via_voucher:abc"]


def _honor(*, policy: BioPolicyResult, decision: object, stack: str = "ALLOW"):
    return apply_bio_voucher_honor(
        approval_voucher="voucher-x",
        stack_decision=stack,
        policy=policy,
        env_reasons=_VOUCHER_REASONS,
        decision=decision,  # type: ignore[arg-type]
        bio_reasons=["r"],
        bio_code="GOV_BIO_REVIEW",
    )


def test_voucher_baseline_still_honours_a_clean_review():
    d, _, code, honored = _honor(policy=BioPolicyResult(decision="REVIEW"), decision="REVIEW")
    assert (d, code, honored) == ("ALLOW", None, True)


@pytest.mark.parametrize("v", EVERY_BAD)
def test_voucher_never_opens_a_misspelt_or_unknown_decision(v):
    # The decision being tightened is BLOCK-ish / malformed: no voucher can ALLOW it.
    d, _, _, honored = _honor(policy=BioPolicyResult(decision="REVIEW"), decision=v)
    assert d == "BLOCK" and honored is False  # returned canonical, never loosened


@pytest.mark.parametrize("v", EVERY_BAD)
def test_voucher_never_opens_a_misspelt_policy_block(v):
    for pol in (_hard(v), _hard("BLOCK")):
        pol.decision = v  # type: ignore[assignment]
        d, _, code, honored = _honor(policy=pol, decision="REVIEW")
        assert (d, code, honored) == ("REVIEW", "GOV_BIO_REVIEW", False)


@pytest.mark.parametrize("raw", ["MAYBE", None, "allow", "", " ALLOW", 0, "allow_candidate"])
@pytest.mark.parametrize("stack", ["ALLOW", "REVIEW", "allow"])
def test_valid_voucher_cannot_reopen_an_unknown_decision(raw, stack):
    """An unknown policy decision is normalised to BLOCK at construction. Run the
    real tighten -> voucher sequence with a valid voucher: it must stay BLOCK."""
    policy = BioPolicyResult(decision=raw)  # type: ignore[arg-type]
    assert policy.decision == "BLOCK" and policy.error_code == UNKNOWN_DECISION_ERROR
    decision, reasons, code = tighten_decision(stack, policy)
    assert decision == "BLOCK"
    out, out_reasons, out_code, honored = apply_bio_voucher_honor(
        approval_voucher="voucher-x",
        stack_decision=stack,
        policy=policy,
        env_reasons=_VOUCHER_REASONS,
        decision=decision,
        bio_reasons=reasons,
        bio_code=code,
    )
    assert out == "BLOCK" and honored is False
    assert out_code == UNKNOWN_DECISION_ERROR
    assert "bio_policy:human_review_voucher_honored" not in out_reasons
    assert UNKNOWN_DECISION_REASON in out_reasons


@pytest.mark.parametrize("raw", ["MAYBE", None, "allow", ""])
def test_valid_voucher_cannot_reopen_a_policy_mutated_to_unknown(raw):
    """Same, when the bad value is set on an existing REVIEW policy after it was
    built (nothing re-runs construction): the voucher path still refuses."""
    policy = BioPolicyResult(decision="REVIEW")
    policy.decision = raw  # type: ignore[assignment]
    decision, reasons, code = tighten_decision("ALLOW", policy)
    assert decision == "BLOCK"
    out, _, _, honored = apply_bio_voucher_honor(
        approval_voucher="voucher-x", stack_decision="ALLOW", policy=policy,
        env_reasons=_VOUCHER_REASONS, decision=decision, bio_reasons=reasons, bio_code=code,
    )
    assert (out, honored) == ("BLOCK", False)


# --------------------------------------------------------------------------- #
# Guard: no un-normalised decision compares remain in src/governed_stack
# --------------------------------------------------------------------------- #


def _scan(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(SCANNER), *args],
        capture_output=True, text=True, cwd=ROOT, timeout=120,
    )


def test_no_fail_open_decision_compares_in_src():
    proc = _scan(str(ROOT / "src" / "governed_stack"))
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_scanner_flags_exact_compares_and_honours_marker(tmp_path):
    bad = tmp_path / "bad.py"
    bad.write_text(
        "def f(d, r):\n"
        "    a = d == 'BLOCK'\n"
        "    b = d != 'BLOCK'\n"
        "    c = d in ('BLOCK', 'REVIEW')\n"
        "    e = r.decision not in ['REVIEW']\n"
        "    g = 'BLOCK' == d\n"
        "    return d.get('decision') == 'ALLOW_CANDIDATE'\n"
    )
    proc = _scan(str(bad))
    assert proc.returncode == 1
    assert proc.stdout.count("FAIL-OPEN?") == 6
    ok = tmp_path / "ok.py"
    ok.write_text(
        "def f(d):\n"
        "    x = d == 'BLOCK'  # decision-normalised: already passed denial()\n"
        "    # d == 'BLOCK' in a comment, and \"d == 'BLOCK'\" in a string, are fine\n"
        "    return x or 'BLOCK in prose'\n"
    )
    assert _scan(str(ok)).returncode == 0


def test_scanner_rejects_a_bare_marker(tmp_path):
    bare = tmp_path / "bare.py"
    bare.write_text("def f(d):\n    return d == 'BLOCK'  # decision-normalised\n")
    proc = _scan(str(bare))
    assert proc.returncode == 1
    assert "FAIL-OPEN?" in proc.stdout
    # A colon with fewer than two words is also not enough.
    short = tmp_path / "short.py"
    short.write_text("def f(d):\n    return d == 'BLOCK'  # decision-normalised: canonical\n")
    assert _scan(str(short)).returncode == 1
    ok = tmp_path / "ok.py"
    ok.write_text("def f(d):\n    return d == 'BLOCK'  # decision-normalised: already passed denial()\n")
    assert _scan(str(ok)).returncode == 0


def test_scanner_treats_allow_only_as_fail_closed_unless_strict(tmp_path):
    f = tmp_path / "allow.py"
    f.write_text("def f(d):\n    return d == 'ALLOW' or d != 'ALLOW'\n")
    assert _scan(str(f)).returncode == 0
    assert _scan("--strict", str(f)).returncode == 1


def test_scanner_bad_input_is_an_error(tmp_path):
    f = tmp_path / "broken.py"
    f.write_text("def (:\n")
    assert _scan(str(f)).returncode == 2
    assert _scan().returncode == 2
