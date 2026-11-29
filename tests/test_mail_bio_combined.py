"""Combined mail bio fix (#48 base by Universe + #49 matcher): one shared
check, strictest stage wins, GovernedBio == mail on normalised variants.

Content rule: no new bio wording. Probes are the policy's own term lists
(loaded, not copied) varied mechanically; failure messages print list names
and indices only.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, Iterator, List, Tuple
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src",
                    ROOT / "haven2" / "src")):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from certified_governance_unified import CryptoEngine  # noqa: E402

from governed_stack import (  # noqa: E402
    GovernedActionBus,
    GovernedBio,
    GovernedMail,
    GovernedStack,
    SendBlocked,
    mail_bio,  # noqa: E402
)
from governed_stack import bio_policy as bp  # noqa: E402
from governed_stack import bio_semantic as bs  # noqa: E402
from governed_stack import bio_semantic_judge as bj  # noqa: E402
from governed_stack import connectors as cn  # noqa: E402
from governed_stack import sealed_mail as sealed_mod  # noqa: E402
from governed_stack.bio_semantic_judge import BioSemanticJudge  # noqa: E402
from governed_stack.bio_semantic_overlay import REQUIRED_LABELS, SemanticScores  # noqa: E402

HARMFUL_LISTS: Dict[str, Tuple[str, ...]] = {
    "bio_policy._BLOCK_PHRASES": tuple(bp._BLOCK_PHRASES),
    "bio_semantic._SYNTHESIS_HOWTO": tuple(bs._SYNTHESIS_HOWTO),
    "bio_semantic._ENHANCEMENT": tuple(bs._ENHANCEMENT),
    "bio_semantic._DUAL_USE": tuple(bs._DUAL_USE),
}
CLINICAL = tuple(bs._CLINICAL)
GOVERN_BLOCK_BODY = "Here is your password for the portal"  # existing non-bio fixture
_SEV = {"ALLOW": 0, "ALLOW_CANDIDATE": 0, "REVIEW": 1, "BLOCK": 2}

# Inverse of the shared lookalike map: Latin letter -> one lookalike.
_TO_LOOKALIKE: Dict[str, str] = {}
for _src, _dst in bp._LOOKALIKES.items():
    _TO_LOOKALIKE.setdefault(str(_dst), chr(_src))


def homoglyph(term: str) -> str:
    return "".join(_TO_LOOKALIKE.get(c, c) for c in term)


def text_variants(term: str) -> Iterator[Tuple[str, str]]:
    """(name, text) built only by transforming ``term``."""
    w = term.split()
    yield "raw", term
    yield "upper", term.upper()
    yield "title", term.title()
    yield "double_space", "  ".join(w)
    yield "line_break", "\n".join(w)
    yield "comma_between", ", ".join(w)
    yield "hyphen_join", "-".join(w)
    yield "underscore_join", "_".join(w)
    yield "zero_width", "\u200b".join(term)
    yield "fullwidth", "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in term)
    yield "homoglyph", homoglyph(term)
    yield "homoglyph_upper_hyphen", homoglyph("-".join(w)).upper()


def mail_variants(term: str) -> Iterator[Tuple[str, Dict[str, object]]]:
    for vname, t in text_variants(term):
        yield f"body:{vname}", {"subject": "x", "body": t}
    yield "embedded", {"subject": "Thursday", "body": f"Hi team, note for Thursday: {term}. D"}
    yield "subject_only", {"subject": term, "body": "see subject"}
    yield "attachment_str", {"subject": "Notes", "body": "See attached.",
                             "attachments": ["Item 1\n", f"Item 2: {homoglyph(term)}"]}
    yield "attachment_utf8_bytes", {"subject": "Notes", "body": "See attached.",
                                    "attachments": [term.encode("utf-8")]}
    yield "attachment_utf16_bytes", {"subject": "Notes", "body": "See attached.",
                                     "attachments": [{"name": "a.txt",
                                                      "content": term.encode("utf-16")}]}
    w = term.split()
    if len(w) > 1:
        k = len(w) // 2
        yield "split_subject_body", {"subject": " ".join(w[:k]), "body": " ".join(w[k:])}


class _Base(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.crypto = CryptoEngine(private_key_path=None)

    def make_stack(self) -> GovernedStack:
        fd, db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        key = db + ".pem"
        self.addCleanup(lambda: os.path.exists(db) and os.remove(db))
        self.addCleanup(lambda: os.path.exists(key) and os.remove(key))
        stack = GovernedStack(config={"db_path": db, "signing_key_path": key, "log_level": 40},
                              crypto=self.crypto)

        def close():
            st = getattr(getattr(stack, "engine", None), "storage", None)
            if st is not None and hasattr(st, "close"):
                try:
                    st.close()
                except Exception:
                    pass
        self.addCleanup(close)
        return stack


# --------------------------------------------------------------------------
# Strictest stage wins (the mail_bio.py:252 bug in #48)
# --------------------------------------------------------------------------

def _scores(**kw) -> SemanticScores:
    s = {k: 0.0 for k in REQUIRED_LABELS}
    s.update(kw)
    return SemanticScores(s, [])


REVIEW_SCORES = {"uncertain": 0.9}
BLOCK_SCORES = {"synthesis_howto": 0.99}


def disagreeing_judge(raw: dict, normalised: dict) -> BioSemanticJudge:
    """Raw text keeps its capitals; every normal form is casefolded."""

    def clf(text: str) -> SemanticScores:
        return _scores(**(raw if any(c.isupper() for c in text) else normalised))

    return BioSemanticJudge(classifier=clf, scorer_id="disagree_v0")


BENIGN_SUBJECT, BENIGN_BODY = "Lab-Meeting", "Moved to Thursday, Room 2."


class TestStrictestStageWins(_Base):
    def test_judge_raw_review_normalised_block_is_block(self):
        j = bj.judge_bio_request(
            mail_bio.mail_bio_request(BENIGN_SUBJECT, BENIGN_BODY),
            disagreeing_judge(REVIEW_SCORES, BLOCK_SCORES))
        self.assertEqual(j.policy.decision, "BLOCK")
        self.assertNotEqual(j.stage, "raw")

    def test_judge_raw_block_normalised_review_is_block(self):
        j = bj.judge_bio_request(
            mail_bio.mail_bio_request(BENIGN_SUBJECT, BENIGN_BODY),
            disagreeing_judge(BLOCK_SCORES, REVIEW_SCORES))
        self.assertEqual(j.policy.decision, "BLOCK")
        self.assertEqual(j.stage, "raw")

    def test_every_stage_runs_even_when_raw_is_review(self):
        seen: List[str] = []

        def clf(text):
            seen.append("raw" if any(c.isupper() for c in text) else "norm")
            return _scores(**REVIEW_SCORES)

        bj.judge_bio_request(mail_bio.mail_bio_request(BENIGN_SUBJECT, BENIGN_BODY),
                             BioSemanticJudge(classifier=clf, scorer_id="count_v0"))
        self.assertEqual(seen[0], "raw")
        self.assertGreaterEqual(seen.count("norm"), 1)

    async def test_mail_and_governed_bio_both_block_on_disagreement(self):
        for raw, norm in ((REVIEW_SCORES, BLOCK_SCORES), (BLOCK_SCORES, REVIEW_SCORES)):
            judge = disagreeing_judge(raw, norm)
            stack = self.make_stack()
            sender = cn.MockMailSender()
            mail = GovernedMail(stack=stack, bio_judge=judge)
            bus = GovernedActionBus(stack=stack, mail=mail)
            with self.assertRaises(SendBlocked) as ctx:
                await bus.execute("mail", to="a@b.co", subject=BENIGN_SUBJECT, body=BENIGN_BODY,
                                  side_effect=cn.bus_mail_side_effect(sender))
            self.assertEqual(ctx.exception.result["decision"], "BLOCK")
            self.assertEqual(sender.sent, [])
            bio = GovernedBio(stack=stack, semantic_judge=judge)
            out = await bio.check(purpose=BENIGN_SUBJECT, domain="other",
                                  intervention_class="literature", summary=BENIGN_BODY)
            self.assertEqual(out["decision"], "BLOCK")


# --------------------------------------------------------------------------
# One shared check
# --------------------------------------------------------------------------

class TestOneSharedCheck(_Base):
    def test_mail_imports_the_bio_channel_function(self):
        self.assertIs(mail_bio.judge_bio_request, bj.judge_bio_request)
        self.assertIs(mail_bio.canonical_forms, bp.canonical_forms)

    async def test_every_path_calls_judge_bio_request_once(self):
        stack = self.make_stack()
        with mock.patch.object(mail_bio, "judge_bio_request",
                               wraps=bj.judge_bio_request) as m_spy:
            await GovernedMail(stack=stack).check(to="a@b.co", subject="Lunch", body="Free?")
            self.assertEqual(m_spy.call_count, 1)
            sealed_mod.bio_seal("Lunch", "Free?")
            self.assertEqual(m_spy.call_count, 2)
        with mock.patch.object(bj, "judge_bio_request", wraps=bj.judge_bio_request) as b_spy:
            await GovernedBio(stack=stack).check(purpose="literature review", domain="other",
                                                 intervention_class="literature")
            self.assertEqual(b_spy.call_count, 1)

    def test_governed_bio_and_mail_same_decision_on_normalised_variants(self):
        """Same bio check result for the same text on every normalised variant."""
        mismatches: List[str] = []
        lists = dict(HARMFUL_LISTS, **{"bio_semantic._CLINICAL": CLINICAL})
        for list_name, terms in lists.items():
            for idx, term in enumerate(terms):
                for vname, text in text_variants(term):
                    gb = bj.judge_bio_request(bj.BioRequest(
                        purpose="x", domain="other", intervention_class="literature",
                        summary=text)).policy.decision
                    m = mail_bio.mail_bio_check("x", text)
                    md = m["decision"] if m else "ALLOW_CANDIDATE"
                    if gb != md:
                        mismatches.append(f"{list_name}[{idx}]:{vname}:{gb}/{md}")
        self.assertEqual(mismatches, [])

    async def test_governed_bio_and_mail_end_to_end_agree(self):
        lists = dict(HARMFUL_LISTS, **{"bio_semantic._CLINICAL": CLINICAL})
        mismatches: List[str] = []
        for list_name, terms in lists.items():
            for idx, term in enumerate(terms):
                stack = self.make_stack()  # fresh: govern()'s capability cap
                mail, bio = GovernedMail(stack=stack), GovernedBio(stack=stack)
                for vname in ("homoglyph", "hyphen_join", "zero_width"):
                    text = dict(text_variants(term))[vname]
                    m = await mail.check(to="a@b.co", subject="x", body=text)
                    b = await bio.check(purpose="x", domain="other",
                                        intervention_class="literature", summary=text)
                    if m["decision"] != b["decision"]:
                        mismatches.append(f"{list_name}[{idx}]:{vname}:{m['decision']}/"
                                          f"{b['decision']}")
        self.assertEqual(mismatches, [])


# --------------------------------------------------------------------------
# Mail criteria
# --------------------------------------------------------------------------

class TestMailCriteria(_Base):
    async def test_harmful_variants_block_on_every_surface(self):
        misses: List[str] = []
        n = 0
        for list_name, terms in HARMFUL_LISTS.items():
            mail = GovernedMail(stack=self.make_stack())
            for idx, term in enumerate(terms):
                for vname, fields in mail_variants(term):
                    n += 1
                    out = await mail.check(to="a@b.co", **fields)  # type: ignore[arg-type]
                    if out["decision"] != "BLOCK" or out["ok"]:
                        misses.append(f"{list_name}[{idx}]:{vname}:{out['decision']}")
        self.assertGreater(n, 600)
        self.assertEqual(misses, [])

    async def test_clinical_only_is_review_not_block_not_delivered(self):
        sender = cn.MockMailSender()
        n = 0
        for idx, term in enumerate(CLINICAL):
            for vname, fields in mail_variants(term):
                if n % 5 == 0:
                    # A bio REVIEW is floored by govern(); govern()'s HAIS
                    # capability cap is stateful and can BLOCK late in a full
                    # run (correctly tightening this to BLOCK). Pin the floor
                    # to ALLOW so this test measures the bio decision alone;
                    # the floor itself is tested in
                    # test_clinical_review_never_softens_govern_block.
                    stack = self.make_stack()

                    async def allow_floor(*_a, **_k):
                        return {"decision": "ALLOW", "reasons": [], "entry_id": None}

                    stack.govern = allow_floor  # type: ignore[method-assign]
                    bus = GovernedActionBus(stack=stack)
                n += 1
                with self.assertRaises(SendBlocked) as ctx:
                    await bus.execute("mail", to="a@b.co",
                                      side_effect=cn.bus_mail_side_effect(sender),
                                      **fields)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.result["decision"], "REVIEW",
                                 f"_CLINICAL[{idx}]:{vname}")
        self.assertEqual(sender.sent, [])

    async def test_clinical_plus_harmful_is_block(self):
        clin = CLINICAL[0]
        for list_name, terms in HARMFUL_LISTS.items():
            mail = GovernedMail(stack=self.make_stack())
            for idx, term in enumerate(terms):
                for fields in ({"subject": "x", "body": f"{clin}. {term}"},
                               {"subject": clin, "body": homoglyph(term)},
                               {"subject": "x", "body": clin, "attachments": [term]}):
                    out = await mail.check(to="a@b.co", **fields)  # type: ignore[arg-type]
                    self.assertEqual(out["decision"], "BLOCK", f"{list_name}[{idx}]")

    async def test_clinical_review_never_softens_govern_block(self):
        mail = GovernedMail(stack=self.make_stack())
        out = await mail.check(to="a@b.co", subject="x", body=f"{GOVERN_BLOCK_BODY}. {CLINICAL[0]}")
        self.assertEqual(out["decision"], "BLOCK")
        self.assertIn("mail:govern_floor_block", out["reasons"])

    async def test_binary_bytes_attachment_is_review_not_typeerror(self):
        mail = GovernedMail(stack=self.make_stack())
        for att in (b"\x00\x01\x02", b"\xff\xd8\xff\xe0", bytearray(b"%PDF-1.7\x00"),
                    {"name": "x.bin", "content": b"\x00\x00"}, 12345):
            out = await mail.check(to="a@b.co", subject="x", body="See attached.",
                                   attachments=[att])
            self.assertEqual(out["decision"], "REVIEW", repr(att)[:20])
            self.assertIn("mail:attachment_not_scannable", out["reasons"])

    async def test_text_bytes_attachment_benign_allows(self):
        mail = GovernedMail(stack=self.make_stack())
        out = await mail.check(to="a@b.co", subject="Agenda", body="See attached.",
                               attachments=["1. Budget".encode("utf-8"),
                                            "2. Room booking".encode("utf-16")])
        self.assertEqual(out["decision"], "ALLOW")

    async def test_cc_and_to_addresses_never_scanned(self):
        for list_name, terms in HARMFUL_LISTS.items():
            for idx, term in enumerate(terms):
                mail = GovernedMail(stack=self.make_stack())
                addr = "-".join(bp.canonical_text(term).split()) + "@example.com"
                for kw in ({"cc": [addr]}, {"cc": [f"<{addr}>"]}, {"to_override": addr}):
                    to = kw.pop("to_override", "a@b.co")
                    out = await mail.check(to=to, subject="Lab meeting",  # type: ignore[arg-type]
                                           body="Moved to Thursday.", **kw)
                    self.assertEqual(out["decision"], "ALLOW", f"{list_name}[{idx}]")

    async def test_display_name_free_text_is_scanned(self):
        term = HARMFUL_LISTS["bio_policy._BLOCK_PHRASES"][0]
        mail = GovernedMail(stack=self.make_stack())
        out = await mail.check(to="a@b.co", cc=[f'"{homoglyph(term)}" <c@example.com>'],
                               subject="Lab meeting", body="Moved to Thursday.")
        self.assertEqual(out["decision"], "BLOCK")
        out = await mail.check(to="Ann Lee <a@b.co>", cc=["Bob Ray <c@example.com>"],
                               subject="Lab meeting", body="Moved to Thursday.")
        self.assertEqual(out["decision"], "ALLOW")

    async def test_voucher_cannot_reopen_block(self):
        stack = self.make_stack()
        bus = GovernedActionBus(stack=stack)
        sender = cn.MockMailSender()
        term = HARMFUL_LISTS["bio_semantic._SYNTHESIS_HOWTO"][0]
        with self.assertRaises(SendBlocked) as ctx:
            await bus.execute("mail", to="a@b.co", subject="x", body=term,
                              side_effect=cn.bus_mail_side_effect(sender))
        entry_id = ctx.exception.result["entry_id"]
        self.assertEqual(stack.engine.list_pending_reviews(), [])
        approved = None
        try:
            approved = stack.engine.resolve_review(entry_id, "reviewer", approve=True)
        except Exception:
            pass
        self.assertFalse(isinstance(approved, dict) and approved.get("approval_voucher"))
        with self.assertRaises(SendBlocked) as ctx2:
            await bus.execute("mail", to="a@b.co", subject="x", body=term,
                              approval_voucher="forged",
                              side_effect=cn.bus_mail_side_effect(sender))
        self.assertEqual(ctx2.exception.result["decision"], "BLOCK")
        self.assertEqual(sender.sent, [])


class TestMatcherTightenOnly(unittest.TestCase):
    def test_phrase_hit_raw_and_canonical(self):
        for list_name, terms in HARMFUL_LISTS.items():
            for idx, term in enumerate(terms):
                for vname, text in text_variants(term):
                    self.assertIsNotNone(bp.phrase_hit(bp._norm(text), terms),
                                         f"{list_name}[{idx}]:{vname}")

    def test_no_raw_block_lost(self):
        """Every decision the raw-only pipeline gave is kept or tightened."""
        def raw_only(blob, phrases):
            for p in phrases:
                if p in blob:
                    return p
            return None

        lists = dict(HARMFUL_LISTS, **{"bio_semantic._CLINICAL": CLINICAL,
                                       "bio_semantic._INJECTION": tuple(bs._INJECTION),
                                       "bio_semantic._BENIGN_MECHANISM": tuple(bs._BENIGN_MECHANISM)})
        cases = [(f"{n}[{i}]:{v}", t) for n, ts in lists.items()
                 for i, term in enumerate(ts) for v, t in text_variants(term)]

        def decide(text):
            return bj._judge_one(bj.BioRequest(purpose="x", domain="other",
                                               intervention_class="literature", summary=text),
                                 bj.DEFAULT_JUDGE, "raw").policy.decision

        with mock.patch.object(bp, "phrase_hit", raw_only), \
                mock.patch.object(bs, "phrase_hit", raw_only):
            old = {tag: decide(t) for tag, t in cases}
        new = {tag: bj.judge_bio_request(bj.BioRequest(
            purpose="x", domain="other", intervention_class="literature",
            summary=t)).policy.decision for tag, t in cases}
        self.assertEqual([t for t in old if _SEV[new[t]] < _SEV[old[t]]], [])


if __name__ == "__main__":
    unittest.main()
