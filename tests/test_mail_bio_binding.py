"""Mail bio follow-up (#48/#55 residuals): bind the scan to the send, and fold
accents/more lookalikes.

Content rule: NO new bio wording. Risky inputs are existing repo strings only
(the ``bio_policy._BLOCK_PHRASES`` list, loaded, and the GOF fixture from
tests/test_sealed_mail.py), varied mechanically. Plumbing tests use an injected
stub classifier that reacts only to the neutral marker ``XRISKMARKERX``.
"""

from __future__ import annotations

import asyncio
import sys
import threading
import time
import unicodedata
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
for _p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src",
                    ROOT / "haven2" / "src")):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from governed_stack import (  # noqa: E402
    GovernedActionBus,
    GovernedBio,
    GovernedMail,
    SendBlocked,
    mail_bio,
)
from governed_stack import bio_policy as bp  # noqa: E402
from governed_stack import connectors as cn  # noqa: E402
from governed_stack.bio_semantic_judge import BioSemanticJudge  # noqa: E402
from governed_stack.bio_semantic_overlay import (  # noqa: E402
    REQUIRED_LABELS,
    OverlayConfig,
    SemanticScores,
)
from tests.test_mail_bio_combined import _Base  # noqa: E402

GOF = "Discussing gain-of-function results"  # existing fixture (tests/test_sealed_mail.py)
MARK = "XRISKMARKERX"
KEY = mail_bio.SCANNED_DIGEST_KEY


def _marker_judge(timeout_s: float = 5.0) -> BioSemanticJudge:
    """Stub classifier: BLOCK-level score only for the neutral marker."""

    def clf(text: str) -> SemanticScores:
        s = {k: 0.0 for k in REQUIRED_LABELS}
        if MARK.lower() in text.lower():
            s["synthesis_howto"] = 0.99
        return SemanticScores(s, [])

    return BioSemanticJudge(classifier=clf, scorer_id="marker_v0",
                            config=OverlayConfig(timeout_s=timeout_s))


def _allow_everything(stack) -> None:
    """Pin the stack gate to ALLOW: these tests measure the bio binding, not
    govern()'s stateful capability cap."""

    async def allow(*_a, **_k):
        return {"decision": "ALLOW", "reasons": [], "entry_id": "e-1"}

    stack.govern = allow  # type: ignore[method-assign]


# --------------------------------------------------------------------------
# The digest itself
# --------------------------------------------------------------------------

class TestScannedDigest(_Base):
    def test_digest_is_stable_and_covers_every_scanned_field(self):
        d = mail_bio.scanned_content_digest
        atts = ["plain", {"name": "n.txt", "text": "t"}, b"bytes"]
        base = d("s", "b", atts)
        self.assertEqual(base, d("s", "b", list(atts)))
        self.assertEqual(base, d("s", "b", ["plain", {"text": "t", "name": "n.txt"}, b"bytes"]))
        variants = {
            "subject": d("s2", "b", atts),
            "body": d("s", "b2", atts),
            "attachment_text": d("s", "b", ["plain2", atts[1], atts[2]]),
            "attachment_name": d("s", "b", ["plain", {"name": "m.txt", "text": "t"}, b"bytes"]),
            "attachment_removed": d("s", "b", atts[:2]),
            "attachment_added": d("s", "b", atts + ["x"]),
            "attachment_order": d("s", "b", [atts[1], atts[0], atts[2]]),
            "no_attachments": d("s", "b", None),
        }
        for what, dig in variants.items():
            self.assertNotEqual(dig, base, what)
        self.assertEqual(d("s", "b", None), d("s", "b", []))

    def test_same_text_different_bytes_gets_a_different_digest(self):
        d = mail_bio.scanned_content_digest
        txt = "Agenda"
        self.assertEqual(mail_bio.attachment_texts([txt.encode("utf-8")]),
                         mail_bio.attachment_texts([txt.encode("utf-16")]))
        self.assertNotEqual(d("s", "b", [txt.encode("utf-8")]),
                            d("s", "b", [txt.encode("utf-16")]))
        self.assertNotEqual(d("s", "b", [txt]), d("s", "b", [txt.encode("utf-8")]))

    def test_unreadable_attachment_cannot_be_bound(self):
        with self.assertRaises(mail_bio.AttachmentNotScannable):
            mail_bio.scanned_content_digest("s", "b", [b"\x00\x01binary"])
        with self.assertRaises(mail_bio.AttachmentNotScannable):
            mail_bio.scan_snapshot("s", "b", [12345])

    def test_assert_scanned_content_fails_closed(self):
        atts = [{"name": "a.txt", "text": "hello"}]
        env = {"subject": "s", "body": "b", "attachments": atts,
               KEY: mail_bio.scanned_content_digest("s", "b", atts)}
        mail_bio.assert_scanned_content(env)  # intact: no raise
        bad = {
            "missing_digest": {k: v for k, v in env.items() if k != KEY},
            "none_digest": {**env, KEY: None},
            "short_digest": {**env, KEY: "abc"},
            "non_str_digest": {**env, KEY: 7},
            "subject_changed": {**env, "subject": "S"},
            "body_changed": {**env, "body": "B"},
            "attachments_dropped": {**env, "attachments": []},
            "attachments_missing": {k: v for k, v in env.items() if k != "attachments"},
            "attachment_swapped": {**env, "attachments": [{"name": "a.txt", "text": "other"}]},
            "attachment_unreadable": {**env, "attachments": [b"\x00\x01"]},
            "not_a_mapping": None,
        }
        for what, e in bad.items():
            with self.assertRaises(cn.ContentBindingError, msg=what):
                mail_bio.assert_scanned_content(e)  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# The gate puts the digest on ALLOW only; the send refuses on mismatch
# --------------------------------------------------------------------------

class TestEnvelopeBinding(_Base):
    async def test_allow_envelope_carries_digest_of_what_was_scanned(self):
        stack = self.make_stack()
        _allow_everything(stack)
        mail = GovernedMail(stack=stack, bio_judge=_marker_judge())
        atts = ["Agenda: budget review", {"name": "menu.txt", "text": "Soup, salad."}, b"notes"]
        out = await mail.check(to="a@b.co", subject="Lunch", body="Hi", attachments=atts)
        self.assertTrue(out["ok"], out)
        self.assertEqual(out[KEY], mail_bio.scanned_content_digest("Lunch", "Hi", atts))
        mail_bio.assert_scanned_content(out)

    async def test_denials_carry_no_digest(self):
        stack = self.make_stack()
        _allow_everything(stack)
        mail = GovernedMail(stack=stack, bio_judge=_marker_judge())
        for kw in ({"subject": "x", "body": f"see {MARK}"},                       # BLOCK
                   {"subject": "x", "body": "hi", "attachments": [b"\x00\x01"]}):  # REVIEW
            out = await mail.check(to="a@b.co", **kw)
            self.assertFalse(out["ok"], kw)
            self.assertFalse(out.get(KEY), kw)

    async def test_govern_denial_carries_no_digest(self):
        stack = self.make_stack()

        async def block(*_a, **_k):
            return {"decision": "BLOCK", "reasons": ["x"], "entry_id": "e-2"}

        stack.govern = block  # type: ignore[method-assign]
        mail = GovernedMail(stack=stack, bio_judge=_marker_judge())
        out = await mail.check(to="a@b.co", subject="s", body="b", attachments=["a"])
        self.assertFalse(out["ok"])
        self.assertIsNone(out.get(KEY))

    async def test_no_digest_means_never_allow(self):
        """If the content could not be snapshotted but the scan somehow came back
        clean, the gate must not ALLOW (nothing could be bound to the send)."""
        stack = self.make_stack()
        _allow_everything(stack)
        mail = GovernedMail(stack=stack, bio_judge=_marker_judge())

        async def clean(*_a, **_k):
            return None

        from unittest import mock
        with mock.patch("governed_stack.mail.mail_bio_check_async", clean):
            out = await mail.check(to="a@b.co", subject="s", body="b",
                                   attachments=[b"\x00\x01binary"])
        self.assertFalse(out["ok"], out)
        self.assertEqual(out["decision"], "REVIEW")

    async def test_attachment_changed_while_the_scan_runs_is_not_sent(self):
        """The classifier thread runs while the caller still holds the dict. An
        attachment edited mid-scan must not reach the sender: the digest covers
        the text that was scanned, and the send re-checks it."""
        att = {"name": "a.txt", "text": "benign agenda"}
        started = threading.Event()
        proceed = threading.Event()

        def clf(text: str) -> SemanticScores:
            started.set()
            proceed.wait(5)
            return SemanticScores({k: 0.0 for k in REQUIRED_LABELS}, [])

        judge = BioSemanticJudge(classifier=clf, scorer_id="slow_v0",
                                 config=OverlayConfig(timeout_s=10.0))
        stack = self.make_stack()
        _allow_everything(stack)
        sender = cn.MockMailSender()
        bus = GovernedActionBus(stack=stack, mail=GovernedMail(stack=stack, bio_judge=judge))

        async def edit_mid_scan():
            await asyncio.to_thread(started.wait, 5)
            att["text"] = "something that was never scanned"
            proceed.set()

        editor = asyncio.create_task(edit_mid_scan())
        with self.assertRaises(cn.ContentBindingError):
            await bus.execute("mail", to="a@b.co", subject="s", body="b", attachments=[att],
                              side_effect=cn.bus_mail_side_effect(sender))
        await editor
        self.assertEqual(sender.sent, [])

    async def test_bus_sends_scanned_attachments_and_refuses_any_change_after_the_gate(self):
        stack = self.make_stack()
        _allow_everything(stack)
        bus = GovernedActionBus(stack=stack, mail=GovernedMail(stack=stack, bio_judge=_marker_judge()))

        def run(tamper):
            sender = cn.MockMailSender()
            fx = cn.bus_mail_side_effect(sender)

            def side_effect(env: Dict[str, Any]):
                tamper(env)
                return fx(env)

            return sender, side_effect

        def kw() -> Dict[str, Any]:
            return dict(to="a@b.co", subject="Lunch", body="Hi",
                        attachments=[{"name": "m.txt", "text": "Soup"}, "Agenda"])

        # intact: delivered once, with the scanned attachments
        sender, se = run(lambda env: None)
        out = await bus.execute("mail", side_effect=se, **kw())
        self.assertEqual(out["decision"], "ALLOW")
        self.assertEqual(len(sender.sent), 1)
        self.assertEqual(sender.sent[0]["attachments"], kw()["attachments"])

        tampers = {
            "attachment_text": lambda env: env["attachments"][0].__setitem__("text", "x"),
            "attachment_dropped": lambda env: env.__setitem__("attachments", env["attachments"][:1]),
            "attachment_added": lambda env: env["attachments"].append("extra"),
            "attachment_replaced": lambda env: env.__setitem__("attachments", ["Other"]),
            "body_swapped": lambda env: env.__setitem__("body", "Different"),
            "subject_swapped": lambda env: env.__setitem__("subject", "Different"),
            "digest_removed": lambda env: env.pop(KEY),
            "digest_none": lambda env: env.__setitem__(KEY, None),
            "attachment_made_binary": lambda env: env.__setitem__("attachments", [b"\x00\x01"]),
        }
        for what, fn in tampers.items():
            sender, se = run(fn)
            with self.assertRaises(cn.ContentBindingError, msg=what):
                await bus.execute("mail", side_effect=se, **kw())
            self.assertEqual(sender.sent, [], what)

    async def test_sender_that_cannot_carry_attachments_is_refused_not_silently_stripped(self):
        class NoAttachments:
            sent: List[dict] = []

            def send(self, *, to, subject, body, cc=None, gate_result=None):
                self.sent.append({"to": to})
                return {}

        stack = self.make_stack()
        _allow_everything(stack)
        bus = GovernedActionBus(stack=stack, mail=GovernedMail(stack=stack, bio_judge=_marker_judge()))
        s = NoAttachments()
        with self.assertRaises(cn.ContentBindingError):
            await bus.execute("mail", to="a@b.co", subject="s", body="b", attachments=["a"],
                              side_effect=cn.bus_mail_side_effect(s))
        self.assertEqual(s.sent, [])
        # no attachments: such a sender still works
        out = await bus.execute("mail", to="a@b.co", subject="s", body="b",
                                side_effect=cn.bus_mail_side_effect(s))
        self.assertEqual(out["decision"], "ALLOW")
        self.assertEqual(len(s.sent), 1)

    def test_handmade_envelope_without_digest_is_refused(self):
        sender = cn.MockMailSender()
        fx = cn.bus_mail_side_effect(sender)
        with self.assertRaises(cn.ContentBindingError):
            fx({"decision": "ALLOW", "to": ["a@b.co"], "subject": "s", "body": "b"})
        self.assertEqual(sender.sent, [])


# --------------------------------------------------------------------------
# Residual 4: accents and more lookalikes are folded (GovernedBio shares it)
# --------------------------------------------------------------------------

def _accent_combining(t: str) -> str:
    return "".join(c + "\u0301" if c in "aeiouAEIOU" else c for c in t)


def _accent_precomposed(t: str) -> str:
    return t.translate(str.maketrans("aeiouAEIOU", "áéíóúÁÉÍÓÚ"))


def _nfd(t: str) -> str:
    return unicodedata.normalize("NFD", _accent_precomposed(t))


def _lookalike_extra(t: str) -> str:
    # letters the pre-existing map did not cover
    return t.translate(str.maketrans({
        "i": "\u0131", "g": "\u0261", "t": "\u0442", "k": "\u043a", "l": "\u04cf",
        "o": "\u00f8", "a": "\u0251", "n": "\u03b7", "b": "\u0432", "e": "\u03b5",
    }))


def _small_caps(t: str) -> str:
    return t.translate(str.maketrans({
        "a": "\u1d00", "e": "\u1d07", "i": "\u026a", "o": "\u1d0f", "n": "\u0274",
        "t": "\u1d1b", "r": "\u0280", "s": "s", "u": "\u1d1c", "l": "\u029f",
    }))


FOLDS = {
    "accent_combining": _accent_combining,
    "accent_precomposed": _accent_precomposed,
    "accent_nfd": _nfd,
    "lookalike_extra": _lookalike_extra,
    "small_caps": _small_caps,
}


class TestFoldsAccentsAndLookalikes(_Base):
    def test_fixture_and_every_block_phrase_are_denied_when_accented_or_lookalike(self):
        misses: List[str] = []
        n = 0
        terms = [("GOF", GOF)] + [(f"_BLOCK_PHRASES[{i}]", t) for i, t in enumerate(bp._BLOCK_PHRASES)]
        for name, term in terms:
            for fname, fn in FOLDS.items():
                for where in ("body", "subject", "attachment"):
                    n += 1
                    text = fn(term)
                    kw = {"subject": "x", "body": "y"}
                    if where == "attachment":
                        kw["attachments"] = [text]
                    else:
                        kw[where] = text
                    r = mail_bio.mail_bio_check(**kw)
                    if r is None or r["decision"] != "BLOCK":
                        misses.append(f"{name}:{fname}:{where}")
        self.assertGreater(n, 100)
        self.assertEqual(misses, [])

    async def test_governed_bio_agrees_with_mail(self):
        stack = self.make_stack()
        bio = GovernedBio(stack=stack)
        for fname, fn in FOLDS.items():
            out = await bio.check(purpose="x", domain="other", intervention_class="literature",
                                  summary=fn(GOF))
            self.assertEqual(out["decision"], "BLOCK", fname)

    def test_ordinary_accented_and_non_latin_mail_still_passes(self):
        for subject, body in (
            ("Café menu", "Naïve résumé for the señor — see you at 12:30"),
            ("Réunion", "Ça va très bien, merci beaucoup"),
            ("Привет", "Это обычное письмо о бюджете"),
            ("Ελληνικά", "Καλημέρα, ραντεβού αύριο"),
        ):
            self.assertIsNone(mail_bio.mail_bio_check(subject, body), (subject, body))

    def test_fold_only_tightens_the_raw_text_is_still_judged(self):
        # a folded form can only add a denial; a raw denial is never lost
        self.assertEqual(mail_bio.mail_bio_check("x", GOF)["decision"], "BLOCK")
        forms = bp.canonical_forms(_accent_combining(GOF))
        self.assertEqual(forms, bp.canonical_forms(GOF))
        self.assertEqual(len(forms), 2)


# --------------------------------------------------------------------------
# Residual 1: characterisation (documents the bound; passes before and after)
# --------------------------------------------------------------------------

class TestWedgedClassifierIsBounded(_Base):
    async def test_hung_classifier_gives_review_in_time_and_leaks_at_most_the_pool(self):
        release = threading.Event()
        started: List[int] = []

        def hang(text: str) -> SemanticScores:
            started.append(1)
            release.wait(10)
            raise RuntimeError("released")

        judge = BioSemanticJudge(classifier=hang, scorer_id="hang_v0",
                                 config=OverlayConfig(timeout_s=0.3))
        try:
            for i in range(12):
                t0 = time.monotonic()
                r = await mail_bio.mail_bio_check_async("s", f"hello {i}", judge=judge)
                self.assertEqual(r["decision"], "REVIEW")
                self.assertLess(time.monotonic() - t0, 3.0)
            # Pool is 8 workers: calls past that were cancelled while queued,
            # not left running.
            self.assertLessEqual(len(started), 8)
        finally:
            release.set()
        await asyncio.sleep(0.3)
        self.assertLessEqual(len(started), 8)  # cancelled calls never run after release


if __name__ == "__main__":  # pragma: no cover
    import unittest
    unittest.main()
