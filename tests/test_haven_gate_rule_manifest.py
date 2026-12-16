"""Rule manifests through the Haven gate: a restart with looser rules halts.

Each rule change is a haven_rules row in the signed chain with the full
canonical snapshot; start-up checks the history and the RuleSet passed in.
Rekor proofs use a fake Rekor (real Merkle/checkpoint/SET crypto) and a real
receipt recorded once from rekor.sigstore.dev (tests/fixtures/rekor_rule_manifest)."""
from __future__ import annotations

import asyncio
import copy
import dataclasses
import json
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src",
                   ROOT / "haven2" / "src", ROOT / "packages" / "haven-core" / "src")):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import certified_governance_unified as cg  # noqa: E402
from haven_core import Assessment, Governor, IdentityAuthority, RuleManifest, TrustStore  # noqa: E402
from haven_core.example_rules import example_ruleset  # noqa: E402

from governed_stack import GovernedStack  # noqa: E402
from tests.haven_gate_anchor_support import attach_test_anchor as attach_anchor  # noqa: E402
from governed_stack.anchor_key import AnchorSigningKey  # noqa: E402
from governed_stack.haven_gate import rekor_rule_proof_verifier  # noqa: E402
from governed_stack.rekor_anchor import RekorClient  # noqa: E402
from tests.test_audit_anchor_rekor import FakeRekor  # noqa: E402

GOOD = Assessment(risk=0.001, legality=1.0, safety=1.0, confidence=1.0)
READ = {"action": "read_file", "payload": {"path": "notes.txt"}}
FIX = ROOT / "tests" / "fixtures" / "rekor_rule_manifest"


def variant(version, **changes):
    base = example_ruleset(version)
    return type(base)(version, tuple(dataclasses.replace(d, **changes) for d in base.domains),
                      trace=base.trace)


BASE = example_ruleset()
TIGHT = variant("tight", max_risk=0.01)
TIGHTER = variant("tighter", max_risk=0.005)


@pytest.fixture(scope="module")
def crypto():
    return cg.CryptoEngine(private_key_path=None)


class Site:
    def __init__(self, tmp, crypto):
        self.db = str(tmp / "audit.db")
        self.crypto = crypto
        self.ids = IdentityAuthority(b"k" * 32)
        self.trust = TrustStore()
        self.trust.set("agent-1", 1.0)
        self.a1 = self.ids.issue("agent-1", "team-a")
        self.stack = None

    def boot(self, rules=BASE, verifier=None):
        self.shutdown()
        gov = Governor(rules, self.ids, lambda p, i: GOOD, trust=self.trust, rule_proof_verifier=verifier)
        attach_anchor(gov, self.db, self.crypto, Path(self.db).parent)
        self.stack = GovernedStack(config={"db_path": self.db, "signing_key_path": self.db + ".pem",
                                           "log_level": 40}, crypto=self.crypto, haven_governor=gov)
        self.token = self.stack.issue_token("alice", "user")
        return gov

    def shutdown(self):
        if self.stack is not None:
            self.stack.engine.storage.close()
        self.stack = None

    def govern(self, pid):
        return asyncio.run(self.stack.govern(READ, self.token, haven={
            "credential": self.a1, "domain": "logistics", "proposal_id": pid}))

    def rules_rows(self):
        con = sqlite3.connect(self.db)
        try:
            return [json.loads(m) for (m,) in con.execute(
                "SELECT metadata FROM audit_log WHERE result = 'haven_rules' ORDER BY rowid")]
        finally:
            con.close()


@pytest.fixture
def site(tmp_path, crypto):
    s = Site(tmp_path, crypto)
    yield s
    s.shutdown()


def test_first_start_logs_genesis_and_a_same_rules_restart_logs_nothing(site):
    gov = site.boot()
    [r] = site.rules_rows()
    m = RuleManifest.from_json(r["manifest"])
    assert r["why"] == "genesis" and (m.version, m.prev_hash, m.hash) == (1, None, BASE.hash)
    assert json.loads(m.snapshot) == BASE.to_json()
    assert gov.healthy and not gov.rules_anchored
    gov = site.boot()
    assert gov.healthy and len(site.rules_rows()) == 1
    assert site.govern("p1")["decision"] == "ALLOW"


def test_restart_with_looser_rules_after_a_rotation_halts(site):
    """Gap #1: the chain only had hashes, so the original rules were accepted again."""
    site.boot()
    assert site.stack.haven.rotate_rules(TIGHT)["ok"]
    rows = site.rules_rows()
    assert [r["why"] for r in rows] == ["genesis", "rotate_rules"]
    assert rows[1]["manifest"]["prev_hash"] == rows[0]["manifest"]["hash"]
    gov = site.boot(BASE)
    assert gov.halt_reason == "rules:rules_looser_than_manifest"
    assert site.govern("p1")["decision"] == "BLOCK"
    assert len(site.rules_rows()) == 2                         # nothing logged for the looser set


def test_restart_with_tighter_rules_is_logged_as_a_rotation(site):
    site.boot()
    site.stack.haven.rotate_rules(TIGHT)
    gov = site.boot(TIGHTER)
    assert gov.healthy
    rows = site.rules_rows()
    assert rows[-1]["why"] == "restart_rotation"
    m = RuleManifest.from_json(rows[-1]["manifest"])
    assert (m.version, m.prev_hash, m.hash) == (3, rows[1]["manifest"]["hash"], TIGHTER.hash)
    gov = site.boot(TIGHT)                                     # back to TIGHT: looser than TIGHTER
    assert gov.halt_reason == "rules:rules_looser_than_manifest"


def test_unlogged_genesis_halts(site, monkeypatch):
    site.boot()
    site.shutdown()
    import os
    os.remove(site.db)                                         # a fresh chain
    for ext in (".anchor",):
        if os.path.exists(site.db + ext):
            os.remove(site.db + ext)
    gov = Governor(BASE, site.ids, lambda p, i: GOOD, trust=site.trust)
    attach_anchor(gov, site.db, site.crypto, Path(site.db).parent)
    stack = GovernedStack(config={"db_path": site.db, "signing_key_path": site.db + ".pem",
                                  "log_level": 40}, crypto=site.crypto)
    storage_cls = type(stack.engine.storage)
    stack.engine.storage.close()
    real = storage_cls.log_decision

    def flaky(self, *a, **k):
        if k.get("result") == "haven_rules":
            raise OSError("disk full")
        return real(self, *a, **k)
    monkeypatch.setattr(storage_cls, "log_decision", flaky)
    site.stack = GovernedStack(config={"db_path": site.db, "signing_key_path": site.db + ".pem",
                                       "log_level": 40}, crypto=site.crypto, haven_governor=gov)
    assert gov.halt_reason == "rules:rule_manifest_unlogged"


def test_unlogged_rotation_does_not_stand(site, monkeypatch):
    gov = site.boot()
    storage = site.stack.engine.storage
    real = storage.log_decision

    def flaky(*a, **k):
        if k.get("result") == "haven_rules":
            raise OSError("disk full")
        return real(*a, **k)
    storage.log_decision = flaky
    r = site.stack.haven.rotate_rules(TIGHT)
    assert not r["ok"] and r["reason"] == "rule_manifest_unlogged"
    assert gov.halt_reason == "rules:rule_manifest_unlogged"


# ---- Rekor -----------------------------------------------------------------

@pytest.fixture
def rekor():
    return FakeRekor()


@pytest.fixture(scope="module")
def akey():
    return AnchorSigningKey.generate()


def test_anchored_manifest_verifies_at_restart(site, rekor, akey):
    v = rekor_rule_proof_verifier(akey.public_pem, rekor.pub_pem)
    gov = site.boot(verifier=v)
    r = site.stack.haven.anchor_rule_manifest(akey, RekorClient("https://rekor.test", opener=rekor))
    assert r["ok"] and r["rules_anchored"] and gov.rules_anchored
    [(_, _, doc)] = rekor.requests
    assert doc["spec"]["data"]["hash"]["value"] == BASE.hash   # only the digest goes to Rekor
    gov = site.boot(verifier=v)
    assert gov.healthy and gov.rules_anchored
    # A rotation is unanchored until anchored again:
    site.stack.haven.rotate_rules(TIGHT)
    assert not gov.rules_anchored
    gov = site.boot(TIGHT, verifier=v)
    assert gov.healthy and not gov.rules_anchored


def test_proof_that_does_not_verify_at_restart_halts(site, rekor, akey):
    site.boot(verifier=rekor_rule_proof_verifier(akey.public_pem, rekor.pub_pem))
    assert site.stack.haven.anchor_rule_manifest(akey, RekorClient("https://rekor.test", opener=rekor))["ok"]
    other = AnchorSigningKey.generate()
    gov = site.boot(verifier=rekor_rule_proof_verifier(other.public_pem, rekor.pub_pem))
    assert gov.halt_reason == "rules:proof_invalid"
    assert site.govern("p1")["decision"] == "BLOCK"
    gov = site.boot(verifier=None)
    assert gov.halt_reason == "rules:proof_unverifiable"


def test_bad_receipt_is_refused_and_not_logged(site, rekor, akey):
    gov = site.boot(verifier=rekor_rule_proof_verifier(akey.public_pem, rekor.pub_pem))
    receipt = RekorClient("https://rekor.test", opener=rekor).submit(
        __import__("governed_stack.rekor_anchor", fromlist=["x"]).build_hashedrekord(BASE.hash, akey))
    bad = copy.deepcopy(receipt)
    bad["integratedTime"] += 1
    assert not site.stack.haven.attach_rule_manifest_proof(BASE.hash, bad)["ok"]
    assert not site.stack.haven.attach_rule_manifest_proof(TIGHT.hash, receipt)["ok"]
    assert [r["haven_rules"] for r in site.rules_rows()] == ["manifest"]
    assert not gov.rules_anchored
    assert site.stack.haven.attach_rule_manifest_proof(BASE.hash, receipt)["ok"]
    assert gov.rules_anchored


def test_rekor_down_leaves_rules_unanchored(site, rekor, akey):
    rekor.down = True
    gov = site.boot(verifier=rekor_rule_proof_verifier(akey.public_pem, rekor.pub_pem))
    r = site.stack.haven.anchor_rule_manifest(akey, RekorClient("https://rekor.test", opener=rekor))
    assert not r["ok"] and r["reason"] == "rekor_error" and not gov.rules_anchored and gov.healthy


# ---- the real receipt from rekor.sigstore.dev ---------------------------------

def _live():
    return (json.loads((FIX / "receipt.json").read_text()), (FIX / "anchor_pub.pub").read_bytes(),
            RuleManifest.from_json(json.loads((FIX / "manifest.json").read_text())))


def test_live_rule_manifest_receipt_verifies_offline_against_the_pinned_key():
    receipt, pub, m = _live()
    v = rekor_rule_proof_verifier(pub)                         # pinned rekor.sigstore.dev key
    assert v(m.hash, receipt) is True
    assert receipt["logID"] == "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"


@pytest.mark.parametrize("mutate", [
    lambda r: r["inclusionProof"]["hashes"].__setitem__(0, "00" * 32),
    lambda r: r.__setitem__("integratedTime", r["integratedTime"] + 1),
    lambda r: r.__setitem__("logIndex", r["logIndex"] + 1),
    lambda r: r["inclusionProof"].__setitem__("checkpoint", r["inclusionProof"]["checkpoint"].replace("\n", "\nX", 1)),
    lambda r: r.__setitem__("signedEntryTimestamp", r["signedEntryTimestamp"][:-4] + "AAA="),
    lambda r: r.pop("body"),
])
def test_live_receipt_tampering_is_refused(mutate):
    receipt, pub, m = _live()
    r = copy.deepcopy(receipt)
    mutate(r)
    assert rekor_rule_proof_verifier(pub)(m.hash, r) is False


def test_live_receipt_for_another_hash_or_key_is_refused():
    receipt, pub, m = _live()
    assert rekor_rule_proof_verifier(pub)("ab" * 32, receipt) is False
    assert rekor_rule_proof_verifier(AnchorSigningKey.generate().public_pem)(m.hash, receipt) is False


def test_verifier_that_raises_refuses(monkeypatch):
    import governed_stack.rekor_anchor as ra
    receipt, pub, m = _live()

    def boom(*a, **k):
        raise RuntimeError("bug")
    monkeypatch.setattr(ra, "verify_receipt", boom)
    assert rekor_rule_proof_verifier(pub)(m.hash, receipt) is False
