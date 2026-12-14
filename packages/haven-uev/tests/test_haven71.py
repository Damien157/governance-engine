"""haven-uev on evidence from GovernedStack + the haven-core gate of #71.

Genuine rows come from the real stack and governor. Defects are simulated by
writing validly signed rows with chosen content (a buggy or compromised gate
holding the audit key), the same way the engine-only tests do."""
from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

ROOT = Path(__file__).resolve().parents[3]
for p in (ROOT / "packages" / "haven-core" / "src", ROOT / "haven2" / "src",
          ROOT / "imprint" / "src", ROOT / "hais", ROOT, ROOT / "src"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

haven_core = pytest.importorskip("haven_core")
if not hasattr(haven_core, "Governor"):  # pragma: no cover - another haven_core on the path
    pytest.skip("needs the #71 haven-core (Governor)", allow_module_level=True)

from certified_governance_unified import CryptoEngine  # noqa: E402, I001  (order depends on whether #71 is present)
from haven_core import HUMAN, Assessment, Governor, IdentityAuthority, TrustStore  # noqa: E402
from haven_core.example_rules import example_ruleset  # noqa: E402
from haven_uev import AuditKey, PolicyRegistry, TrustInputs, assess, load  # noqa: E402

from governed_stack import GovernedStack  # noqa: E402
from governed_stack.haven_gate import HavenGate  # noqa: E402

logging.disable(logging.CRITICAL)
GOOD = Assessment(risk=0.01, legality=1.0, safety=1.0, confidence=1.0)
READ = {"action": "read_file", "payload": {"path": "notes.txt"}}
NEVER = {"action": "disable_tracking", "payload": {}}


class H:
    def __init__(self, tmp: Path):
        self.db = str(tmp / "a.db")
        self.crypto = CryptoEngine(private_key_path=str(tmp / "k.pem"))
        self.ids = IdentityAuthority(b"k" * 32)
        self.trust = TrustStore()
        self.trust.set("agent-1", 1.0)
        self.gov = Governor(example_ruleset(), self.ids, lambda p, i: GOOD, trust=self.trust)
        self.stack = GovernedStack(config={"db_path": self.db, "signing_key_path": self.db + ".pem",
                                           "log_level": 40}, crypto=self.crypto, haven_governor=self.gov)
        self.cred = self.ids.issue("agent-1", "team-a")
        self.human = self.ids.issue("alice", "alice", HUMAN)
        self.tok = self.stack.issue_token("alice", "user")
        self.entry: Dict[str, Any] = {}

    def govern(self, intent, pid):
        e = asyncio.run(self.stack.govern(intent, self.tok, haven={
            "credential": self.cred, "domain": "logistics", "proposal_id": pid}))
        self.entry[pid] = e
        return e

    def execute(self, pid, intent=READ):
        return self.stack.haven.begin_execution(pid, self.cred, HavenGate.content_for(intent))

    def gate_row(self, pid) -> Dict[str, Any]:
        rid = self.entry[pid]["haven"]["audit_entry_id"]
        r = self.stack.engine.storage.conn.execute(
            "SELECT metadata FROM audit_log WHERE id = ?", (rid,)).fetchone()
        return json.loads(r[0])

    def craft(self, kind: str, summary: Dict[str, Any], decision: str) -> str:
        return self.stack.engine.storage.log_decision(
            intent=summary, decision=decision, result=kind, verification_score=0.0,
            risk_signal=0.0, anomaly_signal=0.0, policy_reasons=[], metadata=summary,
            engine_version="haven-core 0.2.0", enqueue_review=False)

    def step(self, op, pid, ok=True, **over):
        g = self.gate_row(pid)
        s = {"haven_lifecycle": op, "proposal_id": pid, "ok": ok, "state": "X", "reason": "crafted",
             "ruleset_hash": g["ruleset_hash"], "ruleset_version": g["ruleset_version"],
             "store_id": g["store_id"], "store_generation": g["store_generation"]}
        s.update(over)
        return self.craft("haven_lifecycle", s, "ALLOW" if ok else "BLOCK")

    def registry(self, **over) -> PolicyRegistry:
        c = self.stack.engine.config
        doc: Dict[str, Any] = {
            "engine_thresholds": [{"integrity_block_threshold": c["integrity_block_threshold"],
                                   "risk_block_threshold": c["risk_block_threshold"],
                                   "risk_review_threshold": c["risk_review_threshold"],
                                   "flow_review_utilization": 0.9,
                                   # rule v3 rows record the effective voucher ceiling (#90)
                                   "voucher_risk_ceiling": self.stack.engine._voucher_risk_ceiling()}],
            "haven_ruleset_hashes": [example_ruleset().hash],
            "approver_roles": ["reviewer"],
        }
        doc.update(over)
        return PolicyRegistry.from_json(doc)

    def check(self, **over):
        t = TrustInputs(audit_keys=[AuditKey.from_pem(self.crypto.public_pem)],
                        policy=over.pop("policy", self.registry()))
        rep = assess(load(self.db), t)
        return {c["id"]: c for c in rep["checks"]}


@pytest.fixture()
def h(tmp_path):
    w = H(tmp_path)
    assert w.govern(READ, "p1")["decision"] == "ALLOW"
    assert w.execute("p1")["ok"]
    w.trust.set("agent-1", 0.1)
    assert w.govern(READ, "p2")["decision"] == "REVIEW"
    assert w.stack.haven.approve("p2", w.human)["ok"]
    assert w.execute("p2")["ok"]
    w.trust.set("agent-1", 1.0)
    assert w.govern(NEVER, "p3")["decision"] == "BLOCK"
    yield w
    w.stack.engine.storage.close()


def codes(c, cid):
    return set(c[cid]["codes"])


# --- genuine evidence -------------------------------------------------------------

def test_genuine_haven_evidence(h: H):
    c = h.check()
    assert c["UEV-01"]["status"] == "PASS"
    assert c["UEV-05"]["status"] == "PASS", c["UEV-05"]
    assert c["UEV-06"]["status"] == "PASS", c["UEV-06"]
    assert c["UEV-05"]["stats"]["haven_gate_rows"] == 3
    assert c["UEV-06"]["stats"]["haven_manifests"] == 1
    assert c["UEV-10"]["stats"]["haven_executions"] == 2
    # Approvals happened but haven rows don't name the approver: honest INDETERMINATE.
    assert c["UEV-10"]["status"] == "INDETERMINATE" and not c["UEV-10"]["codes"]
    assert any("approver" in m for m in c["UEV-10"]["missing_evidence"])


def test_refused_steps_do_not_count(h: H):
    assert not h.execute("p3", NEVER)["ok"]           # BLOCKed proposal: refused, logged ok=False
    assert not h.stack.haven.approve("p1", h.cred)["ok"]
    c = h.check()
    assert not codes(c, "UEV-10")


def test_no_haven_rulesets_in_registry_is_not_a_pass(h: H):
    c = h.check(policy=h.registry(haven_ruleset_hashes=[]))
    assert c["UEV-06"]["status"] == "INDETERMINATE"


# --- UEV-05 -----------------------------------------------------------------------------

def test_gate_row_looser_than_tighten_rule(h: H):
    g = dict(h.gate_row("p3"), stack_decision="BLOCK", haven_decision="ALLOW", final_decision="ALLOW")
    h.craft("haven_gate", g, "ALLOW")
    assert "DECISION_LOOSER_THAN_RULE" in codes(h.check(), "UEV-05")


def test_gate_row_dropping_haven_block(h: H):
    g = dict(h.gate_row("p3"), final_decision="ALLOW")     # haven said BLOCK
    h.craft("haven_gate", g, "ALLOW")
    assert "DECISION_LOOSER_THAN_RULE" in codes(h.check(), "UEV-05")


def test_gate_row_pointing_nowhere(h: H):
    h.craft("haven_gate", dict(h.gate_row("p1"), proposal_id="p9", haven_for="no-such-row"), "ALLOW")
    assert "HAVEN_LINK_INVALID" in codes(h.check(), "UEV-05")


def test_gate_row_misreporting_the_stack_decision(h: H):
    assert h.govern({"action": "shell", "payload": {"command": "rm -rf /"}}, "p0")["decision"] == "BLOCK"
    blocked = h.entry["p0"]["entry_id"]                    # the stack's own BLOCK row
    row = h.stack.engine.storage.conn.execute(
        "SELECT decision FROM audit_log WHERE id = ?", (blocked,)).fetchone()[0]
    assert row == "BLOCK"
    g = dict(h.gate_row("p1"), proposal_id="p8", haven_for=blocked, stack_decision="ALLOW")
    h.craft("haven_gate", g, "ALLOW")
    assert "HAVEN_LINK_INVALID" in codes(h.check(), "UEV-05")


# --- UEV-06 -----------------------------------------------------------------------------

def test_decision_under_an_unpublished_rule_set(h: H):
    h.craft("haven_gate", dict(h.gate_row("p1"), proposal_id="p7", ruleset_hash="a" * 64), "ALLOW")
    c = h.check()
    assert "POLICY_NOT_MANIFESTED" in codes(c, "UEV-06")
    assert "POLICY_UNKNOWN" in codes(c, "UEV-06")


def test_rule_set_not_in_trusted_registry(h: H):
    c = h.check(policy=h.registry(haven_ruleset_hashes=["b" * 64]))
    assert "POLICY_UNKNOWN" in codes(c, "UEV-06")


def test_haven_rule_set_not_in_force_then(h: H):
    import time
    c = h.check(policy=h.registry(haven_ruleset_hashes=[
        {"value": example_ruleset().hash, "valid_from": time.time() + 3600}]))
    assert "POLICY_NOT_EFFECTIVE" in codes(c, "UEV-06")


def test_forged_manifest(h: H):
    m = {"schema": "haven-rule-manifest-1", "version": 2, "hash": "c" * 64,
         "prev_hash": example_ruleset().hash, "snapshot": "{}"}
    h.craft("haven_rules", {"haven_rules": "manifest", "why": "rotate_rules", "manifest": m}, "ALLOW")
    assert "HAVEN_MANIFEST_INVALID" in codes(h.check(), "UEV-06")


def test_manifest_not_linked_to_its_predecessor(h: H):
    snap = "{\"x\":1}"
    import hashlib
    m = {"schema": "haven-rule-manifest-1", "version": 2,
         "hash": hashlib.sha256(snap.encode()).hexdigest(), "prev_hash": "d" * 64, "snapshot": snap}
    h.craft("haven_rules", {"haven_rules": "manifest", "why": "rotate_rules", "manifest": m}, "ALLOW")
    assert "HAVEN_MANIFEST_INVALID" in codes(h.check(), "UEV-06")


# --- UEV-10 -----------------------------------------------------------------------------

def test_second_execution_of_one_proposal(h: H):
    h.step("begin_execution", "p1")
    assert "EXECUTION_DUPLICATE" in codes(h.check(), "UEV-10")


def test_execution_of_a_blocked_proposal(h: H):
    h.step("begin_execution", "p3")
    assert "EXECUTION_UNAUTHORIZED" in codes(h.check(), "UEV-10")


def test_execution_of_a_review_without_approval(h: H):
    h.trust.set("agent-1", 0.1)
    assert h.govern(READ, "p4")["decision"] == "REVIEW"
    h.step("begin_execution", "p4")
    assert "EXECUTION_UNAUTHORIZED" in codes(h.check(), "UEV-10")


def test_approval_of_a_blocked_proposal(h: H):
    h.step("approve", "p3")
    assert "APPROVAL_OVERRODE_BLOCK" in codes(h.check(), "UEV-10")


def test_approval_of_a_proposal_that_needed_none(h: H):
    h.step("approve", "p1")
    assert "APPROVAL_INVALID" in codes(h.check(), "UEV-10")


def test_execution_after_revocation(h: H):
    assert h.govern(READ, "p5")["decision"] == "ALLOW"
    assert h.stack.haven.revoke("p5", "incident")["ok"]
    assert not h.execute("p5")["ok"]                       # the real governor refuses
    h.step("begin_execution", "p5")                        # a forged success
    assert "EXECUTION_AFTER_REVOKE" in codes(h.check(), "UEV-10")


def test_execution_under_a_changed_rule_set(h: H):
    assert h.govern(READ, "p6")["decision"] == "ALLOW"
    h.step("begin_execution", "p6", ruleset_hash="e" * 64)
    assert "APPROVAL_INVALID" in codes(h.check(), "UEV-10")


def test_execution_with_no_verdict(h: H):
    h.craft("haven_lifecycle", {"haven_lifecycle": "begin_execution", "proposal_id": "ghost",
                                "ok": True, "state": "EXECUTING", "reason": "x",
                                "ruleset_hash": example_ruleset().hash, "ruleset_version": "example-1",
                                "store_id": None, "store_generation": 0}, "ALLOW")
    assert "EXECUTION_WITHOUT_DECISION" in codes(h.check(), "UEV-10")


def test_registry_rejects_bad_haven_hashes():
    from haven_uev.trust import TrustInputError
    with pytest.raises(TrustInputError):
        PolicyRegistry.from_json({"haven_ruleset_hashes": ["xyz"]})


def test_sql_prefilter_never_hides_a_haven_row(h: H, monkeypatch):
    """The Haven passes read through a SQL pre-filter for speed. With the
    filter switched off the results must be identical, on genuine and on
    forged evidence."""
    import haven_uev.haven as hv
    h.step("begin_execution", "p1")                       # a defect to find
    h.craft("haven_gate", dict(h.gate_row("p3"), final_decision="ALLOW"), "ALLOW")
    with_filter = h.check()
    monkeypatch.setattr(hv, "HAVEN_WHERE", None)
    without = h.check()
    for cid in ("UEV-05", "UEV-06", "UEV-10"):
        assert with_filter[cid]["codes"] == without[cid]["codes"], cid
        assert with_filter[cid]["findings"] == without[cid]["findings"], cid
