"""Rule manifests: the rule-set history that stops a restart from loading looser rules."""
import dataclasses
import json

import pytest
from conftest import GOOD, KEY, Clock

from haven_core import (
    ALLOW, BLOCK, Governor, IdentityAuthority, RuleManifest, TrustStore, ruleset_from_snapshot,
    ruleset_snapshot,
)
from haven_core.core import HIGH_STAKES_KEYWORDS, sha256_hex
from haven_core.example_rules import example_ruleset


def variant(version, **changes):
    base = example_ruleset(version)
    doms = tuple(dataclasses.replace(d, **changes) for d in base.domains)
    return type(base)(version, doms, trace=base.trace)


BASE = example_ruleset()
TIGHT = variant("tight", max_risk=0.01)
TIGHTER = variant("tighter", max_risk=0.001)


def gov(rules=BASE, verifier=None):
    ids = IdentityAuthority(KEY)
    t = TrustStore()
    t.set("agent-1", 1.0)
    g = Governor(rules, ids, lambda p, i: GOOD, trust=t, clock=Clock(), rule_proof_verifier=verifier)
    return g, ids.issue("agent-1", "team-a")


def row(m, **over):
    d = m.to_json()
    d.update(over)
    return {"haven_rules": "manifest", "manifest": d}


def history(*rulesets):
    out, prev, v = [], None, 0
    for rs in rulesets:
        v += 1
        m = RuleManifest.for_rules(rs, v, prev)
        out.append(m)
        prev = m.hash
    return out


def ok_eval(g, a1, pid="p1"):
    from haven_core import Proposal
    return g.evaluate(a1, Proposal(pid, "logistics", "ship_parcel", {"n": pid})).decision


# ---- manifest basics --------------------------------------------------------

def test_genesis_manifest_matches_the_ruleset_hash():
    g, _ = gov()
    m = g.rule_manifest
    assert (m.version, m.prev_hash) == (1, None)
    assert m.hash == BASE.hash == sha256_hex(m.snapshot)
    assert m.snapshot == ruleset_snapshot(BASE)
    assert ruleset_from_snapshot(m.snapshot).hash == BASE.hash


def test_rotation_appends_a_linked_manifest():
    g, _ = gov()
    assert g.rotate_rules(TIGHT).ok
    a, b = g.rule_manifests
    assert (b.version, b.prev_hash, b.hash) == (2, a.hash, TIGHT.hash)
    assert not g.rules_anchored


def test_refused_rotation_appends_nothing():
    g, _ = gov(TIGHT)
    assert not g.rotate_rules(BASE).ok
    assert len(g.rule_manifests) == 1


def test_manifest_json_round_trips():
    m = RuleManifest.for_rules(BASE, 3, "ab" * 32)
    assert RuleManifest.from_json(json.loads(json.dumps(m.to_json()))) == m


# ---- start-up check against the chain ---------------------------------------

def test_empty_chain_gives_genesis_to_log():
    g, a1 = gov()
    new = g.replay_rule_manifests([])
    assert [m.version for m in new] == [1] and new[0].prev_hash is None and g.healthy


def test_same_rules_as_the_last_manifest_is_fine():
    g, a1 = gov(TIGHT)
    assert g.replay_rule_manifests([row(m) for m in history(BASE, TIGHT)]) == []
    assert g.healthy and g.rule_manifest.version == 2 and ok_eval(g, a1) == ALLOW


def test_looser_rules_at_restart_halt():
    """Gap #1: rotated to TIGHT, restarted with the original BASE."""
    g, a1 = gov(BASE)
    assert g.replay_rule_manifests([row(m) for m in history(BASE, TIGHT)]) is None
    assert g.halt_reason == "rules:rules_looser_than_manifest"
    assert ok_eval(g, a1) == BLOCK


def test_tighter_rules_at_restart_are_a_logged_rotation():
    g, a1 = gov(TIGHTER)
    h = history(BASE, TIGHT)
    [m] = g.replay_rule_manifests([row(x) for x in h])
    assert (m.version, m.prev_hash, m.hash) == (3, h[-1].hash, TIGHTER.hash)
    assert g.healthy and g.rule_manifest == m


@pytest.mark.parametrize("over,why", [
    ({"prev_hash": "ab" * 32}, "broken_link"),
    ({"prev_hash": None}, "genesis_has_prev_hash"),
    ({"version": 1}, "version_not_increasing"),
    ({"version": 0}, "manifest_malformed"),
    ({"version": True}, "manifest_malformed"),
    ({"version": "2"}, "manifest_malformed"),
    ({"hash": "AB" * 32}, "manifest_malformed"),
    ({"snapshot": "{}"}, "manifest_malformed"),                     # does not hash to the hash
    ({"extra": 1}, "manifest_malformed"),
    ({"schema": "x"}, "manifest_malformed"),
])
def test_bad_second_manifest_halts(over, why):
    g, a1 = gov(TIGHT)
    a, b = history(BASE, TIGHT)
    if over.get("prev_hash", 0) is None:
        why = "broken_link"           # a second genesis does not link to the first
    assert g.replay_rule_manifests([row(a), row(b, **over)]) is None
    assert g.halt_reason == f"rules:{why}" and ok_eval(g, a1) == BLOCK


def test_genesis_with_prev_hash_halts():
    g, _ = gov()
    m = RuleManifest.for_rules(BASE, 1, "ab" * 32)
    assert g.replay_rule_manifests([row(m)]) is None
    assert g.halt_reason == "rules:genesis_has_prev_hash"


def test_version_going_down_halts():
    g, _ = gov(TIGHT)
    a = RuleManifest.for_rules(BASE, 5, None)
    b = RuleManifest.for_rules(TIGHT, 4, a.hash)
    assert g.replay_rule_manifests([row(a), row(b)]) is None
    assert g.halt_reason == "rules:version_not_increasing"


def test_version_gaps_are_allowed():
    g, _ = gov(TIGHT)
    a = RuleManifest.for_rules(BASE, 1, None)
    b = RuleManifest.for_rules(TIGHT, 7, a.hash)
    assert g.replay_rule_manifests([row(a), row(b)]) == [] and g.healthy


def test_a_loosening_inside_the_history_halts():
    g, _ = gov(BASE)
    assert g.replay_rule_manifests([row(m) for m in history(TIGHT, BASE)]) is None
    assert g.halt_reason == "rules:manifest_loosened"


def test_a_snapshot_edited_with_a_matching_hash_still_must_parse():
    g, _ = gov()
    snap = json.dumps({"schema": "haven-ruleset-1"})
    m = RuleManifest(1, sha256_hex(snap), snap, None)
    assert g.replay_rule_manifests([row(m)]) is None
    assert g.halt_reason == "rules:snapshot_unusable"


@pytest.mark.parametrize("entry", [None, "x", {"haven_rules": "other"}, {"haven_rules": "manifest"}])
def test_malformed_rows_halt(entry):
    g, _ = gov()
    assert g.replay_rule_manifests([entry]) is None
    assert g.halt_reason == "rules:manifest_malformed"


def test_unreadable_entries_halt():
    def boom():
        raise RuntimeError("io")
        yield
    g, _ = gov()
    assert g.replay_rule_manifests(boom()) is None
    assert g.halt_reason == "rules:manifest_replay_error"


# ---- snapshot scheme --------------------------------------------------------

def _snap_with(**over):
    d = json.loads(ruleset_snapshot(BASE))
    d.update(over)
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def test_older_shorter_keyword_list_is_accepted_and_compared_strictly():
    snap = _snap_with(high_stakes_keywords=sorted(HIGH_STAKES_KEYWORDS - {"strike"}))
    assert ruleset_from_snapshot(snap).hash == BASE.hash
    g, _ = gov(BASE)
    m = RuleManifest(1, sha256_hex(snap), snap, None)
    [new] = g.replay_rule_manifests([row(m)])          # same limits, new hash: logged as a rotation
    assert new.prev_hash == m.hash and g.healthy


@pytest.mark.parametrize("over", [
    {"high_stakes_keywords": sorted(HIGH_STAKES_KEYWORDS | {"zap"})},  # code screens less than the manifest
    {"action_match": "exact-label-0"},
])
def test_snapshot_from_a_stricter_or_other_scheme_halts(over):
    snap = _snap_with(**over)
    g, _ = gov()
    assert g.replay_rule_manifests([row(RuleManifest(1, sha256_hex(snap), snap, None))]) is None
    assert g.halt_reason == "rules:snapshot_unusable"


# ---- Rekor proofs (verifier injected; the gate supplies the real one) ------

def test_absent_proof_is_allowed_but_unanchored():
    g, _ = gov(verifier=lambda h, r: True)
    g.replay_rule_manifests([row(m) for m in history(BASE)])
    assert g.healthy and not g.rules_anchored


def test_good_proof_marks_anchored():
    seen = []
    g, _ = gov(verifier=lambda h, r: seen.append((h, r)) or r == {"ok": h})
    [m] = history(BASE)
    g.replay_rule_manifests([row(m), {"haven_rules": "proof", "hash": m.hash, "receipt": {"ok": m.hash}}])
    assert g.healthy and g.rules_anchored and seen == [(m.hash, {"ok": m.hash})]


def test_proof_embedded_in_the_manifest_is_checked_too():
    g, _ = gov(verifier=lambda h, r: False)
    [m] = history(BASE)
    assert g.replay_rule_manifests([row(m, rekor_proof={"x": 1})]) is None
    assert g.halt_reason == "rules:proof_invalid"


@pytest.mark.parametrize("verifier,receipt,hash_,why", [
    (lambda h, r: False, {}, None, "proof_invalid"),
    (lambda h, r: 1, {}, None, "proof_invalid"),                  # truthy is not True
    (None, {}, None, "proof_unverifiable"),
    (lambda h, r: True, {}, "cd" * 32, "proof_for_unknown_manifest"),
])
def test_bad_proofs_halt(verifier, receipt, hash_, why):
    g, a1 = gov(verifier=verifier)
    [m] = history(BASE)
    entries = [row(m), {"haven_rules": "proof", "hash": hash_ or m.hash, "receipt": receipt}]
    assert g.replay_rule_manifests(entries) is None
    assert g.halt_reason == f"rules:{why}" and ok_eval(g, a1) == BLOCK


def test_proof_for_an_older_manifest_does_not_anchor_the_current_one():
    g, _ = gov(TIGHT, verifier=lambda h, r: True)
    a, b = history(BASE, TIGHT)
    g.replay_rule_manifests([row(a), {"haven_rules": "proof", "hash": a.hash, "receipt": {}}, row(b)])
    assert g.healthy and not g.rules_anchored


def test_verify_rule_proof_needs_a_verifier_and_a_known_hash():
    g, _ = gov()
    assert not g.verify_rule_proof(BASE.hash, {})
    g2, _ = gov(verifier=lambda h, r: True)
    assert g2.verify_rule_proof(BASE.hash, {}) and not g2.verify_rule_proof("ab" * 32, {})


def test_bad_verifier_type_refused():
    with pytest.raises(ValueError):
        gov(verifier="yes")
