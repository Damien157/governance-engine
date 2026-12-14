"""Unknown fields on a Rekor receipt are ignored, as governed_stack.rekor_anchor does.
Every signed or required field still has to verify."""
from __future__ import annotations

import copy
import json

import pytest
from conftest import ROOT_DIR
from cryptography.hazmat.primitives import serialization
from haven_uev.rekor import PROOF_FIELDS, RECEIPT_FIELDS, verify_receipt

from governed_stack import rekor_anchor as main_rekor

LIVE = ROOT_DIR / "tests" / "fixtures" / "rekor_live"
SIGSTORE_KEY = ROOT_DIR / "config" / "rekor" / "rekor.sigstore.dev.pub"


@pytest.fixture(scope="module")
def live():
    apem = (LIVE / "anchor_pub.pub").read_bytes()
    rpem = SIGSTORE_KEY.read_bytes()
    return (json.loads((LIVE / "receipt.json").read_text()), (LIVE / "head.txt").read_text().strip(),
            serialization.load_pem_public_key(apem), serialization.load_pem_public_key(rpem),
            apem, rpem)


def _uev(live, receipt, head="same"):
    rec, h, ak, rk, _, _ = live
    return verify_receipt(receipt, anchor_key=ak, rekor_key=rk, expected_head=h if head == "same" else head)


def _main(live, receipt, head="same"):
    rec, h, _, _, apem, rpem = live
    reasons, _ = main_rekor.verify_receipt(
        receipt, anchor_key=main_rekor.AnchorPublicKey(apem), rekor_public_pem=rpem,
        expected_digest=h if head == "same" else head)
    return reasons


def test_unknown_top_level_field_is_ignored(live):
    bad = copy.deepcopy(live[0])
    bad["extra"] = 1
    assert _uev(live, bad) == []
    bad["another"] = {"nested": [1, 2]}
    assert _uev(live, bad) == []


def test_unknown_field_inside_inclusion_proof_is_ignored(live):
    bad = copy.deepcopy(live[0])
    bad["inclusionProof"]["extra"] = "x"
    assert _uev(live, bad) == []


def test_extra_field_changes_nothing_that_is_signed(live):
    """The extra field does not mask tampering: every signed field still fails."""
    rec = live[0]
    changes = {
        "body": lambda r: r.__setitem__("body", r["body"][:-4] + ("AAAA" if r["body"][-4:] != "AAAA" else "BBBB")),
        "integratedTime": lambda r: r.__setitem__("integratedTime", r["integratedTime"] + 1),
        "logID": lambda r: r.__setitem__("logID", ("0" if r["logID"][0] != "0" else "1") + r["logID"][1:]),
        "logIndex": lambda r: r.__setitem__("logIndex", r["logIndex"] + 1),
        "uuid": lambda r: r.__setitem__("uuid", r["uuid"][:-1] + ("0" if r["uuid"][-1] != "0" else "1")),
        "signedEntryTimestamp": lambda r: r.__setitem__("signedEntryTimestamp", "AAAA"),
    }
    assert set(changes) == set(RECEIPT_FIELDS) - {"inclusionProof"}
    for name, change in changes.items():
        bad = copy.deepcopy(rec)
        bad["extra"] = 1
        change(bad)
        assert _uev(live, bad), name
        assert _main(live, bad), name
    proof = {
        "logIndex": lambda p: p.__setitem__("logIndex", p["logIndex"] + 1),
        "rootHash": lambda p: p.__setitem__("rootHash", ("0" if p["rootHash"][0] != "0" else "1") + p["rootHash"][1:]),
        "treeSize": lambda p: p.__setitem__("treeSize", p["treeSize"] + 1),
        "hashes": lambda p: p["hashes"].__setitem__(0, p["hashes"][0][::-1]),
        "checkpoint": lambda p: p.__setitem__("checkpoint", p["checkpoint"].replace("\n", "\n ", 1)),
    }
    assert set(proof) == set(PROOF_FIELDS)
    for name, change in proof.items():
        bad = copy.deepcopy(rec)
        bad["extra"] = 1
        change(bad["inclusionProof"])
        # logIndex in the proof is not signed by Rekor's SET; it feeds the Merkle path
        assert _uev(live, bad), name


def test_wrong_head_still_fails_with_extra_field(live):
    bad = copy.deepcopy(live[0])
    bad["extra"] = 1
    assert "entry_not_this_head" in _uev(live, bad, head="0" * 64)


@pytest.mark.parametrize("field", RECEIPT_FIELDS)
def test_missing_required_field_is_malformed(live, field):
    bad = copy.deepcopy(live[0])
    bad["extra"] = 1
    del bad[field]
    assert _uev(live, bad) == ["receipt_malformed"]


@pytest.mark.parametrize("field", PROOF_FIELDS)
def test_missing_required_proof_field_is_malformed(live, field):
    bad = copy.deepcopy(live[0])
    del bad["inclusionProof"][field]
    assert _uev(live, bad) == ["receipt_malformed"]


@pytest.mark.parametrize("bad_value", [None, 1, "x", [], [1]])
def test_wrong_type_receipt_or_proof_is_malformed(live, bad_value):
    assert _uev(live, bad_value) == ["receipt_malformed"]
    bad = copy.deepcopy(live[0])
    bad["inclusionProof"] = bad_value
    assert _uev(live, bad) == ["receipt_malformed"]


@pytest.mark.parametrize("field,value", [
    ("body", 5), ("body", None), ("integratedTime", "1"), ("integratedTime", True),
    ("logIndex", "1"), ("logID", 5), ("uuid", 5), ("signedEntryTimestamp", 5),
    ("signedEntryTimestamp", None),
])
def test_wrong_type_field_fails(live, field, value):
    bad = copy.deepcopy(live[0])
    bad["extra"] = 1
    bad[field] = value
    assert _uev(live, bad)


def test_agrees_with_main_on_pass_or_fail_for_each_probe_case(live):
    """The cross-check probe: same pass/fail as governed_stack.rekor_anchor (reason names differ)."""
    rec = live[0]

    def mut(f):
        r = copy.deepcopy(rec)
        f(r)
        return r

    def flip_hash(r):
        hs = r["inclusionProof"]["hashes"]
        hs[0] = hs[0][::-1]

    def cp_size(r):
        cp = r["inclusionProof"]["checkpoint"]
        r["inclusionProof"]["checkpoint"] = cp.replace(cp.split("\n")[1], str(int(cp.split("\n")[1]) + 1), 1)

    cases = {
        "genuine": (rec, "same"),
        "integratedTime+1": (mut(lambda r: r.__setitem__("integratedTime", r["integratedTime"] + 1)), "same"),
        "proof hash flipped": (mut(flip_hash), "same"),
        "wrong head": (rec, "0" * 64),
        "expected_head None": (rec, None),
        "treeSize+1": (mut(lambda r: r["inclusionProof"].__setitem__("treeSize", r["inclusionProof"]["treeSize"] + 1)), "same"),
        "logIndex+1": (mut(lambda r: r.__setitem__("logIndex", r["logIndex"] + 1)), "same"),
        "extra field": (mut(lambda r: r.__setitem__("extra", 1)), "same"),
        "checkpoint size edited": (mut(cp_size), "same"),
    }
    assert len(cases) == 9
    for name, (r, head) in cases.items():
        assert bool(_uev(live, r, head)) == bool(_main(live, r, head)), name
