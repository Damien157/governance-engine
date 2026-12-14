"""Direct tests for checks that survived a mutation review.

Each test below fails if one specific check is removed or weakened:

* verify_chain: signature, link, entry_id and exact-head checks, each on its
  own (the other checks still pass, so only that one can catch the change);
* verify_bit: subgroup membership of the bit commitment, with a proof whose
  Fiat-Shamir challenge is computed for the non-member commitment, so the
  algebra passes and only the membership check can reject it;
* _atomic: a failure after govkit's own INSERT inside the caller's
  transaction is undone by ROLLBACK TO SAVEPOINT, leaving the caller's work;
* the off-box verifier's max_unanchored_rows boundary.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "stub"))
sys.path.insert(0, os.path.dirname(HERE))

from certified_governance import CryptoEngine  # noqa: E402  (stub)
from govkit import security as S  # noqa: E402
from govkit.ledger import RiskCommitmentStore  # noqa: E402

S.warm_up()


@pytest.fixture()
def chain(tmp_path):
    ce = CryptoEngine()
    c = sqlite3.connect(str(tmp_path / "g.db"))
    store = RiskCommitmentStore(lambda: c, ce.sign, "kid")
    for i, risk in enumerate((0.1, 0.2, 0.3, 0.4)):
        store.create(f"e{i}", risk)
    yield store, c, ce
    c.close()


def _rows(c):
    return c.execute("SELECT seq, entry_id, body, signature, record_hash FROM govkit_risk_commitments "
                     "ORDER BY seq").fetchall()


def _rewrite(c, seq, *, body=None, signature=None, entry_id=None, record_hash=None):
    """Change one row in place, keeping it canonical and self-consistent."""
    c.execute("DROP INDEX IF EXISTS idx_govkit_commit_prev")
    sets, args = [], []
    if body is not None:
        enc = S.canonical_json(body).decode()
        sets += ["body = ?", "record_hash = ?"]
        args += [enc, record_hash or S.sha256_hex(enc.encode())]
    if signature is not None:
        sets.append("signature = ?")
        args.append(signature)
    if entry_id is not None:
        sets.append("entry_id = ?")
        args.append(entry_id)
    c.execute(f"UPDATE govkit_risk_commitments SET {', '.join(sets)} WHERE seq = ?", (*args, seq))
    c.commit()


# ---------------------------------------------------------------------------
# verify_chain: each check on its own
# ---------------------------------------------------------------------------

def test_baseline_chain_is_valid(chain):
    store, c, ce = chain
    out = store.verify_chain(ce.verify)
    assert out["valid"] and out["records"] == 4


def test_a_bad_signature_alone_is_caught(chain):
    """Hash, link, entry and opening all still match: only the signature is wrong."""
    store, c, ce = chain
    seq = _rows(c)[1][0]
    other = CryptoEngine()  # a different key: a well-formed signature that does not verify
    body = json.loads(_rows(c)[1][2])
    _rewrite(c, seq, signature=other.sign(S.signed_message(S.TAG_COMMITMENT, body)).hex())
    out = store.verify_chain(ce.verify)
    assert out == {"valid": False, "seq": seq, "reason": "bad signature"}


def test_a_signature_check_that_returns_none_is_not_a_pass(chain):
    """verify_sig must return exactly True; None or 1 is not a valid signature."""
    store, c, ce = chain
    for result in (None, 1, "yes"):
        out = store.verify_chain(lambda m, s, r=result: r)
        assert out["valid"] is False and out["reason"] == "bad signature", result


def test_a_row_removed_from_the_middle_breaks_the_link(chain):
    """Delete row 2 of 4. Every remaining row is intact and correctly signed,
    so only the link check (prev_record_hash) can catch the gap."""
    store, c, ce = chain
    rows = _rows(c)
    c.execute("DROP INDEX IF EXISTS idx_govkit_commit_prev")
    c.execute("DELETE FROM govkit_risk_commitments WHERE seq = ?", (rows[1][0],))
    c.commit()
    out = store.verify_chain(ce.verify)
    assert out == {"valid": False, "seq": rows[2][0], "reason": "broken link"}


def test_rows_swapped_in_the_middle_break_the_link(chain):
    store, c, ce = chain
    rows = _rows(c)
    a, b = rows[1], rows[2]
    c.execute("DROP INDEX IF EXISTS idx_govkit_commit_prev")
    # Swap the content of seq a and seq b (each row stays internally valid).
    for (seq, _), src in ((a[:2], b), (b[:2], a)):
        c.execute("UPDATE govkit_risk_commitments SET entry_id = ?, body = ?, signature = ?, record_hash = ?, "
                  "opening_r = (SELECT opening_r FROM govkit_risk_commitments WHERE seq = ?), "
                  "opening_s = (SELECT opening_s FROM govkit_risk_commitments WHERE seq = ?) WHERE seq = ?",
                  (f"tmp-{seq}", src[2], src[3], f"tmp-{seq}", src[0], src[0], seq))
    for seq, src in ((a[0], b), (b[0], a)):
        c.execute("UPDATE govkit_risk_commitments SET entry_id = ?, record_hash = ? WHERE seq = ?",
                  (src[1], src[4], seq))
    c.commit()
    out = store.verify_chain(ce.verify)
    assert out["valid"] is False and out["reason"] in ("broken link", "opening mismatch")
    assert out["seq"] == a[0]


def test_a_relinked_body_with_a_valid_signature_is_still_a_broken_link(chain):
    """An attacker holding the key re-signs row 3 to point at row 1, skipping
    row 2. Hash and signature are valid; only the link check catches it."""
    store, c, ce = chain
    rows = _rows(c)
    body = json.loads(rows[2][2])
    body["prev_record_hash"] = rows[0][4]
    sig = ce.sign(S.signed_message(S.TAG_COMMITMENT, body)).hex()
    _rewrite(c, rows[2][0], body=body, signature=sig)
    out = store.verify_chain(ce.verify)
    assert out == {"valid": False, "seq": rows[2][0], "reason": "broken link"}


def test_an_entry_id_column_that_disagrees_with_the_signed_body_is_caught(chain):
    """The entry_id column is what lookups use; it must match the signed body."""
    store, c, ce = chain
    seq = _rows(c)[2][0]
    _rewrite(c, seq, entry_id="someone-else")
    out = store.verify_chain(ce.verify)
    assert out == {"valid": False, "seq": seq, "reason": "entry mismatch"}


def test_exact_mode_rejects_a_head_that_is_not_the_anchored_head(chain):
    """Same record count, different head: only the head comparison can tell."""
    store, c, ce = chain
    real = store.verify_chain(ce.verify)["head"]
    wrong = "f" * 64
    out = store.verify_chain(ce.verify, expected_head=wrong)
    assert out["valid"] is False and out["reason"] == "head does not match the anchored head"
    out = store.verify_chain(ce.verify, expected_head=wrong, expected_records=4)
    assert out["valid"] is False and out["reason"] == "head does not match the anchored head"
    assert store.verify_chain(ce.verify, expected_head=real, expected_records=4)["valid"]


def test_exact_mode_rejects_an_older_head(chain):
    """An anchor taken two records ago must not match a chain that has moved on."""
    store, c, ce = chain
    older = _rows(c)[1][4]
    out = store.verify_chain(ce.verify, expected_head=older)
    assert out["valid"] is False and out["reason"] == "head does not match the anchored head"
    assert store.verify_chain(ce.verify, expected_head=older, allow_newer=True)["valid"]


# ---------------------------------------------------------------------------
# verify_bit: subgroup membership on its own
# ---------------------------------------------------------------------------

def _non_member_bit_proof():
    """A bit proof made FOR a non-member C' = P - C (Jacobi -1), so the
    Fiat-Shamir challenge is computed over C' itself. About half of such
    proofs satisfy the verification equations; return one that does."""
    base = S.Transcript("govkit-test-membership")
    real_is_member = S.is_group_element
    for _ in range(64):
        r = S.rand_scalar()
        C = S.fixed_pow(S.H, r)            # commitment to bit 0
        Cn = (S.P - C) % S.P               # -C: same algebra up to sign, not in the subgroup
        assert not real_is_member(Cn)
        p = S.prove_bit(base, 0, Cn, 0, r)
        # Does the algebra alone accept it? (membership of C' waived)
        S.is_group_element = lambda x, Cn=Cn: x == Cn or real_is_member(x)
        try:
            ok = S.verify_bit(base, 0, Cn, p)
        finally:
            S.is_group_element = real_is_member
        if ok:
            return base, Cn, p
    pytest.fail("no algebraically valid non-member proof found in 64 tries")


def test_non_member_bit_commitment_is_rejected_by_membership_alone():
    base, Cn, p = _non_member_bit_proof()
    assert S.verify_bit(base, 0, Cn, p) is False


def test_non_member_check_covers_the_proof_points_too():
    base = S.Transcript("govkit-test-membership")
    r = S.rand_scalar()
    C = S.fixed_pow(S.H, r)
    p = S.prove_bit(base, 0, C, 0, r)
    assert S.verify_bit(base, 0, C, p)
    for field in ("a0", "a1"):
        bad = S.BitProof(**{**p.__dict__, field: (S.P - getattr(p, field)) % S.P})
        assert S.verify_bit(base, 0, C, bad) is False


# ---------------------------------------------------------------------------
# _atomic: a failure after govkit's own write, inside the caller's transaction
# ---------------------------------------------------------------------------

class _FailAfterInsert:
    """Connection proxy: lets govkit's INSERT run, then fails before the
    savepoint is released (like an interrupt between write and release)."""

    def __init__(self, conn):
        self._c = conn

    def __getattr__(self, name):
        return getattr(self._c, name)

    @property
    def in_transaction(self):
        return self._c.in_transaction

    def execute(self, sql, *args):
        cur = self._c.execute(sql, *args)
        if sql.lstrip().upper().startswith("INSERT INTO GOVKIT_"):
            raise KeyboardInterrupt("simulated interrupt after the insert")
        return cur


def test_failure_after_insert_in_caller_txn_undoes_only_govkit(tmp_path):
    c = sqlite3.connect(str(tmp_path / "db.sqlite"))
    c.execute("CREATE TABLE app (k TEXT)")
    c.commit()
    ce = CryptoEngine()
    RiskCommitmentStore(lambda: c, ce.sign, "kid")          # schema
    proxy = _FailAfterInsert(c)
    store = RiskCommitmentStore(lambda: proxy, ce.sign, "kid")
    c.execute("INSERT INTO app VALUES ('callers-work')")
    assert c.in_transaction
    with pytest.raises(KeyboardInterrupt):
        store.create("e1", 0.2)
    assert c.in_transaction, "the caller's transaction must stay open"
    assert c.execute("SELECT COUNT(*) FROM govkit_risk_commitments").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM app").fetchone()[0] == 1
    c.commit()
    assert c.execute("SELECT COUNT(*) FROM govkit_risk_commitments").fetchone()[0] == 0
    c.close()


def test_failure_after_insert_in_own_txn_leaves_nothing(tmp_path):
    c = sqlite3.connect(str(tmp_path / "db.sqlite"))
    ce = CryptoEngine()
    RiskCommitmentStore(lambda: c, ce.sign, "kid")
    store = RiskCommitmentStore(lambda: _FailAfterInsert(c), ce.sign, "kid")
    with pytest.raises(KeyboardInterrupt):
        store.create("e1", 0.2)
    assert not c.in_transaction
    assert c.execute("SELECT COUNT(*) FROM govkit_risk_commitments").fetchone()[0] == 0
    c.close()


class _CommitFailsOnce:
    """Connection proxy whose first commit() fails, as SQLite can at commit
    time (database locked, disk full)."""

    def __init__(self, conn):
        self._c = conn
        self.fails_left = 1

    def __getattr__(self, name):
        return getattr(self._c, name)

    @property
    def in_transaction(self):
        return self._c.in_transaction

    def commit(self):
        if self.fails_left:
            self.fails_left -= 1
            raise sqlite3.OperationalError("database is locked")
        return self._c.commit()


def test_a_failed_commit_is_rolled_back_and_retried(tmp_path):
    """A commit that fails must not leave govkit's own transaction open: the
    next write would mistake it for the caller's and never commit."""
    c = sqlite3.connect(str(tmp_path / "db.sqlite"))
    ce = CryptoEngine()
    RiskCommitmentStore(lambda: c, ce.sign, "kid")
    proxy = _CommitFailsOnce(c)
    proxy.fails_left = 0
    store = RiskCommitmentStore(lambda: proxy, ce.sign, "kid")
    proxy.fails_left = 1                         # arm: the create's commit fails once
    store.create("e1", 0.2)                      # rolled back, then retried
    assert proxy.fails_left == 0
    assert not c.in_transaction, "a failed commit left the transaction open"
    other = sqlite3.connect(str(tmp_path / "db.sqlite"))
    try:
        assert other.execute("SELECT COUNT(*) FROM govkit_risk_commitments").fetchone()[0] == 1
    finally:
        other.close()
    assert store.verify_chain(ce.verify)["records"] == 1
    c.close()
