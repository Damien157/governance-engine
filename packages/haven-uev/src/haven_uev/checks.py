"""The UEV checks.

Each check returns PASS, FAIL or INDETERMINATE. Missing evidence is never a
PASS: anything a check cannot establish makes it INDETERMINATE, with a reason
naming what is missing. Any defect found makes it FAIL, whatever else is
missing.

Separately implemented from the engine: the hash body, the decision rule
table and the approval rules are written here again from the documented
formats, not imported.
"""
from __future__ import annotations

import hashlib
import json
import math
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from .evidence import GENESIS_HASH, Evidence, Row
from .trust import AuditKey, TrustInputs, b64

PASS, FAIL, INDETERMINATE = "PASS", "FAIL", "INDETERMINATE"


@dataclass
class CheckResult:
    id: str
    name: str
    status: str = PASS
    codes: List[str] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    missing: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)

    def fail(self, code: str, **detail: Any) -> None:
        self.status = FAIL
        if code not in self.codes:
            self.codes.append(code)
        if len(self.findings) < 200:
            self.findings.append({"code": code, **detail})
        else:
            self.stats["findings_truncated"] = True

    def indeterminate(self, what: str) -> None:
        if self.status != FAIL:
            self.status = INDETERMINATE
        if what not in self.missing:
            self.missing.append(what)

    def as_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "name": self.name, "status": self.status,
                "codes": self.codes, "findings": self.findings,
                "missing_evidence": self.missing, "notes": self.notes, "stats": self.stats}


def _c14n(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


# ---------------------------------------------------------------------------
# UEV-01 audit-chain integrity
# ---------------------------------------------------------------------------

def _hash_body(row: Row, schema: Any) -> Optional[bytes]:
    """The bytes the engine hashes and signs for one row (documented format)."""
    raw = row.raw
    try:
        envelope = json.loads(raw["intent_envelope"])
    except (TypeError, ValueError):
        return None
    base = {
        "id": raw["id"], "ts": raw["timestamp"], "decision": raw["decision"],
        "result": raw["result"], "envelope": envelope, "prev_hash": raw["prev_hash"],
        "engine_version": raw["engine_version"], "environment_id": raw["environment_id"],
    }
    if type(schema) is not int:
        return None
    if schema == 1:
        return json.dumps(base, sort_keys=True).encode()
    if schema == 2:
        if not isinstance(raw["metadata"], str) or not isinstance(raw["policy_reasons"], str):
            return None
        base.update(hash_schema=2, metadata=raw["metadata"], policy_reasons=raw["policy_reasons"])
        try:
            return _c14n(base).encode()
        except ValueError:
            return None
    return None


def _cutover_index(ev: Evidence, keys: List[AuditKey], res: CheckResult) -> Tuple[int, Optional[int]]:
    """Index of the first row that must be v2, and a row index to fail if the
    boundary record is unusable (mirrors the engine's documented rule)."""
    rows = ev.rows
    first_v2 = next((i for i, r in enumerate(rows) if r.raw["hash_schema"] == 2), len(rows))
    if ev.cutover is None:
        if first_v2 == len(rows):
            return len(rows), None
        res.notes.append("no signed v1->v2 cutover record")
        return first_v2, min(first_v2, len(rows) - 1)
    try:
        first = json.loads(ev.cutover["value"])["first_v2_id"]
        payload = _c14n({"v": 1, "kind": "audit_hash_schema_cutover", "schema": 2,
                         "first_v2_id": first}).encode()
        sig = b64(ev.cutover["signature"])
        ok = isinstance(first, str) and sig is not None and any(k.verify(payload, sig) for k in keys)
    except (ValueError, KeyError, TypeError):
        ok, first = False, None
    ids = [r.id for r in rows]
    if ok and first in ids:
        return ids.index(first), None
    res.fail("AUDIT_SCHEMA_INVALID", detail="cutover record unsigned, unreadable or points at no row")
    return first_v2, min(first_v2, len(rows) - 1)


def check_audit_chain(ev: Evidence, trust: TrustInputs) -> CheckResult:
    res = CheckResult("UEV-01", "Audit-chain integrity")
    res.notes.append("Detects edits, deletions inside the chain and forged signatures. "
                     "Deleting the newest rows leaves a valid shorter chain: UEV-02 catches that.")
    if not trust.audit_keys:
        res.indeterminate("no trusted audit public key supplied")
    if not ev.rows:
        res.indeterminate("evidence contains no audit rows")
        return res
    keys = trust.audit_keys
    cut_idx, boundary_fault = _cutover_index(ev, keys, res) if keys else (0, None)
    prev = GENESIS_HASH
    last_ts = None
    seen_hashes: Dict[str, str] = {}
    used_keys: Dict[str, int] = {}
    for i, row in enumerate(ev.rows):
        raw = row.raw
        schema = raw["hash_schema"]
        body = _hash_body(row, schema)
        if body is None:
            res.fail("AUDIT_HASH_MISMATCH", entry_id=row.id, detail="row cannot be canonicalised")
        else:
            if hashlib.sha256(body).hexdigest() != raw["entry_hash"]:
                res.fail("AUDIT_HASH_MISMATCH", entry_id=row.id)
            if keys:
                sig = b64(raw["signature"])
                signer = next((k for k in keys if sig is not None and k.verify(body, sig)), None)
                if signer is None:
                    res.fail("AUDIT_SIGNATURE_INVALID", entry_id=row.id)
                else:
                    used_keys[signer.kid] = used_keys.get(signer.kid, 0) + 1
        if keys:
            expected = 1 if i < cut_idx else 2
            if schema != expected or i == boundary_fault:
                res.fail("AUDIT_SCHEMA_INVALID", entry_id=row.id, schema=schema, expected=expected)
        if raw["prev_hash"] != prev:
            res.fail("AUDIT_SEQUENCE_GAP", entry_id=row.id, index=i,
                     detail="prev_hash does not match the preceding row")
        ts = raw["timestamp"]
        if type(ts) not in (int, float) or not math.isfinite(ts) or (last_ts is not None and ts <= last_ts):
            res.fail("AUDIT_ORDER_INVALID", entry_id=row.id, index=i)
        else:
            last_ts = ts
        h = raw["entry_hash"]
        if h in seen_hashes:
            res.fail("AUDIT_DUPLICATE", entry_id=row.id, duplicate_of=seen_hashes[h])
        seen_hashes[h] = row.id
        prev = h
    res.stats.update(rows=len(ev.rows), head_hash=ev.rows[-1].raw["entry_hash"],
                     rows_by_key=used_keys)
    res.notes.append("Keys are checked against the supplied set; key validity periods are not "
                     "recorded, so a row signed by a later-retired key still passes.")
    return res


# ---------------------------------------------------------------------------
# UEV-02 external anchor
# ---------------------------------------------------------------------------

_ANCHOR_FIELDS = {"v", "kind", "chain_id", "row_count", "chain_head_hash", "timestamp",
                  "timestamp_iso", "prev_anchor_sha256", "key_id", "signature"}


def _anchor_digest(rec: Dict[str, Any]) -> str:
    return hashlib.sha256(_c14n({k: v for k, v in rec.items() if k != "rekor"}).encode()).hexdigest()


def check_anchor(ev: Evidence, trust: TrustInputs, now: float) -> CheckResult:
    res = CheckResult("UEV-02", "External anchor verification")
    hashes = [r.raw["entry_hash"] for r in ev.rows]
    n = len(hashes)
    if not trust.anchors:
        res.indeterminate("no trusted anchor (checkpoint) supplied")
        return res

    external: List[Dict[str, Any]] = []
    local_only = True
    for i, a in enumerate(trust.anchors):
        if a.get("kind") == "audit_chain_anchor":
            local_only = False
            if not _validate_external(a, i, trust, res):
                continue
            external.append(a)
        elif {"seq", "head_hash", "signature"} <= set(a):
            _validate_local(a, i, n, hashes, trust, res)
        else:
            res.fail("ANCHOR_MALFORMED", index=i)

    if local_only:
        res.indeterminate("only the on-box anchor was supplied; it is signed with the audit key "
                          "itself, so it is not an independent trust anchor")

    external.sort(key=lambda a: (a["row_count"], a["timestamp"]))
    for prev, cur in zip(external, external[1:]):
        if cur["prev_anchor_sha256"] != _anchor_digest(prev):
            res.fail("ANCHOR_LINK_BROKEN", row_count=cur["row_count"])
        if cur["row_count"] == prev["row_count"] and cur["chain_head_hash"] != prev["chain_head_hash"]:
            res.fail("ANCHOR_FORK", row_count=cur["row_count"])

    for a in external:
        rc = a["row_count"]
        if rc > n:
            res.fail("AUDIT_TRUNCATED", anchored_rows=rc, rows_present=n)
        elif rc > 0 and hashes[rc - 1] != a["chain_head_hash"]:
            res.fail("ANCHOR_HEAD_MISMATCH", row_count=rc,
                     detail="the chain at the anchored position is not the anchored head")

    if external:
        latest = external[-1]
        rc = latest["row_count"]
        unanchored = max(0, n - rc)
        res.stats.update(anchored_rows=rc, rows_present=n, unanchored_rows=unanchored,
                         anchor_key_id=latest["key_id"], mode=trust.anchor_mode)
        if trust.anchor_mode == "exact" and unanchored:
            res.fail("UNANCHORED_ROWS", unanchored_rows=unanchored,
                     detail="exact mode: head must equal the anchored head")
        if trust.anchor_mode == "prefix":
            if unanchored > trust.max_unanchored_rows:
                res.fail("ANCHOR_STALE", unanchored_rows=unanchored, limit=trust.max_unanchored_rows)
            if trust.max_unanchored_age_s is not None and unanchored:
                oldest = ev.rows[rc].ts
                if type(oldest) in (int, float) and now - oldest > trust.max_unanchored_age_s:
                    res.fail("ANCHOR_STALE", oldest_unanchored_age_s=round(now - oldest, 3),
                             limit_s=trust.max_unanchored_age_s)
        if any("rekor" in a for a in external):
            res.notes.append("Rekor receipts are attached but their inclusion proofs are not "
                             "verified in v0.1; the anchor record signature is.")
        res.notes.append("Rollback is judged against the newest checkpoint supplied. Supply one "
                         "obtained independently (e.g. a fresh Rekor query), not from the host.")
    return res


def _validate_external(a: Dict[str, Any], i: int, trust: TrustInputs, res: CheckResult) -> bool:
    if set(a) - {"rekor"} != _ANCHOR_FIELDS or a.get("v") != 1:
        res.fail("ANCHOR_MALFORMED", index=i)
        return False
    if type(a["row_count"]) is not int or a["row_count"] < 0 or type(a["timestamp"]) not in (int, float):
        res.fail("ANCHOR_MALFORMED", index=i)
        return False
    key = next((k for k in trust.anchor_keys if k.kid == a["key_id"]), None)
    if key is None:
        res.fail("ANCHOR_UNTRUSTED", index=i, key_id=a["key_id"])
        return False
    payload = _c14n({k: v for k, v in a.items() if k not in ("signature", "rekor")}).encode()
    sig = b64(a["signature"])
    if sig is None or not key.verify(payload, sig):
        res.fail("ANCHOR_SIGNATURE_INVALID", index=i)
        return False
    if trust.expected_chain_id is None:
        res.indeterminate("no expected chain id supplied; the anchor's chain id was not checked")
    elif a["chain_id"] != trust.expected_chain_id:
        res.fail("ANCHOR_CHAIN_MISMATCH", index=i, chain_id=a["chain_id"])
        return False
    return True


def _validate_local(a: Dict[str, Any], i: int, n: int, hashes: List[str],
                    trust: TrustInputs, res: CheckResult) -> None:
    seq, head = a.get("seq"), a.get("head_hash")
    payload = json.dumps({"v": 1, "db": a.get("db"), "seq": seq, "head_hash": head},
                         sort_keys=True, separators=(",", ":")).encode()
    sig = b64(a.get("signature"))
    if type(seq) is not int or sig is None or not any(k.verify(payload, sig) for k in trust.audit_keys):
        res.fail("ANCHOR_SIGNATURE_INVALID", index=i, kind="local")
        return
    if seq > n:
        res.fail("AUDIT_TRUNCATED", anchored_rows=seq, rows_present=n, kind="local")
    elif seq > 0 and hashes[seq - 1] != head:
        res.fail("ANCHOR_HEAD_MISMATCH", row_count=seq, kind="local")


# ---------------------------------------------------------------------------
# Row classification
# ---------------------------------------------------------------------------

def kind_of(row: Row) -> str:
    intent = row.intent
    if isinstance(intent, dict) and set(intent) == {"review_resolution_for"}:
        return "resolution"
    md = row.md()
    if isinstance(md.get("decision_inputs"), dict) and isinstance(md.get("decision_thresholds"), dict):
        return "engine"
    return "other"


_RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}

RULE_V1 = "governance-rule-table/v1"
RULE_V2 = "governance-rule-table/v2"
RULE_V3 = "governance-rule-table/v3"
RULE_V4 = "governance-rule-table/v4"
KNOWN_RULES = (RULE_V1, RULE_V2, RULE_V3, RULE_V4)
_RULE_ORDER = {RULE_V1: 1, RULE_V2: 2, RULE_V3: 3, RULE_V4: 4}
_VOUCHER_LIMIT_RULES = (RULE_V3, RULE_V4)


# ---------------------------------------------------------------------------
# UEV-05 decision replay
# ---------------------------------------------------------------------------

def replay_engine_rule(inputs: Dict[str, Any], t: Dict[str, Any], rule: Any = RULE_V4) -> str:
    """The engine's documented rule table, written again here, under the
    version the row records (governance-rule-table/v1 to /v4). v2 checks
    risk > block before the REVIEW hint; v1 checked the hint first. v3 adds a
    hard ceiling: a voucher with a policy BLOCK hint, or with risk over
    min(voucher_risk_ceiling, risk_block_threshold), gives BLOCK. v4 adds the
    optional exposure budget: if the row records ``exposure``, used + risk >
    limit tightens to on_exceed. Invalid inputs or an unknown rule id give
    BLOCK."""
    core = _replay_core(inputs, t, rule)
    if rule == RULE_V4 and isinstance(inputs, dict) and "exposure" in inputs:
        e = _exposure_step(inputs)
        return core if _RANK[core] >= _RANK[e] else e
    return core


def _finite(v: Any) -> Optional[float]:
    """v as a float if it is a finite int or float (not bool), else None."""
    if type(v) in (int, float) and math.isfinite(v):
        return float(v)
    return None


def _exposure_step(inputs: Dict[str, Any]) -> str:
    exp = inputs.get("exposure")
    if not isinstance(exp, dict):
        return "BLOCK"
    vals: List[float] = []
    for v in [exp.get(k) for k in ("used", "limit", "window_start")] + [inputs.get("risk_signal")]:
        f = _finite(v)
        if f is None:
            return "BLOCK"
        vals.append(f)
    used, limit, _, risk = vals
    on, key = exp.get("on_exceed"), exp.get("key")
    if type(key) is not str or not key or on not in ("REVIEW", "BLOCK") or used < 0 or limit <= 0:
        return "BLOCK"
    return on if used + risk > limit else "ALLOW"


def _replay_core(inputs: Dict[str, Any], t: Dict[str, Any], rule: Any) -> str:
    def flag(k: str) -> bool:
        v = inputs.get(k)
        if type(v) is not bool:
            raise ValueError(k)
        return v

    def num(d: Dict[str, Any], k: str) -> float:
        v: Any = d.get(k)
        if type(v) not in (int, float) or not math.isfinite(v):
            raise ValueError(k)
        return float(v)

    try:
        if type(rule) is not str or rule not in KNOWN_RULES:
            return "BLOCK"
        if flag("audit_truncated") or flag("user_rate_exceeded"):
            return "BLOCK"
        circuit, hint = inputs.get("circuit_state"), inputs.get("policy_hint")
        if circuit not in ("CLOSED", "OPEN", "HALF_OPEN") or hint not in ("ALLOW", "REVIEW", "BLOCK"):
            return "BLOCK"
        if circuit == "OPEN":
            return "BLOCK"
        if num(inputs, "integrity_signal") > num(t, "integrity_block_threshold"):
            return "BLOCK"
        voucher = flag("voucher")
        risk, flow = num(inputs, "risk_signal"), num(inputs, "flow_utilization")
        t_block, t_review = num(t, "risk_block_threshold"), num(t, "risk_review_threshold")
        t_flow = num(t, "flow_review_utilization")
        t_ceiling = num(t, "voucher_risk_ceiling") if rule in _VOUCHER_LIMIT_RULES else None
    except ValueError:
        return "BLOCK"
    if voucher:
        # The ceiling never rises above the risk-block threshold.
        if rule in _VOUCHER_LIMIT_RULES and (hint == "BLOCK"
                                or (t_ceiling is not None and risk > min(t_ceiling, t_block))):
            return "BLOCK"
        return "ALLOW"
    if hint == "BLOCK":
        return "BLOCK"
    if rule in (RULE_V2, RULE_V3, RULE_V4) and risk > t_block:
        return "BLOCK"
    if hint == "REVIEW":
        return "REVIEW"
    if risk > t_block:
        return "BLOCK"
    if risk > t_review or flow > t_flow:
        return "REVIEW"
    return "ALLOW"


def check_decision_replay(ev: Evidence) -> CheckResult:
    res = CheckResult("UEV-05", "Decision replay")
    counts = {"engine": 0, "resolution": 0, "other": 0}
    unreplayable_allows: List[str] = []
    highest_rule: Any = None
    allowed_by_key: Dict[str, List[Tuple[float, float]]] = {}
    for row in ev.rows:
        k = kind_of(row)
        counts[k] += 1
        logged = row.decision
        if logged not in _RANK:
            res.fail("DECISION_INVALID", entry_id=row.id, logged=logged)
            continue
        if k == "engine":
            md = row.md()
            rec = md.get("decision_replay")
            rule = rec.get("rule") if isinstance(rec, dict) else None
            order = _RULE_ORDER.get(rule) if type(rule) is str else None
            if order is not None:
                if highest_rule is not None and order < _RULE_ORDER[highest_rule]:
                    res.fail("RULE_DOWNGRADE", entry_id=row.id, rule=rule, after=highest_rule)
                elif highest_rule is None or order > _RULE_ORDER[highest_rule]:
                    highest_rule = rule
            inputs: Dict[str, Any] = md["decision_inputs"]
            exp = inputs.get("exposure") if isinstance(inputs, dict) else None
            exp_key = exp.get("key") if isinstance(exp, dict) else None
            if rule == RULE_V4 and isinstance(exp, dict) and type(exp_key) is str:
                # v4: recompute ``used`` from the earlier signed ALLOW rows for
                # this key; never trust the recorded value.
                ws = _finite(exp.get("window_start"))
                if ws is not None:
                    recomputed = math.fsum(r for t_, r in allowed_by_key.get(exp_key, ()) if t_ >= ws)
                    if exp.get("used") != recomputed:
                        res.stats.setdefault("exposure_mismatch_ids", [])
                        if len(res.stats["exposure_mismatch_ids"]) < 50:
                            res.stats["exposure_mismatch_ids"].append(row.id)
                    inputs = {**inputs, "exposure": {**exp, "used": recomputed}}
            expected = replay_engine_rule(inputs, md["decision_thresholds"], rule)
            if logged == "ALLOW" and type(exp_key) is str:
                rv, rts = _finite(inputs.get("risk_signal")), _finite(row.ts)
                if rv is not None and rts is not None:
                    allowed_by_key.setdefault(exp_key, []).append((rts, rv))
            if md["decision_inputs"].get("voucher") is True and not md.get("approval_voucher_entry_id"):
                res.fail("VOUCHER_WITHOUT_APPROVAL", entry_id=row.id)
        else:
            if logged == "ALLOW" and k == "other":
                unreplayable_allows.append(row.id)
            continue
        if _RANK[logged] < _RANK[expected]:
            res.fail("DECISION_LOOSER_THAN_RULE", entry_id=row.id, logged=logged, rule_gives=expected)
    if unreplayable_allows:
        res.indeterminate(f"{len(unreplayable_allows)} ALLOW row(s) record no replayable inputs")
        res.stats["unreplayable_allow_ids"] = unreplayable_allows[:50]
    if not ev.rows:
        res.indeterminate("evidence contains no audit rows")
    res.stats["rows_by_kind"] = counts
    res.notes.append("Engine rows: rule table re-implemented from the documented order, under "
                     "the rule version each row records (v1 to v4; unknown or missing gives BLOCK; v4 exposure budgets are replayed with ``used`` recomputed from the signed log; a row recording an older rule version than an earlier row fails as RULE_DOWNGRADE). Rows "
                     "written by other components (e.g. the haven-core gate of #71) are not "
                     "replayed yet; an ALLOW among them makes this check INDETERMINATE.")
    res.notes.append("Stability-verdict replay needs the raw telemetry measurements, which are not "
                     "recorded yet (see UEV-03).")
    return res


# ---------------------------------------------------------------------------
# UEV-06 governance policy (partial)
# ---------------------------------------------------------------------------

def check_policy(ev: Evidence, trust: TrustInputs) -> CheckResult:
    res = CheckResult("UEV-06", "Governance policy verification (partial)")
    reg = trust.policy
    if reg is None:
        res.indeterminate("no trusted policy registry supplied")
    no_policy_allows: List[str] = []
    for row in ev.rows:
        k = kind_of(row)
        md = row.md()
        if k == "engine":
            if reg is not None:
                _match(res, row, md["decision_thresholds"], reg.engine_thresholds, "engine thresholds")
        elif row.decision == "ALLOW" and k == "other":
            no_policy_allows.append(row.id)
    if no_policy_allows:
        res.indeterminate(f"{len(no_policy_allows)} ALLOW row(s) record no policy")
    res.notes.append("Checks that each decision's recorded policy was approved and in force at "
                     "that time, per the supplied registry. Domain mandates, allowlist contents and "
                     "signed policy-rotation history are not recorded yet.")
    return res


def _match(res: CheckResult, row: Row, value: Any, entries: Tuple[Any, ...], label: str) -> None:
    known = [e for e in entries if e.value == value]
    if not known:
        res.fail("POLICY_UNKNOWN", entry_id=row.id, detail=f"{label} not in the trusted registry")
    elif not any(e.effective_at(row.ts) for e in known):
        res.fail("POLICY_NOT_EFFECTIVE", entry_id=row.id, detail=f"{label} not in force at decision time")


# ---------------------------------------------------------------------------
# UEV-10 human approvals
# ---------------------------------------------------------------------------

def _approval_claim(row: Row) -> Optional[Dict[str, Any]]:
    md = row.md()
    raw_inputs = md.get("decision_inputs")
    inputs: Dict[str, Any] = raw_inputs if isinstance(raw_inputs, dict) else {}
    if md.get("approval_voucher_entry_id") or inputs.get("voucher") is True:
        return {"review": md.get("approval_voucher_entry_id"),
                "reviewer": md.get("approval_voucher_reviewer"),
                "jti": md.get("approval_voucher_jti"), "exp": md.get("approval_voucher_expires_at"),
                "source": "engine"}
    return None


def check_approvals(ev: Evidence, trust: TrustInputs) -> CheckResult:
    res = CheckResult("UEV-10", "Human approval verification")
    by_id = ev.by_id()
    resolutions: Dict[str, List[Row]] = {}
    for row in ev.rows:
        if kind_of(row) == "resolution" and isinstance(row.intent, dict):
            resolutions.setdefault(row.intent["review_resolution_for"], []).append(row)
    roles = trust.policy.approver_roles if trust.policy else None
    by_review: Dict[str, List[str]] = {}
    by_jti: Dict[str, List[str]] = {}
    n = 0
    for row in ev.rows:
        claim = _approval_claim(row)
        if claim is None:
            continue
        n += 1
        if row.decision != "ALLOW":
            continue  # an approval that didn't produce an ALLOW authorised nothing
        rid = claim["review"]
        review = by_id.get(rid) if isinstance(rid, str) else None
        if review is None or review.index >= row.index:
            res.fail("APPROVAL_INVALID", entry_id=row.id, detail="reviewed entry missing or later")
            continue
        by_review.setdefault(rid, []).append(row.id)
        if isinstance(claim["jti"], str) and claim["jti"]:
            by_jti.setdefault(claim["jti"], []).append(row.id)
        else:
            res.indeterminate("approval id not recorded on some ALLOW rows (single use checked by "
                              "review only)")
        if review.decision == "BLOCK":
            res.fail("APPROVAL_OVERRODE_BLOCK", entry_id=row.id, review_entry_id=rid)
            continue
        if review.decision != "REVIEW":
            res.fail("APPROVAL_INVALID", entry_id=row.id, detail=f"reviewed entry was {review.decision}")
            continue
        if review.intent is None or review.intent != row.intent:
            res.fail("APPROVAL_INTENT_MISMATCH", entry_id=row.id, review_entry_id=rid,
                     detail="the approved action/policy differs from the executed one")
        rs = resolutions.get(rid, [])
        approving = [r for r in rs if r.decision == "ALLOW"]
        if len(rs) != 1 or len(approving) != 1:
            res.fail("APPROVAL_INVALID", entry_id=row.id, review_entry_id=rid,
                     detail=f"expected one approving resolution, found {len(approving)} of {len(rs)}")
            continue
        resolution = approving[0]
        if resolution.index >= row.index:
            res.fail("APPROVAL_INVALID", entry_id=row.id, detail="resolution recorded after use")
            continue
        reviewer = resolution.md().get("reviewer")
        if not (isinstance(reviewer, str) and reviewer.strip()) or reviewer.strip().lower() == "system":
            res.fail("APPROVAL_INVALID", entry_id=row.id, detail="resolution names no person")
        elif claim["reviewer"] != reviewer:
            res.fail("APPROVAL_INVALID", entry_id=row.id, detail="approval names a different reviewer")
        exp = claim["exp"]
        if type(exp) not in (int, float):
            res.indeterminate("approval expiry not recorded on some ALLOW rows")
        elif not (type(row.ts) in (int, float) and row.ts <= exp):
            res.fail("APPROVAL_EXPIRED", entry_id=row.id, expired_at=exp)
        evidence = resolution.md().get("reviewer_evidence")
        if not isinstance(evidence, dict) or not isinstance(evidence.get("role"), str):
            res.indeterminate("approver authority not recorded on some resolutions")
        elif roles is None:
            res.indeterminate("no trusted approver roles supplied")
        elif evidence["role"] not in roles:
            res.fail("APPROVAL_UNAUTHORIZED", entry_id=row.id, role=evidence["role"])
    for rid, uses in by_review.items():
        if len(uses) > 1:
            res.fail("APPROVAL_REUSED", review_entry_id=rid, uses=uses)
    for jti, uses in by_jti.items():
        if len(uses) > 1:
            res.fail("APPROVAL_REUSED", approval_id=jti, uses=uses)
    res.stats["approvals_found"] = n
    if n == 0:
        res.notes.append("No approved executions in the evidence.")
    res.notes.append("There is no approval-revocation mechanism in the engine, so 'not revoked' "
                     "has nothing to check. Approver identity is as authenticated by the engine "
                     "token at resolution time.")
    return res


# ---------------------------------------------------------------------------
# Checks with no evidence yet
# ---------------------------------------------------------------------------

NOT_YET: Tuple[Tuple[str, str, str], ...] = (
    ("UEV-03", "Telemetry authenticity",
     "signed telemetry envelopes and historical device-key authorisations are not recorded in "
     "the audit log"),
    ("UEV-04", "Telemetry replay protection",
     "accepted telemetry envelopes are not recorded; a current sequence watermark alone can't "
     "show every past packet was handled correctly"),
    ("UEV-07", "GovernanceGate red-flag verification",
     "GovernanceGate v1.1.0 is not integrated, so no veto inputs, thresholds or config "
     "fingerprints are recorded"),
    ("UEV-08", "Governed autonomy verification",
     "supervisor state, autonomy configuration and timing evidence are not recorded"),
    ("UEV-09", "govkit commitment verification",
     "engine rows don't reference govkit commitments yet (convergence step 3)"),
    ("UEV-11", "Execution verification",
     "there is no execution layer recording envelopes, nonces, reservations or actuator outcomes"),
    ("UEV-12", "Completeness and cross-system consistency",
     "needs an independent inventory of real-world effects, from outside the governed system"),
)


def not_yet(cid: str, name: str, why: str) -> CheckResult:
    r = CheckResult(cid, name)
    r.indeterminate(why)
    r.notes.append("Not implemented in v0.1: the evidence it needs does not exist yet.")
    return r


def run_all(ev: Evidence, trust: TrustInputs, clock: Callable[[], float] = time.time) -> List[CheckResult]:
    now = float(clock())
    results = {
        "UEV-01": check_audit_chain(ev, trust),
        "UEV-02": check_anchor(ev, trust, now),
        "UEV-05": check_decision_replay(ev),
        "UEV-06": check_policy(ev, trust),
        "UEV-10": check_approvals(ev, trust),
    }
    for cid, name, why in NOT_YET:
        results[cid] = not_yet(cid, name, why)
    return [results[k] for k in sorted(results)]


IMPLEMENTED = ("UEV-01", "UEV-02", "UEV-05", "UEV-06", "UEV-10")


def overall(results: List[CheckResult], ids: Optional[Tuple[str, ...]] = None) -> str:
    rs = [r for r in results if ids is None or r.id in ids]
    if any(r.status == FAIL for r in rs):
        return FAIL
    if any(r.status != PASS for r in rs):
        return INDETERMINATE
    return PASS
