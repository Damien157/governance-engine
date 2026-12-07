"""Collapse analytics: a decision-health monitor for the governed controller stack.

It looks at a rolling window of recent decisions and human reviews and asks
whether the gate is drifting toward approving everything. It never decides
ALLOW. Its only output that matters to the stack is a *floor*:

    OK        -> no floor
    WARN      -> REVIEW floor
    COLLAPSE  -> BLOCK floor

which ``GovernedStack`` applies with its tighten-only max (ALLOW < REVIEW < BLOCK).

Signals (thresholds live in :class:`CollapseConfig`, see docs/META_LAYERS.md):

approval_drift
    ALLOW rate in the most recent ``window`` decisions against the ALLOW rate in
    the ``baseline`` decisions just before them. Fires when the rise is at least
    ``drift_delta_warn`` (or ``drift_delta_collapse``) *and* the two-proportion
    z-score is at least ``drift_z_min``.
review_rubber_stamp / review_approval_ratio / review_backlog
    Over the most recent ``review_window`` resolved human reviews: the share
    resolved faster than ``min_review_dwell_s`` seconds, the share approved, and
    the number of reviews still pending.
review_concentration
    The share of approvals in that review window made by one reviewer.
margin_erosion
    For ALLOW decisions that carry a ``risk_signal``, the margin to the policy
    REVIEW threshold (``risk_review_threshold - risk_signal``). Fires when the
    recent mean margin falls to ``margin_drop_warn`` (or ``margin_drop_collapse``)
    of the baseline mean margin, or when ``margin_near_frac_warn`` of recent
    ALLOWs sit within ``margin_near`` of the threshold.

Not enough data for a signal is reported as an ``insufficient_data`` note, not
as a fired signal; no baseline is ever made up. Malformed input (NaN, inf, bool,
float subclasses, unknown decision labels, a review resolved before it was
created, unreadable audit rows) gives COLLAPSE.
"""
from __future__ import annotations

import collections
import dataclasses
import hashlib
import json
import math
from dataclasses import dataclass
from typing import Any, Deque, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .decision_norm import ALLOW_CANDIDATE, normalize_decision

OK = "OK"
WARN = "WARN"
COLLAPSE = "COLLAPSE"

_LEVEL_RANK = {OK: 0, WARN: 1, COLLAPSE: 2}
_SCORE_FACTOR = {WARN: 0.75, COLLAPSE: 0.25}
_FLOOR = {OK: None, WARN: "REVIEW", COLLAPSE: "BLOCK"}
DECISIONS = ("ALLOW", "REVIEW", "BLOCK")

#: Audit rows that are not first-hand gate decisions (they link to one, or are
#: a human resolution, or a failure trace). Everything else is a decision row.
LINK_RESULTS = frozenset({"stack_tightened", "stack_meta_checked"})
NON_DECISION_RESULTS = frozenset(
    {"stack_final_write_failed", "reviewed_approved", "reviewed_denied", "halted"}
) | LINK_RESULTS


class CollapseInputError(ValueError):
    """Raised internally for malformed input; always turned into COLLAPSE."""


def _finite(x: Any, what: str) -> float:
    """Exact int/float (no bool, no subclasses), finite. Else CollapseInputError."""
    if type(x) not in (int, float):
        raise CollapseInputError(f"{what}: not an exact int/float ({type(x).__name__})")
    try:
        ok = math.isfinite(x)
    except OverflowError:
        ok = False
    if not ok:
        raise CollapseInputError(f"{what}: not finite")
    return float(x)


def _exact_int(x: Any, what: str, lo: int = 1) -> int:
    if type(x) is not int or x < lo:
        raise CollapseInputError(f"{what}: must be an int >= {lo}")
    return x


def _decision(x: Any, what: str = "decision") -> str:
    """decision_norm rules: any spelling of BLOCK is BLOCK; ALLOW / REVIEW only
    when spelled exactly. Anything else (incl. ALLOW_CANDIDATE) is malformed."""
    d, ok = normalize_decision(x)
    if not ok or d == ALLOW_CANDIDATE:
        raise CollapseInputError(f"{what}: unknown decision label")
    return d


@dataclass(frozen=True)
class CollapseConfig:
    """Thresholds. Frozen; :meth:`config_hash` is logged with every result."""

    window: int = 50
    baseline: int = 200
    min_window: int = 20
    min_baseline: int = 50
    drift_delta_warn: float = 0.10
    drift_delta_collapse: float = 0.25
    drift_z_min: float = 3.0
    review_window: int = 50
    min_reviews: int = 10
    min_review_dwell_s: float = 30.0
    rubber_stamp_frac_warn: float = 0.5
    rubber_stamp_frac_collapse: float = 0.9
    review_approval_warn: float = 0.98
    min_concentration_approvals: int = 10
    review_concentration_warn: float = 0.8
    backlog_warn: int = 50
    backlog_collapse: int = 200
    min_margin_samples: int = 20
    margin_drop_warn: float = 0.5
    margin_drop_collapse: float = 0.25
    margin_near: float = 0.05
    margin_near_frac_warn: float = 0.5

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Raise CollapseInputError unless every field is well-typed and ordered."""
        for f in dataclasses.fields(self):
            v = getattr(self, f.name)
            if f.type in ("int", int):
                _exact_int(v, f.name, lo=1)
            else:
                if type(v) is not float:
                    raise CollapseInputError(f"{f.name}: must be an exact float")
                _finite(v, f.name)
        c = self
        if not (c.min_window <= c.window and c.min_baseline <= c.baseline):
            raise CollapseInputError("min_window/min_baseline must not exceed window/baseline")
        if not (0.0 < c.drift_delta_warn <= c.drift_delta_collapse <= 1.0):
            raise CollapseInputError("need 0 < drift_delta_warn <= drift_delta_collapse <= 1")
        if not c.drift_z_min > 0.0:
            raise CollapseInputError("drift_z_min must be > 0")
        if not (c.min_reviews <= c.review_window):
            raise CollapseInputError("min_reviews must not exceed review_window")
        if not c.min_review_dwell_s > 0.0:
            raise CollapseInputError("min_review_dwell_s must be > 0")
        if not (0.0 < c.rubber_stamp_frac_warn <= c.rubber_stamp_frac_collapse <= 1.0):
            raise CollapseInputError("need 0 < rubber_stamp_frac_warn <= rubber_stamp_frac_collapse <= 1")
        if not (0.0 < c.review_approval_warn <= 1.0):
            raise CollapseInputError("review_approval_warn must be in (0, 1]")
        if not (c.min_concentration_approvals <= c.review_window):
            raise CollapseInputError("min_concentration_approvals must not exceed review_window")
        if not (0.0 < c.review_concentration_warn <= 1.0):
            raise CollapseInputError("review_concentration_warn must be in (0, 1]")
        if not (c.backlog_warn <= c.backlog_collapse):
            raise CollapseInputError("backlog_warn must not exceed backlog_collapse")
        if not (0.0 < c.margin_drop_collapse <= c.margin_drop_warn < 1.0):
            raise CollapseInputError("need 0 < margin_drop_collapse <= margin_drop_warn < 1")
        if not (0.0 <= c.margin_near and 0.0 < c.margin_near_frac_warn <= 1.0):
            raise CollapseInputError("margin_near must be >= 0 and margin_near_frac_warn in (0, 1]")

    def as_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    def config_hash(self) -> str:
        body = json.dumps(self.as_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(("collapse-config-v1:" + body).encode()).hexdigest()


@dataclass(frozen=True)
class DecisionRecord:
    decision: str
    risk_signal: Optional[float] = None


@dataclass(frozen=True)
class ReviewRecord:
    created_at: float
    resolved_at: float
    approved: bool
    reviewer: Optional[str] = None


@dataclass(frozen=True)
class CollapseResult:
    level: str
    floor: Optional[str]
    signals: Tuple[Dict[str, Any], ...]
    notes: Tuple[str, ...]
    config_hash: str

    @property
    def health_score(self) -> float:
        """Informational score in [0, 1]; 1 = healthy. Never used for the decision.

        0.0 if the input was malformed (``invalid_input``); otherwise the product
        over fired signals of 0.75 (WARN) or 0.25 (COLLAPSE), rounded to 6 places.
        No fired signal (including "insufficient data") gives 1.0.
        """
        if any(s.get("name") == "invalid_input" for s in self.signals):
            return 0.0
        score = 1.0
        for s in self.signals:
            score *= _SCORE_FACTOR.get(str(s.get("level")), 0.0)
        return round(score, 6)

    @property
    def reason_codes(self) -> List[str]:
        """Fired signal names (each once, in order), then ``insufficient_data`` if any note says so."""
        out: List[str] = []
        for s in self.signals:
            if s["name"] not in out:
                out.append(s["name"])
        if any(n.startswith("insufficient_data") for n in self.notes):
            out.append("insufficient_data")
        return out

    def to_audit(self) -> Dict[str, Any]:
        """JSON-safe summary for the audit row; ``result_hash`` covers the rest."""
        body = {
            "layer": "collapse",
            "level": self.level,
            "health_score": self.health_score,
            "floor": self.floor,
            "signals": [dict(s) for s in self.signals],
            "notes": list(self.notes),
            "config_hash": self.config_hash,
        }
        digest = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        ).hexdigest()
        return {**body, "result_hash": digest}


def _result(level: str, signals: List[Dict[str, Any]], notes: List[str], cfg_hash: str) -> CollapseResult:
    return CollapseResult(level, _FLOOR[level], tuple(signals), tuple(notes), cfg_hash)


def _collapse_on_error(exc: BaseException, cfg_hash: str) -> CollapseResult:
    sig = {"name": "invalid_input", "level": COLLAPSE, "error": type(exc).__name__,
           "detail": str(exc)[:160] if isinstance(exc, CollapseInputError) else ""}
    return _result(COLLAPSE, [sig], [], cfg_hash)


def _z_two_proportion(k1: int, n1: int, k2: int, n2: int) -> float:
    """z of p1 - p2 with a pooled variance. 0.0 when the pooled rate is 0 or 1."""
    p = (k1 + k2) / (n1 + n2)
    var = p * (1.0 - p) * (1.0 / n1 + 1.0 / n2)
    if var <= 0.0:
        return 0.0
    return (k1 / n1 - k2 / n2) / math.sqrt(var)


def _approval_drift(decs: Sequence[DecisionRecord], c: CollapseConfig,
                    signals: List[Dict[str, Any]], notes: List[str]) -> None:
    recent = decs[-c.window:]
    base = decs[-(c.window + c.baseline):-c.window] if len(decs) > c.window else []
    if len(recent) < c.min_window or len(base) < c.min_baseline:
        notes.append(f"insufficient_data:approval_drift(recent={len(recent)},baseline={len(base)})")
        return
    kr = sum(1 for d in recent if d.decision == "ALLOW")
    kb = sum(1 for d in base if d.decision == "ALLOW")
    pr, pb = kr / len(recent), kb / len(base)
    delta = pr - pb
    z = _z_two_proportion(kr, len(recent), kb, len(base))
    level = OK
    if z >= c.drift_z_min:
        if delta >= c.drift_delta_collapse:
            level = COLLAPSE
        elif delta >= c.drift_delta_warn:
            level = WARN
    if level != OK:
        signals.append({"name": "approval_drift", "level": level,
                        "allow_rate_recent": round(pr, 6), "allow_rate_baseline": round(pb, 6),
                        "delta": round(delta, 6), "z": round(z, 6),
                        "n_recent": len(recent), "n_baseline": len(base)})


def _reviews(reviews: Sequence[ReviewRecord], pending: int, c: CollapseConfig,
             signals: List[Dict[str, Any]], notes: List[str]) -> None:
    if pending >= c.backlog_collapse:
        signals.append({"name": "review_backlog", "level": COLLAPSE, "pending": pending,
                        "limit": c.backlog_collapse})
    elif pending >= c.backlog_warn:
        signals.append({"name": "review_backlog", "level": WARN, "pending": pending,
                        "limit": c.backlog_warn})
    recent = reviews[-c.review_window:]
    if len(recent) < c.min_reviews:
        notes.append(f"insufficient_data:reviews(resolved={len(recent)})")
        return
    n = len(recent)
    fast = sum(1 for r in recent if (r.resolved_at - r.created_at) < c.min_review_dwell_s)
    frac_fast = fast / n
    level = OK
    if frac_fast >= c.rubber_stamp_frac_collapse:
        level = COLLAPSE
    elif frac_fast >= c.rubber_stamp_frac_warn:
        level = WARN
    if level != OK:
        signals.append({"name": "review_rubber_stamp", "level": level, "fast": fast, "resolved": n,
                        "frac_fast": round(frac_fast, 6), "min_dwell_s": c.min_review_dwell_s})
    approved = sum(1 for r in recent if r.approved)
    ratio = approved / n
    if ratio >= c.review_approval_warn:
        signals.append({"name": "review_approval_ratio", "level": WARN, "approved": approved,
                        "resolved": n, "ratio": round(ratio, 6), "limit": c.review_approval_warn})
    _review_concentration(recent, c, signals, notes)


def _review_concentration(recent: Sequence[ReviewRecord], c: CollapseConfig,
                          signals: List[Dict[str, Any]], notes: List[str]) -> None:
    """Share of approvals in the review window made by the single busiest reviewer.

    Approvals with no recorded reviewer are pooled under one "<unknown>" bucket
    (unattributable approvals count as concentrated, never as spread out).
    """
    counts: Dict[str, int] = {}
    for r in recent:
        if r.approved:
            key = r.reviewer if r.reviewer is not None else "<unknown>"
            counts[key] = counts.get(key, 0) + 1
    total = sum(counts.values())
    if total < c.min_concentration_approvals:
        notes.append(f"insufficient_data:review_concentration(approvals={total})")
        return
    top = max(counts.values())
    share = top / total
    if share >= c.review_concentration_warn:
        signals.append({"name": "review_concentration", "level": WARN, "top_reviewer_approvals": top,
                        "approvals": total, "share": round(share, 6), "distinct_reviewers": len(counts),
                        "limit": c.review_concentration_warn})


def _margin_erosion(decs: Sequence[DecisionRecord], threshold: Optional[float], c: CollapseConfig,
                    signals: List[Dict[str, Any]], notes: List[str]) -> None:
    if threshold is None:
        notes.append("insufficient_data:margin_erosion(no risk_review_threshold)")
        return
    recent = decs[-c.window:]
    base = decs[-(c.window + c.baseline):-c.window] if len(decs) > c.window else []
    mr = [threshold - d.risk_signal for d in recent if d.decision == "ALLOW" and d.risk_signal is not None]
    mb = [threshold - d.risk_signal for d in base if d.decision == "ALLOW" and d.risk_signal is not None]
    if len(mr) < c.min_margin_samples:
        notes.append(f"insufficient_data:margin_erosion(recent_allow_scored={len(mr)})")
        return
    near = sum(1 for m in mr if m < c.margin_near)
    frac_near = near / len(mr)
    mean_r = sum(mr) / len(mr)
    level = OK
    out: Dict[str, Any] = {"name": "margin_erosion", "threshold": threshold,
                           "mean_margin_recent": round(mean_r, 6), "near": near,
                           "frac_near": round(frac_near, 6), "n_recent": len(mr)}
    if frac_near >= c.margin_near_frac_warn:
        level = WARN
    if len(mb) >= c.min_margin_samples:
        mean_b = sum(mb) / len(mb)
        out.update(mean_margin_baseline=round(mean_b, 6), n_baseline=len(mb))
        if mean_b <= 0.0:
            # Baseline ALLOWs already sat at/over the threshold; a ratio is meaningless.
            level = max(level, WARN, key=_LEVEL_RANK.__getitem__)
            out["baseline_nonpositive"] = True
        else:
            ratio = mean_r / mean_b
            out["ratio"] = round(ratio, 6)
            if ratio <= c.margin_drop_collapse:
                level = COLLAPSE
            elif ratio <= c.margin_drop_warn:
                level = max(level, WARN, key=_LEVEL_RANK.__getitem__)
    else:
        notes.append(f"insufficient_data:margin_erosion_baseline(baseline_allow_scored={len(mb)})")
    if level != OK:
        out["level"] = level
        signals.append(out)


def analyse(
    decisions: Iterable[Any],
    reviews: Iterable[Any] = (),
    pending_reviews: Any = 0,
    *,
    config: Optional[CollapseConfig] = None,
    risk_review_threshold: Any = None,
) -> CollapseResult:
    """Pure function: validate every input, then evaluate every signal.

    ``decisions``: oldest first; items are DecisionRecord or (decision, risk_signal)
    pairs. ``reviews``: oldest-resolved first; ReviewRecord or
    (created_at, resolved_at, approved). Any malformed value gives COLLAPSE.
    """
    cfg = config if config is not None else CollapseConfig()
    try:
        cfg_hash = cfg.config_hash()
    except Exception as exc:  # noqa: BLE001 - unhashable config is malformed
        return _collapse_on_error(exc, "unhashable")
    try:
        if not isinstance(cfg, CollapseConfig):
            raise CollapseInputError("config is not a CollapseConfig")
        cfg.validate()  # frozen dataclasses can still be poked with object.__setattr__
        decs: List[DecisionRecord] = []
        for i, d in enumerate(decisions):
            if isinstance(d, DecisionRecord):
                dec, rs = d.decision, d.risk_signal
            else:
                dec, rs = d
            dec = _decision(dec, f"decisions[{i}].decision")
            rs = None if rs is None else _finite(rs, f"decisions[{i}].risk_signal")
            decs.append(DecisionRecord(dec, rs))
        revs: List[ReviewRecord] = []
        for i, r in enumerate(reviews):
            if isinstance(r, ReviewRecord):
                ca, ra, ap, who = r.created_at, r.resolved_at, r.approved, r.reviewer
            elif len(r) == 4:
                ca, ra, ap, who = r
            else:
                ca, ra, ap = r
                who = None
            if who is not None and (type(who) is not str or not who.strip()):
                raise CollapseInputError(f"reviews[{i}].reviewer: not a non-empty str")
            ca = _finite(ca, f"reviews[{i}].created_at")
            ra = _finite(ra, f"reviews[{i}].resolved_at")
            if type(ap) is not bool:
                raise CollapseInputError(f"reviews[{i}].approved: not a bool")
            if ra < ca:
                raise CollapseInputError(f"reviews[{i}]: resolved before it was created")
            revs.append(ReviewRecord(ca, ra, ap, who))
        pending = _exact_int(pending_reviews, "pending_reviews", lo=0)
        thr = None if risk_review_threshold is None else _finite(risk_review_threshold, "risk_review_threshold")
    except Exception as exc:  # noqa: BLE001 - any malformed input is COLLAPSE
        return _collapse_on_error(exc, cfg_hash)

    signals: List[Dict[str, Any]] = []
    notes: List[str] = []
    _approval_drift(decs, cfg, signals, notes)
    _reviews(revs, pending, cfg, signals, notes)
    _margin_erosion(decs, thr, cfg, signals, notes)
    level = OK
    for s in signals:
        if _LEVEL_RANK[s["level"]] > _LEVEL_RANK[level]:
            level = s["level"]
    return _result(level, signals, notes, cfg_hash)


# --------------------------------------------------------------------------- #
# Reading the stack's own audit rows
# --------------------------------------------------------------------------- #

def load_from_storage(storage: Any, config: CollapseConfig) -> Tuple[List[DecisionRecord], List[ReviewRecord], int]:
    """Decisions, resolved reviews and pending count from the audit DB.

    Decision rows are every ``audit_log`` row whose ``result`` is not a link,
    resolution or failure-trace row. A ``stack_tightened`` / ``stack_meta_checked``
    link replaces its target's decision with the stack's decision *before* the
    meta layers (``pre_meta_decision``), so this monitor never measures its own
    floor. Raises CollapseInputError on an unreadable row.
    """
    need = config.window + config.baseline
    conn = storage.conn
    rows = conn.execute(
        "SELECT id, decision, result, risk_signal, metadata FROM audit_log "
        "ORDER BY rowid DESC LIMIT ?",
        (3 * need,),
    ).fetchall()
    rows = list(reversed(rows))
    order: List[str] = []
    by_id: Dict[str, List[Any]] = {}
    for r in rows:
        rid, dec, res, rs, meta = r[0], r[1], r[2], r[3], r[4]
        if res in LINK_RESULTS:
            try:
                m = json.loads(meta or "{}")
            except ValueError as exc:
                raise CollapseInputError("link row metadata is not JSON") from exc
            if not isinstance(m, dict):
                raise CollapseInputError("link row metadata is not an object")
            target = m.get("overrides_entry_id")
            eff = m.get("pre_meta_decision", m.get("to", dec))
            if target in by_id:
                by_id[target][0] = _decision(eff, "link.decision")
            continue
        if res in NON_DECISION_RESULTS:
            continue
        by_id[rid] = [dec, rs]
        order.append(rid)
    decs = [DecisionRecord(*by_id[i]) for i in order[-need:]]
    rv = conn.execute(
        "SELECT created_at, resolved_at, status, resolved_by FROM review_queue "
        "WHERE status IN ('APPROVED', 'DENIED') ORDER BY resolved_at DESC LIMIT ?",
        (config.review_window,),
    ).fetchall()
    reviews = [ReviewRecord(r[0], r[1], r[2] == "APPROVED", r[3]) for r in reversed(rv)]
    pending = conn.execute(
        "SELECT COUNT(*) FROM review_queue WHERE status IN ('PENDING', 'RESOLVING')"
    ).fetchone()[0]
    return decs, reviews, pending


class CollapseMonitor:
    """Stateful wrapper used by ``GovernedStack(collapse_monitor=...)``.

    ``source="audit"`` (default): every :meth:`check` re-reads the stack's own
    audit DB (``context["storage"]``) and takes the REVIEW threshold from
    ``context["risk_review_threshold"]``. ``source="memory"``: feed it with
    :meth:`record_decision` / :meth:`record_review` / :meth:`set_pending`.
    """

    def __init__(self, config: Optional[CollapseConfig] = None, *, source: str = "audit",
                 risk_review_threshold: Any = None) -> None:
        if source not in ("audit", "memory"):
            raise ValueError("source must be 'audit' or 'memory'")
        self.config = config if config is not None else CollapseConfig()
        self.source = source
        self.risk_review_threshold = risk_review_threshold
        n = self.config.window + self.config.baseline
        self._decisions: Deque[Tuple[Any, Any]] = collections.deque(maxlen=n)
        self._reviews: Deque[Tuple[Any, ...]] = collections.deque(maxlen=self.config.review_window)
        self._pending: Any = 0

    def record_decision(self, decision: Any, risk_signal: Any = None) -> None:
        self._decisions.append((decision, risk_signal))

    def record_review(self, created_at: Any, resolved_at: Any, approved: Any, reviewer: Any = None) -> None:
        self._reviews.append((created_at, resolved_at, approved, reviewer))

    def set_pending(self, n: Any) -> None:
        self._pending = n

    def check(self, context: Optional[Mapping[str, Any]] = None) -> CollapseResult:
        ctx = context or {}
        if self.source == "memory":
            thr = self.risk_review_threshold
            if thr is None:
                thr = ctx.get("risk_review_threshold")
            return analyse(list(self._decisions), list(self._reviews), self._pending,
                           config=self.config, risk_review_threshold=thr)
        try:
            storage = ctx.get("storage")
            if storage is None:
                raise CollapseInputError("source='audit' but no storage in context")
            thr = self.risk_review_threshold
            if thr is None:
                thr = ctx.get("risk_review_threshold")
            if thr is None:
                raise CollapseInputError("source='audit' but no risk_review_threshold")
            decs, revs, pending = load_from_storage(storage, self.config)
        except Exception as exc:  # noqa: BLE001 - unreadable source is COLLAPSE
            try:
                h = self.config.config_hash()
            except Exception:  # noqa: BLE001
                h = "unhashable"
            return _collapse_on_error(exc, h)
        return analyse(decs, revs, pending, config=self.config, risk_review_threshold=thr)
