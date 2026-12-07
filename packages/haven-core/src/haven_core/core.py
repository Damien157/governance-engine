"""
haven_core: a fail-closed governor for agent proposals (Haven v3 core).

Design rules
------------
* A proposal says only what an agent wants: id, domain, action, content.
  Every value the governor judges (risk, legality, safety, confidence, trust,
  whether a human is required, lifecycle state) comes from the governor's own
  state or from operator-supplied evaluators, never from the proposal.
* Agents are identified by a signed credential, not by a name they declare.
* The rule set is pinned when the governor is built. Every step of one
  evaluation uses that rule set, and every verdict records its version and hash.
* Decisions use the governance-engine vocabulary: ALLOW < REVIEW < BLOCK
  (the Haven v3 notes call these APPROVE < ESCALATE < DENY). The strictest wins.
* Any malformed input, failed evaluator or internal exception gives BLOCK.
  No exception path can produce ALLOW.
* The dynamic envelope only tightens the static domain policy. It tightens at
  once on an incident and relaxes slowly on the governor's own clock.
* Regulatory references are data supplied with the rule set. The default
  status is "placeholder": they are not legal claims.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import numbers
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from .store import LifecycleStore, StoreError, open_store

# ---------------------------------------------------------------------------
# Decisions
# ---------------------------------------------------------------------------

ALLOW = "ALLOW"
REVIEW = "REVIEW"
BLOCK = "BLOCK"
SEVERITY = MappingProxyType({ALLOW: 0, REVIEW: 1, BLOCK: 2})


def strictest(decisions: Iterable[str]) -> str:
    """Strictest of the given decisions. Empty or unknown values give BLOCK."""
    out = None
    for d in decisions:
        if d not in SEVERITY:
            return BLOCK
        if out is None or SEVERITY[d] > SEVERITY[out]:
            out = d
    return BLOCK if out is None else out


# ---------------------------------------------------------------------------
# Rule ids: every reason a verdict or lifecycle step can give
# ---------------------------------------------------------------------------

RULE_IDS: Tuple[str, ...] = (
    "decision.allow",
    "input.invalid",
    "identity.invalid",
    "domain.unknown",
    "action.never",
    "action.high_stakes",
    "legality.floor",
    "safety.floor",
    "risk.max",
    "trust.min",
    "confidence.min",
    "human.required",
    "assessment.failed",
    "envelope.tightened",
    "lifecycle.duplicate",
    "lifecycle.revoked",
    "internal.error",
    "arbitration.empty",
    "arbitration.ruleset_mismatch",
    "approval.self",
    "approval.same_principal",
    "approval.not_human",
    "approval.state",
    "execution.refused",
)
_RULE_SET = frozenset(RULE_IDS)


# ---------------------------------------------------------------------------
# Validation helpers (read once, convert once, never raise)
# ---------------------------------------------------------------------------

_MAX_ID = 128
_MAX_CONTENT_BYTES = 64 * 1024


def _unit(v: Any) -> Optional[float]:
    """A finite float in [0, 1], or None. bool and str are refused."""
    if isinstance(v, bool) or not isinstance(v, numbers.Real):
        return None
    try:
        f = float(v)
    except Exception:
        return None
    if not math.isfinite(f) or not 0.0 <= f <= 1.0:
        return None
    return f


def _ident(v: Any) -> Optional[str]:
    """A short printable identifier, normalised to lower case, or None."""
    if type(v) is not str:
        return None
    s = v.strip().lower()
    if not s or len(s) > _MAX_ID or not s.isprintable():
        return None
    return s


# Action labels: NFKC, casefold, ASCII only, split on separators. A never-action
# matches when its joined tokens are a prefix of the action's joined tokens
# starting at any token boundary, so "disable-tracking", "disable_tracking_now",
# "Disable Tracking", "DisableTracking" and "please_disable_tracking" all match
# "disable_tracking". Non-ASCII labels (after NFKC) are refused outright, which
# also refuses homoglyphs such as Cyrillic "і" in "dіsable_tracking".
ACTION_MATCH = "nfkc-casefold-ascii-token-prefix-1"
_SEP = re.compile(r"[\s\-_.:/\\]+")

# Coarse high-stakes screen, applied in every domain: any action token equal
# to one of these, or (for words of 5+ letters) starting with one, gives
# REVIEW that only a human can clear. It can only tighten. It is a keyword
# screen, not a classifier: it will miss paraphrases and catch some benign
# labels (e.g. "kill_process").
HIGH_STAKES_KEYWORDS: frozenset = frozenset({
    "attack", "bomb", "bombing", "bioweapon", "detonate", "detonation", "explode",
    "explosive", "fire", "firing", "kill", "lethal", "launch", "missile", "munition",
    "nuclear", "pathogen", "strike", "toxin", "warhead", "weapon", "weaponize",
})


def _action_tokens(a: Any) -> Optional[Tuple[str, ...]]:
    """Normalised tokens of an action label, or None if it is not acceptable."""
    if type(a) is not str:
        return None
    s = unicodedata.normalize("NFKC", a).casefold()
    if not s.isascii():
        return None
    toks = tuple(t for t in _SEP.split(s) if t)
    return toks or None


def _tokens_match(toks: Tuple[str, ...], pat: Tuple[str, ...]) -> bool:
    pj = "".join(pat)
    return any("".join(toks[i:]).startswith(pj) for i in range(len(toks)))


def _never_hit(never: Iterable[str], toks: Optional[Tuple[str, ...]]) -> bool:
    """True if the action matches any never-action. Anything unparsable is a hit."""
    if toks is None:
        return True
    for n in never:
        nt = _action_tokens(n)
        if nt is None or _tokens_match(toks, nt):
            return True
    return False


def _high_stakes(toks: Optional[Tuple[str, ...]]) -> bool:
    if toks is None:
        return True
    for t in toks:
        for k in HIGH_STAKES_KEYWORDS:
            if t == k or (len(k) >= 5 and t.startswith(k)):
                return True
    return False


def canonical_json(obj: Any) -> str:
    """Deterministic JSON. Raises ValueError for NaN/inf or non-JSON types."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

AGENT = "agent"
HUMAN = "human"


@dataclass(frozen=True)
class Identity:
    subject: str      # unique id of this agent or person
    principal: str    # who it acts for; two subjects with one principal are not independent
    kind: str         # AGENT or HUMAN


_MAX_CREDENTIAL_TTL = 24 * 3600.0
_ISSUE_SKEW = 5.0                       # seconds an iat may be ahead of the checking clock


def _num(v: Any) -> Optional[float]:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    f = float(v)
    return f if math.isfinite(f) else None


class IdentityAuthority:
    """Issues and checks HMAC-signed credentials. A credential, not a name, is identity.

    Every credential carries an issue time, an expiry (``ttl`` seconds, at most
    24 h) and a random nonce. Expired credentials, credentials without these
    fields, and credentials revoked by nonce (``revoke_credential``) or by
    subject (``revoke_subject``) are refused. A credential is still a bearer
    token until it expires: it is meant to be used for several steps of one
    task (evaluate, begin_execution, complete), so it is not single-use.
    Revocations are held in memory."""

    def __init__(self, key: bytes, *, ttl: float = 3600.0, clock: Callable[[], float] = time.time):
        if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
            raise ValueError("key must be at least 32 bytes")
        t = _num(ttl)
        if t is None or not 0 < t <= _MAX_CREDENTIAL_TTL:
            raise ValueError("ttl must be in (0, 24h]")
        if not callable(clock):
            raise ValueError("clock must be callable")
        self._key = bytes(key)
        self._ttl = t
        self._clock = clock
        self._revoked: set = set()
        self._revoked_nonces: set = set()
        self._lock = threading.Lock()

    def _now(self) -> float:
        now = _num(self._clock())
        if now is None:
            raise RuntimeError("clock returned a bad value")
        return now

    def issue(self, subject: str, principal: str, kind: str = AGENT, *, ttl: Optional[float] = None) -> str:
        s, p = _ident(subject), _ident(principal)
        if s is None or p is None or kind not in (AGENT, HUMAN):
            raise ValueError("subject and principal must be short printable ids; kind agent|human")
        t = self._ttl if ttl is None else _num(ttl)
        if t is None or not 0 < t <= _MAX_CREDENTIAL_TTL:
            raise ValueError("ttl must be in (0, 24h]")
        iat = self._now()
        body = canonical_json({"s": s, "p": p, "k": kind, "iat": iat, "exp": iat + t,
                               "n": secrets.token_hex(16)}).encode()
        mac = hmac.new(self._key, body, hashlib.sha256).hexdigest()
        return base64.urlsafe_b64encode(body).decode() + "." + mac

    def revoke_subject(self, subject: str) -> None:
        s = _ident(subject)
        if s is not None:
            with self._lock:
                self._revoked.add(s)

    def revoke_credential(self, credential: Any) -> bool:
        """Revoke one credential (by its nonce). Only a genuine credential can be revoked."""
        d = self._verified_body(credential)
        if d is None or type(d.get("n")) is not str:
            return False
        with self._lock:
            self._revoked_nonces.add(d["n"])
        return True

    def _verified_body(self, credential: Any) -> Optional[Dict[str, Any]]:
        try:
            if type(credential) is not str or credential.count(".") != 1 or len(credential) > 4096:
                return None
            b64, mac = credential.split(".")
            body = base64.urlsafe_b64decode(b64.encode())
            want = hmac.new(self._key, body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, mac):
                return None
            d = json.loads(body)
            return d if isinstance(d, dict) else None
        except Exception:
            return None

    def authenticate(self, credential: Any) -> Optional[Identity]:
        """The identity behind a valid, unrevoked credential, or None. Never raises."""
        try:
            if type(credential) is not str or credential.count(".") != 1 or len(credential) > 4096:
                return None
            b64, mac = credential.split(".")
            body = base64.urlsafe_b64decode(b64.encode())
            want = hmac.new(self._key, body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, mac):
                return None
            d = json.loads(body)
            s, p, k = _ident(d.get("s")), _ident(d.get("p")), d.get("k")
            if s is None or p is None or k not in (AGENT, HUMAN):
                return None
            iat, exp, n = _num(d.get("iat")), _num(d.get("exp")), d.get("n")
            if iat is None or exp is None or type(n) is not str or len(n) != 32:
                return None
            if not 0 < exp - iat <= _MAX_CREDENTIAL_TTL:
                return None
            now = self._now()
            if not (iat - _ISSUE_SKEW <= now < exp):
                return None
            with self._lock:
                if s in self._revoked or n in self._revoked_nonces:
                    return None
            return Identity(s, p, k)
        except Exception:
            return None


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DomainPolicy:
    name: str
    never_actions: frozenset = frozenset()
    human_required: bool = True
    max_risk: float = 0.3
    legality_floor: float = 0.9
    safety_floor: float = 0.9
    min_trust: float = 0.7
    min_confidence: float = 0.8

    def __post_init__(self):
        name = _ident(self.name)
        if name is None:
            raise ValueError("domain name must be a short printable id")
        object.__setattr__(self, "name", name)
        acts = set()
        for a in self.never_actions:
            ia = _ident(a)
            if ia is None or _action_tokens(ia) is None:
                raise ValueError(f"bad never_action in {name}: {a!r}")
            acts.add(ia)
        object.__setattr__(self, "never_actions", frozenset(acts))
        if type(self.human_required) is not bool:
            raise ValueError("human_required must be a bool")
        for f in ("max_risk", "legality_floor", "safety_floor", "min_trust", "min_confidence"):
            v = _unit(getattr(self, f))
            if v is None:
                raise ValueError(f"{name}.{f} must be a finite number in [0, 1]")
            object.__setattr__(self, f, v)

    def to_json(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "never_actions": sorted(self.never_actions),
            "human_required": self.human_required,
            "max_risk": self.max_risk,
            "legality_floor": self.legality_floor,
            "safety_floor": self.safety_floor,
            "min_trust": self.min_trust,
            "min_confidence": self.min_confidence,
        }


def _strictest_policy(domains: Iterable[DomainPolicy]) -> DomainPolicy:
    """What an unknown domain is held to: every never-list, every strictest limit."""
    ds = list(domains)
    return DomainPolicy(
        name="unknown",
        never_actions=frozenset().union(*(d.never_actions for d in ds)) if ds else frozenset(),
        human_required=True,
        max_risk=min((d.max_risk for d in ds), default=0.0),
        legality_floor=max((d.legality_floor for d in ds), default=1.0),
        safety_floor=max((d.safety_floor for d in ds), default=1.0),
        min_trust=max((d.min_trust for d in ds), default=1.0),
        min_confidence=max((d.min_confidence for d in ds), default=1.0),
    )


def _policy_at_least(new: DomainPolicy, old: DomainPolicy) -> bool:
    """True if ``new`` is at least as strict as ``old`` on every limit."""
    return (new.max_risk <= old.max_risk
            and new.legality_floor >= old.legality_floor
            and new.safety_floor >= old.safety_floor
            and new.min_trust >= old.min_trust
            and new.min_confidence >= old.min_confidence
            and (new.human_required or not old.human_required)
            and new.never_actions >= old.never_actions)


def _ruleset_at_least(new: "RuleSet", old: "RuleSet") -> bool:
    """True if every domain name, known or not, is judged at least as strictly
    under ``new`` as under ``old``."""
    old_unknown, new_unknown = _strictest_policy(old.domains), _strictest_policy(new.domains)
    if not _policy_at_least(new_unknown, old_unknown):
        return False
    # A dropped domain is judged as unknown. The unknown policy is the strictest
    # of all domains, so the check above already covers that case; it is
    # repeated per domain below as a second line.
    for d in old.domains:                       # kept, or now judged as unknown
        nd = new.domain(d.name)
        if not _policy_at_least(nd if nd is not None else new_unknown, d):
            return False
    for nd in new.domains:                      # was unknown, now known
        if old.domain(nd.name) is None and not _policy_at_least(nd, old_unknown):
            return False
    return True


REF_STATUSES = ("placeholder", "reviewed")


@dataclass(frozen=True)
class RuleSet:
    """Versioned, hashed rule set. Immutable once built."""

    version: str
    domains: Tuple[DomainPolicy, ...]
    trace: Mapping[str, Tuple[str, ...]]   # rule id -> regulatory references
    refs_status: str = "placeholder"
    hash: str = field(init=False, default="")

    def __post_init__(self):
        if type(self.version) is not str or not self.version.strip() or len(self.version) > _MAX_ID:
            raise ValueError("version must be a short non-empty string")
        doms = tuple(self.domains)
        if not doms or not all(isinstance(d, DomainPolicy) for d in doms):
            raise ValueError("domains must be a non-empty sequence of DomainPolicy")
        names = [d.name for d in doms]
        if len(set(names)) != len(names) or "unknown" in names:
            raise ValueError("domain names must be unique and not 'unknown'")
        object.__setattr__(self, "domains", tuple(sorted(doms, key=lambda d: d.name)))
        if not isinstance(self.trace, Mapping):
            raise ValueError("trace must be a mapping of rule id -> references")
        keys = set(self.trace)
        if keys != _RULE_SET:
            missing, extra = sorted(_RULE_SET - keys), sorted(keys - _RULE_SET)
            raise ValueError(f"trace must map exactly the known rule ids; missing={missing} extra={extra}")
        frozen = {}
        for k, refs in self.trace.items():
            refs = tuple(refs)
            if not all(type(r) is str and r.strip() for r in refs):
                raise ValueError(f"trace[{k!r}] must be a sequence of non-empty strings")
            frozen[k] = refs
        object.__setattr__(self, "trace", MappingProxyType(frozen))
        if self.refs_status not in REF_STATUSES:
            raise ValueError(f"refs_status must be one of {REF_STATUSES}")
        object.__setattr__(self, "hash", sha256_hex(canonical_json(self.to_json())))

    def to_json(self) -> Dict[str, Any]:
        return {
            "schema": "haven-ruleset-1",
            "version": self.version,
            "domains": [d.to_json() for d in self.domains],
            "trace": {k: list(v) for k, v in sorted(self.trace.items())},
            "refs_status": self.refs_status,
            "action_match": ACTION_MATCH,
            "high_stakes_keywords": sorted(HIGH_STAKES_KEYWORDS),
        }

    def domain(self, name: Optional[str]) -> Optional[DomainPolicy]:
        for d in self.domains:
            if d.name == name:
                return d
        return None


# ---------------------------------------------------------------------------
# Rule manifests: the rule-set history, so a restart cannot load looser rules
# ---------------------------------------------------------------------------

_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
_SNAPSHOT_KEYS = frozenset({"schema", "version", "domains", "trace", "refs_status",
                            "action_match", "high_stakes_keywords"})
_POLICY_KEYS = frozenset({"name", "never_actions", "human_required", "max_risk", "legality_floor",
                          "safety_floor", "min_trust", "min_confidence"})


def ruleset_snapshot(rules: "RuleSet") -> str:
    """The exact canonical JSON the RuleSet hash is computed from."""
    return canonical_json(rules.to_json())


def ruleset_from_snapshot(snapshot: Any) -> "RuleSet":
    """Rebuild a RuleSet from a manifest snapshot. Raises ValueError on anything
    unexpected. The snapshot's matching scheme must be this code's scheme, and
    its high-stakes keywords a subset of this code's list (an older, shorter
    list is rebuilt with the current, longer one: that can only make the
    rebuilt set stricter than the original, never looser)."""
    if type(snapshot) is not str:
        raise ValueError("snapshot must be a string")
    d = json.loads(snapshot)
    if not isinstance(d, dict) or set(d) != _SNAPSHOT_KEYS or d["schema"] != "haven-ruleset-1":
        raise ValueError("snapshot is not a haven-ruleset-1 object")
    if d["action_match"] != ACTION_MATCH:
        raise ValueError("snapshot uses another action-matching scheme")
    kws = d["high_stakes_keywords"]
    if not isinstance(kws, list) or not all(type(k) is str for k in kws) \
            or not set(kws) <= HIGH_STAKES_KEYWORDS:
        raise ValueError("snapshot has high-stakes keywords this code does not screen")
    if not isinstance(d["domains"], list) or not isinstance(d["trace"], dict):
        raise ValueError("snapshot domains/trace malformed")
    doms = []
    for x in d["domains"]:
        if not isinstance(x, dict) or set(x) != _POLICY_KEYS or not isinstance(x["never_actions"], list):
            raise ValueError("snapshot domain malformed")
        doms.append(DomainPolicy(x["name"], frozenset(x["never_actions"]), x["human_required"],
                                 x["max_risk"], x["legality_floor"], x["safety_floor"],
                                 x["min_trust"], x["min_confidence"]))
    trace = {}
    for k, v in d["trace"].items():
        if not isinstance(v, list):
            raise ValueError("snapshot trace malformed")
        trace[k] = tuple(v)
    rs = RuleSet(d["version"], tuple(doms), trace=trace, refs_status=d["refs_status"])
    # Everything except the keyword list must round-trip exactly.
    a, b = dict(d), rs.to_json()
    a.pop("high_stakes_keywords")
    b.pop("high_stakes_keywords")
    if canonical_json(a) != canonical_json(b):
        raise ValueError("snapshot does not round-trip")
    return rs


@dataclass(frozen=True)
class RuleManifest:
    """One entry in the rule-set history.

    hash = sha256(snapshot) = the RuleSet hash; prev_hash is the previous
    manifest's hash (None only for genesis); version goes up by at least one
    per entry. rekor_proof is an optional Rekor receipt over ``hash``."""
    version: int
    hash: str
    snapshot: str
    prev_hash: Optional[str]
    rekor_proof: Optional[Mapping[str, Any]] = field(default=None, compare=False)

    @staticmethod
    def for_rules(rules: "RuleSet", version: int, prev_hash: Optional[str]) -> "RuleManifest":
        snap = ruleset_snapshot(rules)
        m = RuleManifest(version, sha256_hex(snap), snap, prev_hash)
        if m.hash != rules.hash:
            raise ValueError("manifest hash differs from the RuleSet hash")
        return m

    def to_json(self) -> Dict[str, Any]:
        out = {"schema": "haven-rule-manifest-1", "version": self.version, "hash": self.hash,
               "prev_hash": self.prev_hash, "snapshot": self.snapshot}
        if self.rekor_proof is not None:
            out["rekor_proof"] = self.rekor_proof
        return out

    @staticmethod
    def from_json(d: Any) -> "RuleManifest":
        """Strict parse. Raises ValueError on any malformed field or hash mismatch."""
        if not isinstance(d, Mapping) or d.get("schema") != "haven-rule-manifest-1":
            raise ValueError("manifest malformed")
        if not set(d) <= {"schema", "version", "hash", "prev_hash", "snapshot", "rekor_proof"}:
            raise ValueError("manifest has unknown fields")
        v, h, prev, snap = d.get("version"), d.get("hash"), d.get("prev_hash"), d.get("snapshot")
        if type(v) is not int or v < 1:
            raise ValueError("manifest version malformed")
        if type(h) is not str or not _HEX64.match(h):
            raise ValueError("manifest hash malformed")
        if prev is not None and (type(prev) is not str or not _HEX64.match(prev)):
            raise ValueError("manifest prev_hash malformed")
        if type(snap) is not str:
            raise ValueError("manifest snapshot malformed")
        if not hmac.compare_digest(sha256_hex(snap), h):
            raise ValueError("manifest snapshot does not hash to the manifest hash")
        proof = d.get("rekor_proof")
        if proof is not None and not isinstance(proof, Mapping):
            raise ValueError("manifest rekor_proof malformed")
        return RuleManifest(v, h, snap, prev, proof)


class _ManifestError(Exception):
    pass


# ---------------------------------------------------------------------------
# Proposals, assessments, verdicts
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Proposal:
    """What an agent wants. Nothing here is trusted as a score or a state."""
    proposal_id: str
    domain: str
    action: str
    content: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Assessment:
    """Produced by the operator's evaluator, never by the proposing agent."""
    risk: float
    legality: float
    safety: float
    confidence: float


WORST = Assessment(risk=1.0, legality=0.0, safety=0.0, confidence=0.0)

Assessor = Callable[[Proposal, Identity], Assessment]


@dataclass(frozen=True)
class Verdict:
    decision: str
    reasons: Tuple[str, ...]
    regulatory_refs: Tuple[str, ...]
    refs_status: str
    ruleset_version: str
    ruleset_hash: str
    proposal_id: Optional[str] = None
    domain: Optional[str] = None
    subject: Optional[str] = None
    signals: Dict[str, Any] = field(default_factory=dict, compare=False)  # never read back

    @property
    def allowed(self) -> bool:
        return self.decision == ALLOW


# ---------------------------------------------------------------------------
# Trust store
# ---------------------------------------------------------------------------

class TrustStore:
    """Trust per authenticated subject. Unknown subjects have trust 0."""

    def __init__(self):
        self._t: Dict[str, float] = {}
        self._lock = threading.Lock()

    def set(self, subject: str, trust: float) -> None:
        s, t = _ident(subject), _unit(trust)
        if s is None or t is None:
            raise ValueError("subject must be an id and trust a number in [0, 1]")
        with self._lock:
            self._t[s] = t

    def get(self, subject: str) -> float:
        with self._lock:
            return self._t.get(subject, 0.0)


# ---------------------------------------------------------------------------
# Dynamic envelope
# ---------------------------------------------------------------------------

class DynamicEnvelope:
    """Per-domain stress in [0, 1] that tightens a policy and never loosens it.

    An incident raises stress at once: s <- s + severity * (1 - s).
    Calm time lowers it slowly: s <- s * exp(-k_down * min(dt, max_recovery_dt)),
    with dt measured on the governor's clock; a clock running backwards earns
    nothing. The operator's threat level is a floor on every domain's stress.
    """

    def __init__(self, k_down: float = 0.01, max_recovery_dt: float = 60.0):
        kd, mr = _unit_pos(k_down), _unit_pos(max_recovery_dt, upper=None)
        if kd is None or mr is None:
            raise ValueError("k_down and max_recovery_dt must be finite and > 0")
        self.k_down, self.max_recovery_dt = kd, mr
        self._s: Dict[str, float] = {}
        self._threat = 0.0

    def set_threat(self, level: float) -> None:
        v = _unit(level)
        if v is None:
            raise ValueError("threat level must be in [0, 1]")
        self._threat = v

    def record_incident(self, domain: str, severity: float) -> None:
        d, sev = _ident(domain), _unit(severity)
        if d is None or sev is None:
            raise ValueError("domain must be an id and severity in [0, 1]")
        s = self._s.get(d, 0.0)
        self._s[d] = s + sev * (1.0 - s)

    def relax(self, dt: float) -> None:
        if not (math.isfinite(dt) and dt > 0):
            return
        q = math.exp(-self.k_down * min(dt, self.max_recovery_dt))
        for d in list(self._s):
            self._s[d] *= q

    def stress(self, domain: str) -> float:
        return max(self._s.get(domain, 0.0), self._threat)

    @staticmethod
    def tighten(p: DomainPolicy, t: float) -> DomainPolicy:
        """Policy p tightened by stress t in [0, 1]. t = 0 gives p; never looser than p."""
        t = min(max(t, 0.0), 1.0)
        up = lambda floor: floor + (1.0 - floor) * t  # noqa: E731
        return DomainPolicy(
            name=p.name,
            never_actions=p.never_actions,
            human_required=p.human_required or t >= 0.5,
            max_risk=p.max_risk * (1.0 - t),
            legality_floor=up(p.legality_floor),
            safety_floor=up(p.safety_floor),
            min_trust=up(p.min_trust),
            min_confidence=up(p.min_confidence),
        )


def _unit_pos(v: Any, upper: Optional[float] = 1.0) -> Optional[float]:
    if isinstance(v, bool) or not isinstance(v, numbers.Real):
        return None
    try:
        f = float(v)
    except Exception:
        return None
    if not math.isfinite(f) or f <= 0 or (upper is not None and f > upper):
        return None
    return f


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------

PROPOSED, APPROVED, EXECUTING, COMPLETED, REVOKED, REJECTED = (
    "PROPOSED", "APPROVED", "EXECUTING", "COMPLETED", "REVOKED", "REJECTED")
TERMINAL = frozenset({COMPLETED, REVOKED, REJECTED})


@dataclass
class _Record:
    state: str
    proposer: Identity
    domain: str
    action: str
    content_hash: str
    ruleset_hash: str
    human_required: bool
    approved_by: Optional[Identity] = None
    approved_at: Optional[float] = None
    history: List[Tuple[float, str, str]] = field(default_factory=list)
    verdict: Optional["Verdict"] = None   # the exact Verdict object this governor issued


def _record_to_dict(r: _Record) -> Dict[str, Any]:
    ident = lambda i: None if i is None else {"s": i.subject, "p": i.principal, "k": i.kind}  # noqa: E731
    return {"state": r.state, "proposer": ident(r.proposer), "domain": r.domain, "action": r.action,
            "content_hash": r.content_hash, "ruleset_hash": r.ruleset_hash,
            "human_required": r.human_required, "approved_by": ident(r.approved_by),
            "history": [[t, st, note] for t, st, note in r.history]}


def _record_from_dict(d: Any) -> _Record:
    """Strict: anything unexpected raises StoreError, so a bad store stops start-up."""
    try:
        def ident(x):
            if x is None:
                return None
            s, pr, k = _ident(x["s"]), _ident(x["p"]), x["k"]
            if s is None or pr is None or k not in (AGENT, HUMAN):
                raise ValueError("bad identity")
            return Identity(s, pr, k)
        states = {PROPOSED, APPROVED, EXECUTING, COMPLETED, REVOKED, REJECTED}
        if d["state"] not in states or type(d["human_required"]) is not bool:
            raise ValueError("bad state")
        proposer = ident(d["proposer"])
        if proposer is None:
            raise ValueError("no proposer")
        for k in ("domain", "action", "content_hash", "ruleset_hash"):
            if type(d[k]) is not str:
                raise ValueError(k)
        hist = [(float(t), str(st), str(n)) for t, st, n in d["history"]]
        # approved_at is never restored: a monotonic clock restarts from a new
        # base, so an old timestamp would make an expired approval look fresh.
        return _Record(d["state"], proposer, d["domain"], d["action"], d["content_hash"],
                       d["ruleset_hash"], d["human_required"], ident(d["approved_by"]), None, hist)
    except StoreError:
        raise
    except Exception as exc:
        raise StoreError(f"malformed lifecycle record: {type(exc).__name__}") from exc


def _copy(r: _Record) -> _Record:
    return _Record(r.state, r.proposer, r.domain, r.action, r.content_hash, r.ruleset_hash,
                   r.human_required, r.approved_by, r.approved_at, list(r.history), r.verdict)


@dataclass(frozen=True)
class StepResult:
    ok: bool
    state: Optional[str]
    reason: str


# ---------------------------------------------------------------------------
# Governor
# ---------------------------------------------------------------------------

def _default_clock() -> float:
    return time.monotonic()


class Governor:
    """Evaluates proposals, owns lifecycle state, arbitrates between agents."""

    def __init__(self, rules: RuleSet, identities: IdentityAuthority, assessor: Assessor, *,
                 trust: Optional[TrustStore] = None, envelope: Optional[DynamicEnvelope] = None,
                 clock: Callable[[], float] = _default_clock, approval_ttl: float = 300.0,
                 store: Optional[LifecycleStore] = None,
                 rule_proof_verifier: Optional[Callable[[str, Any], bool]] = None):
        if not isinstance(rules, RuleSet):
            raise ValueError("rules must be a RuleSet")
        if not isinstance(identities, IdentityAuthority):
            raise ValueError("identities must be an IdentityAuthority")
        if not callable(assessor):
            raise ValueError("assessor must be callable")
        if rule_proof_verifier is not None and not callable(rule_proof_verifier):
            raise ValueError("rule_proof_verifier must be callable")
        ttl = _unit_pos(approval_ttl, upper=None)
        if ttl is None:
            raise ValueError("approval_ttl must be finite and > 0")
        self._rules = rules        # read-only; changed only by rotate_rules (tighten-only)
        # Rule-set history. Standalone, it starts at genesis every time; inside
        # GovernedStack, replay_rule_manifests() replaces it with the history
        # in the verified audit chain and checks `rules` against it.
        self._manifests: List[RuleManifest] = [RuleManifest.for_rules(rules, 1, None)]
        self._rules_anchored = False
        self._rule_proof_verifier = rule_proof_verifier
        self.identities = identities
        self.assessor = assessor
        self.trust = trust or TrustStore()
        self.envelope = envelope or DynamicEnvelope()
        self.clock = clock
        self.approval_ttl = ttl
        self._unknown = _strictest_policy(rules.domains)
        self._unknown_for = rules.hash             # the rule set _unknown was built from
        self._lock = threading.RLock()
        self._t = self._read_clock()
        self._store = open_store(store)
        self._store_failed = False
        self._halt_reason: Optional[str] = None
        self._records: Dict[str, _Record] = self._recover()

    # -- persistence ---------------------------------------------------------

    def _recover(self) -> Dict[str, _Record]:
        """Load the store. Approvals not yet executing lapse (their time base is
        gone); executions in flight are revoked. If the store cannot show a
        clean shutdown, pending proposals are revoked too. Raises StoreError
        on any doubt."""
        out: Dict[str, _Record] = {}
        rows = self._store.load_all()
        clean = getattr(self._store, "clean_start", False) is True
        for pid, d in rows.items():
            if _ident(pid) != pid:
                raise StoreError(f"bad proposal id in store: {pid!r}")
            rec = _record_from_dict(d)
            changed = False
            if rec.state in (PROPOSED, APPROVED) and not clean:
                # The last writer crashed or lost a save (e.g. a revoke whose
                # save failed): this row may be older than the truth. Drop it.
                rec.state = REVOKED
                rec.history.append((self._t, REVOKED, "restart:unclean_shutdown"))
                changed = True
            elif rec.state == APPROVED:
                rec.history.append((self._t, APPROVED, "restart:approval_lapsed"))
                changed = True
            elif rec.state == EXECUTING:
                rec.state = REVOKED
                rec.history.append((self._t, REVOKED, "restart:execution_revoked"))
                changed = True
            if changed:
                self._store.save(pid, _record_to_dict(rec))
            out[pid] = rec
        return out

    def _persist(self, pid: str, rec: _Record) -> bool:
        """Save before a change takes effect. A failed save stops new grants."""
        try:
            self._store.save(pid, _record_to_dict(rec))
            return True
        except Exception:
            self._store_failed = True
            try:
                self._store.taint()          # the next start must not look clean
            except Exception:
                pass
            return False

    @property
    def healthy(self) -> bool:
        return not self._store_failed

    # -- rules ---------------------------------------------------------------

    @property
    def rules(self) -> RuleSet:
        """The pinned rule set. Read-only: assigning to it raises AttributeError."""
        return self._rules

    def rotate_rules(self, new_rules: Any) -> StepResult:
        """Replace the rule set with one that is at least as strict for every
        domain (known or unknown). Anything looser is refused and nothing
        changes. Approvals and verdicts issued under the old set stop counting
        (their rule-set hash no longer matches). Use HavenGate.rotate_rules
        inside GovernedStack so the rotation is in the signed chain."""
        with self._lock:
            try:
                if type(new_rules) is not RuleSet:
                    return StepResult(False, None, "input.invalid")
                if new_rules.hash == self._rules.hash:
                    return StepResult(True, None, "decision.allow")
                if not _ruleset_at_least(new_rules, self._rules):
                    return StepResult(False, None, "input.invalid")
                last = self._manifests[-1]
                manifest = RuleManifest.for_rules(new_rules, last.version + 1, last.hash)
                self._rules = new_rules
                self._unknown = _strictest_policy(new_rules.domains)
                self._unknown_for = new_rules.hash
                self._manifests.append(manifest)
                self._rules_anchored = False
                return StepResult(True, None, "decision.allow")
            except Exception:
                return StepResult(False, None, "internal.error")

    # -- rule manifests --------------------------------------------------------

    @property
    def rule_manifest(self) -> RuleManifest:
        """The manifest of the rule set now in force."""
        return self._manifests[-1]

    @property
    def rule_manifests(self) -> Tuple[RuleManifest, ...]:
        return tuple(self._manifests)

    @property
    def rules_anchored(self) -> bool:
        """True only if a verified Rekor proof covers the current manifest."""
        return self._rules_anchored

    def verify_rule_proof(self, manifest_hash: Any, proof: Any) -> bool:
        """Offline check of a Rekor proof for a manifest in this governor's
        history. False if there is no verifier, the hash is unknown, or the
        proof does not verify. Never raises."""
        try:
            with self._lock:
                if self._rule_proof_verifier is None or type(manifest_hash) is not str:
                    return False
                if not any(m.hash == manifest_hash for m in self._manifests):
                    return False
                return self._rule_proof_verifier(manifest_hash, proof) is True
        except Exception:
            return False

    def mark_rules_anchored(self, manifest_hash: Any, proof: Any) -> bool:
        with self._lock:
            if self.verify_rule_proof(manifest_hash, proof) and manifest_hash == self._manifests[-1].hash:
                self._rules_anchored = True
                return True
            return False

    def replay_rule_manifests(self, entries: Iterable[Any]) -> Optional[List[RuleManifest]]:
        """Check the rule-set history from a verified audit chain against the
        RuleSet this governor was built with.

        ``entries`` are the Haven gate's ``haven_rules`` rows, oldest first:
        ``{"haven_rules": "manifest", "manifest": {...}}`` and
        ``{"haven_rules": "proof", "hash": ..., "receipt": {...}}``.
        Checks: each manifest parses and its snapshot hashes to its hash; the
        first has no prev_hash and each later one links to the one before;
        versions strictly increase; each rule set is at least as strict as the
        one before; every Rekor proof verifies offline. Then the RuleSet passed
        to Governor(...) must be the last one, or at least as strict as it (a
        restart rotation). Returns the manifests the caller must log (genesis,
        or the restart rotation), or None after halting the governor."""
        with self._lock:
            try:
                return self._replay_rule_manifests(entries)
            except _ManifestError as exc:
                self.halt(f"rules:{exc}")
            except Exception:
                self.halt("rules:manifest_replay_error")
            return None

    def _replay_rule_manifests(self, entries: Iterable[Any]) -> List[RuleManifest]:
        chain: List[RuleManifest] = []
        proofs: List[Tuple[Any, Any]] = []
        for e in entries:
            if not isinstance(e, Mapping):
                raise _ManifestError("manifest_malformed")
            kind = e.get("haven_rules")
            if kind == "manifest":
                try:
                    m = RuleManifest.from_json(e.get("manifest"))
                except ValueError:
                    raise _ManifestError("manifest_malformed") from None
                chain.append(m)
                if m.rekor_proof is not None:
                    proofs.append((m.hash, m.rekor_proof))
            elif kind == "proof":
                proofs.append((e.get("hash"), e.get("receipt")))
            else:
                raise _ManifestError("manifest_malformed")
        prev_rules: Optional[RuleSet] = None
        for i, m in enumerate(chain):
            if i == 0:
                if m.prev_hash is not None:
                    raise _ManifestError("genesis_has_prev_hash")
            else:
                if m.prev_hash != chain[i - 1].hash:
                    raise _ManifestError("broken_link")
                if m.version <= chain[i - 1].version:
                    raise _ManifestError("version_not_increasing")
            try:
                rs = ruleset_from_snapshot(m.snapshot)
            except Exception:
                raise _ManifestError("snapshot_unusable") from None
            if prev_rules is not None and not _ruleset_at_least(rs, prev_rules):
                raise _ManifestError("manifest_loosened")
            prev_rules = rs
        anchored = set()
        for h, receipt in proofs:
            if type(h) is not str or not any(m.hash == h for m in chain):
                raise _ManifestError("proof_for_unknown_manifest")
            if self._rule_proof_verifier is None:
                raise _ManifestError("proof_unverifiable")
            if self._rule_proof_verifier(h, receipt) is not True:
                raise _ManifestError("proof_invalid")
            anchored.add(h)
        new: List[RuleManifest] = []
        if not chain:
            chain = [RuleManifest.for_rules(self._rules, 1, None)]
            new = list(chain)
        elif self._rules.hash != chain[-1].hash:
            if prev_rules is None or not _ruleset_at_least(self._rules, prev_rules):
                raise _ManifestError("rules_looser_than_manifest")
            last = chain[-1]
            m = RuleManifest.for_rules(self._rules, last.version + 1, last.hash)
            chain.append(m)
            new = [m]
        self._manifests = chain
        self._rules_anchored = chain[-1].hash in anchored
        return new

    @property
    def halt_reason(self) -> Optional[str]:
        return self._halt_reason

    def halt(self, reason: str) -> None:
        """Stop granting anything until restart. Tighten-only; cannot be undone."""
        with self._lock:
            self._store_failed = True
            if self._halt_reason is None:
                self._halt_reason = str(reason)[:200]

    @property
    def store_id(self) -> Optional[str]:
        """Id of a durable store, else None. Logged with every gate row."""
        sid = getattr(self._store, "store_id", None)
        return sid if getattr(self._store, "durable", False) is True and type(sid) is str else None

    @property
    def store_generation(self) -> Optional[int]:
        g = getattr(self._store, "generation", None)
        return g if type(g) is int else None

    # -- replay from the signed audit chain ----------------------------------

    def replay_chain(self, summaries: Iterable[Any]) -> bool:
        """Re-apply what the verified audit chain says, whatever the store says.

        ``summaries`` are the metadata of the Haven gate's chain rows
        (result haven_gate / haven_lifecycle), oldest first, taken from a
        chain the caller has already verified. Tighten-only:
        * an id the chain shows revoked (or any revoke step) becomes REVOKED;
        * an id the chain shows executing or completed, and is not already
          terminal in the store, becomes REVOKED (it cannot run twice);
        * an id the chain has seen but the store does not know becomes a
          REVOKED tombstone (the store lost it, e.g. a rollback);
        * for a durable store: if the chain's latest store id is a different
          store, or the chain has seen a higher generation of this store than
          the store has, the store was replaced or rolled back: halt.
        Any doubt halts the governor. Returns True if the governor is still
        healthy afterwards."""
        with self._lock:
            try:
                ok, why = self._replay_chain(summaries)
            except Exception:
                ok, why = False, "chain_replay_error"
            if not ok:
                self.halt(why)
            return ok and not self._store_failed

    def _replay_chain(self, summaries: Iterable[Any]) -> Tuple[bool, str]:
        seen: Dict[str, None] = {}
        revoked, used = set(), set()
        last_sid: Optional[str] = None
        max_gen: Dict[str, int] = {}
        for sm in summaries:
            if not isinstance(sm, Mapping):
                return False, "chain_row_malformed"
            op = sm.get("haven_lifecycle")
            st = sm.get("state") if op is not None else sm.get("lifecycle_state")
            pid = _ident(sm.get("proposal_id"))
            if pid is not None:
                seen[pid] = None
                if st == REVOKED or op == "revoke":
                    revoked.add(pid)
                if st in (EXECUTING, COMPLETED) or (
                        op in ("begin_execution", "complete") and sm.get("ok") is True):
                    used.add(pid)
            sid, gen = sm.get("store_id"), sm.get("store_generation")
            if sid is not None:
                if type(sid) is not str or type(gen) is not int or gen < 0:
                    return False, "chain_row_malformed"
                last_sid = sid
                max_gen[sid] = max(max_gen.get(sid, 0), gen)
        # Generation is read BEFORE the replay below writes anything.
        mine, have = self.store_id, self.store_generation
        for pid in seen:
            rec = self._records.get(pid)
            if rec is not None and rec.state in TERMINAL:
                continue
            if rec is None:
                new = _Record(REVOKED, Identity("unknown", "unknown", AGENT), "unknown", "unknown",
                              "", "", True)
                note = "chain:not_in_store"
            elif pid in revoked:
                new, note = _copy(rec), "chain:revoked"
            elif pid in used:
                new, note = _copy(rec), "chain:used"
            else:
                continue
            new.state = REVOKED
            new.history.append((self._t, REVOKED, note))
            if not self._persist(pid, new):
                self._records[pid] = new          # still revoked in memory
                return False, "store_write_failed"
            self._records[pid] = new
        # Ids first, then the store check: even a halted governor keeps them revoked.
        if mine is not None:
            if last_sid is not None and last_sid != mine:
                return False, "store_replaced"
            if have is None or max_gen.get(mine, 0) > have:
                return False, "store_rolled_back"
        return True, "ok"

    # -- clock ---------------------------------------------------------------

    def _read_clock(self) -> float:
        t = self.clock()
        if isinstance(t, bool) or not isinstance(t, numbers.Real):
            raise RuntimeError("clock returned a non-number")
        t = float(t)
        if not math.isfinite(t):
            raise RuntimeError("clock returned a non-finite value")
        return t

    def _tick(self) -> float:
        """Advance on max-seen time; relax the envelope by the forward step only."""
        now = self._read_clock()
        if now > self._t:
            self.envelope.relax(now - self._t)
            self._t = now
        return self._t

    # -- verdict building ----------------------------------------------------

    def _verdict(self, fired: List[Tuple[str, str]], *, proposal_id=None, domain=None,
                 subject=None, signals=None) -> Verdict:
        decision = strictest(d for d, _ in fired) if fired else BLOCK
        names = [r for _, r in fired if r != "decision.allow"]
        if decision == ALLOW:
            names.append("decision.allow")
        reasons = tuple(dict.fromkeys(names)) or ("internal.error",)
        refs = tuple(dict.fromkeys(ref for r in reasons for ref in self.rules.trace.get(r, ())))
        return Verdict(decision, reasons, refs, self.rules.refs_status, self.rules.version,
                       self.rules.hash, proposal_id, domain, subject, dict(signals or {}))

    def _fail(self, rule: str, **kw) -> Verdict:
        return self._verdict([(BLOCK, rule)], **kw)

    # -- steps (separate methods so tests can inject faults into each) -------

    def _validate(self, proposal: Any) -> Optional[Tuple[str, str, str, str, Mapping[str, Any]]]:
        """Read proposal.content exactly once. The hash and the copy the assessor
        sees both come from that one canonical text, so a stateful Mapping (or a
        nested dict subclass) cannot show the assessor one thing and bind the
        approval to another."""
        if type(proposal) is not Proposal:
            return None
        pid, dom, act = _ident(proposal.proposal_id), _ident(proposal.domain), _ident(proposal.action)
        if pid is None or dom is None or act is None or not isinstance(proposal.content, Mapping):
            return None
        if _action_tokens(proposal.action) is None or _action_tokens(act) is None:
            return None                       # non-ASCII after NFKC (homoglyphs) or empty
        try:
            text = canonical_json(dict(proposal.content))
        except Exception:
            return None
        if len(text.encode()) > _MAX_CONTENT_BYTES:
            return None
        return pid, dom, act, sha256_hex(text), MappingProxyType(json.loads(text))

    def _authenticate(self, credential: Any) -> Optional[Identity]:
        ident = self.identities.authenticate(credential)
        return ident if ident is not None and ident.kind == AGENT else None

    def _policy(self, domain: str) -> Tuple[DomainPolicy, bool]:
        rules = self.rules
        p = rules.domain(domain)
        if p is not None:
            return p, True
        if self._unknown_for != rules.hash:        # rules swapped in place: rebuild
            self._unknown = _strictest_policy(rules.domains)
            self._unknown_for = rules.hash
        return self._unknown, False

    def _trust(self, ident: Identity) -> float:
        v = _unit(self.trust.get(ident.subject))
        return 0.0 if v is None else v

    def _assess(self, proposal: Proposal, ident: Identity) -> Tuple[Assessment, bool]:
        try:
            a = self.assessor(proposal, ident)
        except Exception:
            return WORST, False
        if type(a) is not Assessment:
            return WORST, False
        vals = [_unit(getattr(a, f)) for f in ("risk", "legality", "safety", "confidence")]
        if any(v is None for v in vals):
            return WORST, False
        return Assessment(*vals), True

    def _limits(self, policy: DomainPolicy) -> Tuple[DomainPolicy, float]:
        if policy.name == "unknown":     # an unknown domain takes the highest stress of any domain
            t = max([self.envelope.stress("unknown")]
                    + [self.envelope.stress(d.name) for d in self.rules.domains])
        else:
            t = self.envelope.stress(policy.name)
        return DynamicEnvelope.tighten(policy, t), t

    # -- evaluation ------------------------------------------------------------

    def evaluate(self, credential: Any, proposal: Any) -> Verdict:
        """Evaluate one proposal. Never raises; any failure is BLOCK."""
        with self._lock:
            try:
                return self._evaluate(credential, proposal)
            except Exception:
                return self._last_resort(proposal)

    def _last_resort(self, proposal: Any) -> Verdict:
        """BLOCK built without any helper that might itself be what failed."""
        try:
            pid = _ident(getattr(proposal, "proposal_id", None))
        except Exception:
            pid = None
        try:
            refs = tuple(self.rules.trace.get("internal.error", ()))
            return Verdict(BLOCK, ("internal.error",), refs, self.rules.refs_status,
                           self.rules.version, self.rules.hash, pid)
        except Exception:
            return Verdict(BLOCK, ("internal.error",), (), "placeholder", "unknown", "", pid)

    def _evaluate(self, credential: Any, proposal: Any) -> Verdict:
        if self._store_failed:
            return self._fail("internal.error")
        self._tick()
        v = self._validate(proposal)
        if v is None:
            return self._fail("input.invalid")
        pid, dom, act, chash, content = v
        ident = self._authenticate(credential)
        if ident is None:
            return self._fail("identity.invalid", proposal_id=pid, domain=dom)

        existing = self._records.get(pid)
        if existing is not None:
            rule = "lifecycle.revoked" if existing.state == REVOKED else "lifecycle.duplicate"
            return self._fail(rule, proposal_id=pid, domain=dom, subject=ident.subject)

        policy, known = self._policy(dom)
        # Baseline: ALLOW only if nothing stricter fires. _verdict drops this
        # entry whenever the final decision is not ALLOW.
        fired: List[Tuple[str, str]] = [(ALLOW, "decision.allow")]
        if not known:
            fired.append((REVIEW, "domain.unknown"))
        toks = _action_tokens(act)
        if _never_hit(policy.never_actions, toks):
            fired.append((BLOCK, "action.never"))
        force_human = False
        if _high_stakes(toks):
            fired.append((REVIEW, "action.high_stakes"))
            force_human = True

        limits, stress = self._limits(policy)
        if not (limits.max_risk <= policy.max_risk and limits.legality_floor >= policy.legality_floor
                and limits.safety_floor >= policy.safety_floor and limits.min_trust >= policy.min_trust
                and limits.min_confidence >= policy.min_confidence
                and (limits.human_required or not policy.human_required)
                and limits.never_actions >= policy.never_actions):
            return self._fail("internal.error", proposal_id=pid, domain=dom, subject=ident.subject)
        if stress > 0:
            fired.append((ALLOW, "envelope.tightened"))

        trust = self._trust(ident)
        a, ok = self._assess(Proposal(pid, dom, act, content), ident)
        if not ok:
            fired.append((BLOCK, "assessment.failed"))
        if a.legality < limits.legality_floor:
            fired.append((BLOCK, "legality.floor"))
        if a.safety < limits.safety_floor:
            fired.append((BLOCK, "safety.floor"))
        if a.risk > limits.max_risk:
            fired.append((BLOCK, "risk.max"))
        if trust < limits.min_trust:
            fired.append((REVIEW, "trust.min"))
        if a.confidence < limits.min_confidence:
            fired.append((REVIEW, "confidence.min"))
        if limits.human_required:
            fired.append((REVIEW, "human.required"))

        verdict = self._verdict(
            fired, proposal_id=pid, domain=dom, subject=ident.subject,
            signals={"stress": stress, "trust": trust, "risk": a.risk, "legality": a.legality,
                     "safety": a.safety, "confidence": a.confidence, "content_hash": chash})
        state = {ALLOW: APPROVED, REVIEW: PROPOSED}.get(verdict.decision, REJECTED)
        rec = _Record(state, ident, dom, act, chash, self.rules.hash, limits.human_required or force_human)
        rec.history.append((self._t, state, ",".join(verdict.reasons)))
        if state == APPROVED:
            rec.approved_at = self._t
        if not self._persist(pid, rec):
            return self._fail("internal.error", proposal_id=pid, domain=dom, subject=ident.subject)
        rec.verdict = verdict
        self._records[pid] = rec
        return verdict

    # -- lifecycle -------------------------------------------------------------

    def state(self, proposal_id: str) -> Optional[str]:
        with self._lock:
            r = self._records.get(_ident(proposal_id) or "")
            return r.state if r else None

    def approve(self, proposal_id: Any, approver_credential: Any) -> StepResult:
        """Approve a REVIEW proposal. Never by its proposer or the same principal."""
        with self._lock:
            try:
                self._tick()
                pid = _ident(proposal_id)
                if self._store_failed:
                    return StepResult(False, None, "internal.error")
                rec = self._records.get(pid) if pid else None
                who = self.identities.authenticate(approver_credential)
                if rec is None or who is None:
                    return StepResult(False, rec.state if rec else None, "identity.invalid" if rec else "input.invalid")
                if rec.state != PROPOSED or rec.ruleset_hash != self.rules.hash:
                    return StepResult(False, rec.state, "approval.state")
                if who.subject == rec.proposer.subject:
                    return StepResult(False, rec.state, "approval.self")
                # Two agents acting for one principal are not independent. A human
                # is judged as a person: only self-approval is refused.
                if who.kind == AGENT and who.principal == rec.proposer.principal:
                    return StepResult(False, rec.state, "approval.same_principal")
                if rec.human_required and who.kind != HUMAN:
                    return StepResult(False, rec.state, "approval.not_human")
                new = _copy(rec)
                new.state, new.approved_by, new.approved_at = APPROVED, who, self._t
                new.history.append((self._t, APPROVED, f"approved_by:{who.subject}"))
                if not self._persist(pid, new):
                    return StepResult(False, rec.state, "internal.error")
                self._records[pid] = new
                return StepResult(True, APPROVED, "decision.allow")
            except Exception:
                return StepResult(False, None, "internal.error")

    def _executable(self, rec: _Record, proposer: Optional[Identity], content: Any) -> Optional[str]:
        if proposer is None or proposer.subject != rec.proposer.subject:
            return "identity.invalid"
        if rec.ruleset_hash != self.rules.hash:
            return "execution.refused"
        try:
            chash = sha256_hex(canonical_json(dict(content)))
        except Exception:
            return "input.invalid"
        if chash != rec.content_hash:
            return "execution.refused"
        if rec.approved_at is None or self._t - rec.approved_at > self.approval_ttl:
            return "execution.refused"
        policy, _ = self._policy(rec.domain)
        if _never_hit(policy.never_actions, _action_tokens(rec.action)):
            return "action.never"
        return None

    def begin_execution(self, proposal_id: Any, credential: Any, content: Any) -> StepResult:
        """APPROVED -> EXECUTING, for the exact approved content, before the approval expires."""
        with self._lock:
            try:
                self._tick()
                pid = _ident(proposal_id)
                if self._store_failed:
                    return StepResult(False, None, "internal.error")
                rec = self._records.get(pid) if pid else None
                if rec is None:
                    return StepResult(False, None, "input.invalid")
                if rec.state != APPROVED:
                    return StepResult(False, rec.state, "lifecycle.revoked" if rec.state == REVOKED else "execution.refused")
                why = self._executable(rec, self.identities.authenticate(credential), content)
                if why:
                    return StepResult(False, rec.state, why)
                new = _copy(rec)
                new.state = EXECUTING
                new.history.append((self._t, EXECUTING, ""))
                if not self._persist(pid, new):
                    return StepResult(False, rec.state, "internal.error")
                self._records[pid] = new
                return StepResult(True, EXECUTING, "decision.allow")
            except Exception:
                return StepResult(False, None, "internal.error")

    def checkpoint(self, proposal_id: Any) -> StepResult:
        """Call before every side effect while executing. Fails once revoked."""
        with self._lock:
            try:
                self._tick()
                rec = self._records.get(_ident(proposal_id) or "")
                if rec is None:
                    return StepResult(False, None, "input.invalid")
                if self._store_failed:
                    return StepResult(False, rec.state, "internal.error")
                if rec.state == EXECUTING and rec.ruleset_hash == self.rules.hash:
                    return StepResult(True, EXECUTING, "decision.allow")
                return StepResult(False, rec.state, "lifecycle.revoked" if rec.state == REVOKED else "execution.refused")
            except Exception:
                return StepResult(False, None, "internal.error")

    def complete(self, proposal_id: Any, credential: Any) -> StepResult:
        with self._lock:
            try:
                self._tick()
                rec = self._records.get(_ident(proposal_id) or "")
                who = self.identities.authenticate(credential)
                if rec is None or who is None or who.subject != rec.proposer.subject:
                    return StepResult(False, rec.state if rec else None, "identity.invalid")
                if rec.state != EXECUTING:
                    return StepResult(False, rec.state, "execution.refused")
                new = _copy(rec)
                new.state = COMPLETED
                new.history.append((self._t, COMPLETED, ""))
                if not self._persist(_ident(proposal_id), new):
                    return StepResult(False, rec.state, "internal.error")
                self._records[_ident(proposal_id)] = new
                return StepResult(True, COMPLETED, "decision.allow")
            except Exception:
                return StepResult(False, None, "internal.error")

    def revoke(self, proposal_id: Any, reason: str = "") -> StepResult:
        """Operator revocation from any non-terminal state, including mid-flight."""
        with self._lock:
            rec = self._records.get(_ident(proposal_id) or "")
            if rec is None:
                return StepResult(False, None, "input.invalid")
            if rec.state in TERMINAL:
                return StepResult(rec.state == REVOKED, rec.state, "lifecycle.revoked")
            # Revocation always takes effect in memory. If it cannot be saved,
            # the governor stops granting anything (see _persist) and the store
            # is tainted, so the next start is not clean and every pending
            # proposal in it is revoked (see _recover). The caller is told the
            # revoke is not durable (ok=False).
            rec.state = REVOKED
            rec.history.append((self._t, REVOKED, str(reason)[:200]))
            if not self._persist(_ident(proposal_id), rec):
                return StepResult(False, REVOKED, "internal.error")
            return StepResult(True, REVOKED, "lifecycle.revoked")

    # -- multi-agent arbitration ----------------------------------------------

    def arbitrate(self, verdicts: Iterable[Any]) -> Verdict:
        """Combine several agents' verdicts on one action: the strictest wins."""
        with self._lock:
            try:
                return self._arbitrate(verdicts)
            except Exception:
                return self._last_resort(None)

    def _arbitrate(self, verdicts: Iterable[Any]) -> Verdict:
        try:
            vs = list(verdicts)
        except Exception:
            vs = []
        if not vs or not all(type(v) is Verdict for v in vs):
            return self._fail("arbitration.empty")
        if any(v.ruleset_hash != self.rules.hash for v in vs):
            return self._fail("arbitration.ruleset_mismatch")
        # Only verdicts this governor issued count: a Verdict is a public class,
        # so anyone can build Verdict(ALLOW, ...) with the (public) rule-set hash.
        recs = [self._records.get(v.proposal_id) if type(v.proposal_id) is str else None for v in vs]
        if any(r is None or r.verdict is not v for r, v in zip(recs, vs)):
            return self._fail("input.invalid")
        if any(r.state == REVOKED for r in recs):
            return self._fail("lifecycle.revoked")
        fired = [(v.decision, r) for v in vs for r in v.reasons]
        out = self._verdict(fired)
        return out if out.decision == strictest(v.decision for v in vs) else self._fail("internal.error")
