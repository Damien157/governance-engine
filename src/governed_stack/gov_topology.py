"""Topological diagnostics on the governance configuration itself.

Checks the *shape* of the governance setup, not individual requests:

delegation_cycle
    A directed cycle in the agent -> agent delegation graph (A delegates to B,
    B back to A, or A to itself). Found with Tarjan's strongly connected
    components (linear time), so no cycle is missed and there is no
    exponential enumeration.
rule_cycle
    A directed cycle in the rule / policy dependency graph (rule X depends on
    rule Y ... depends on X).
forbidden_reachable
    Some agent can reach a forbidden action, directly (it holds the
    capability) or through any chain of delegations, and that agent is not
    explicitly allowed that action. The finding carries one shortest path.

Any finding gives a BLOCK floor; a malformed graph gives BLOCK as well. There is
no REVIEW level: these are configuration errors, not judgement calls.

Labels must match ``[A-Za-z0-9_.:@-]+`` (agents, rules) or ``[a-z0-9_.:-]+``
(actions), so a forbidden action cannot be dodged with different case, spaces
or lookalike letters: such a label is malformed, which is BLOCK.

The elementary graph numbers (components, cyclomatic number) are computed with
``diagnostics.invariant_topology.compute_graph_topology`` and reported as
statistics only; a nonzero cyclomatic number on its own does not mean a
directed cycle, so it is never used as a decision input.
"""
from __future__ import annotations

import collections
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .stack import ensure_import_paths

ensure_import_paths()
from diagnostics.invariant_topology import compute_graph_topology  # noqa: E402

OK = "OK"
BLOCK = "BLOCK"

_AGENT_RE = re.compile(r"^[A-Za-z0-9_.:@\-]{1,128}$")
_ACTION_RE = re.compile(r"^[a-z0-9_.:\-]{1,128}$")
MAX_NODES = 10_000
MAX_EDGES = 100_000


class TopologyInputError(ValueError):
    """Malformed governance graph; always turned into BLOCK."""


Graph = Dict[str, Tuple[str, ...]]


def _label(x: Any, rx: "re.Pattern[str]", what: str) -> str:
    if type(x) is not str or not rx.match(x):
        raise TopologyInputError(f"{what}: bad label")
    return x


def _graph(g: Any, what: str, key_rx: "re.Pattern[str]", val_rx: "re.Pattern[str]") -> Graph:
    """Mapping[str, list/tuple/set/frozenset of str] -> canonical sorted graph."""
    if g is None:
        return {}
    if not isinstance(g, Mapping):
        raise TopologyInputError(f"{what}: not a mapping")
    out: Graph = {}
    edges = 0
    for k, vs in g.items():
        k = _label(k, key_rx, f"{what} key")
        if not isinstance(vs, (list, tuple, set, frozenset)):
            raise TopologyInputError(f"{what}[{k}]: targets must be a list/tuple/set")
        tgt = sorted({_label(v, val_rx, f"{what}[{k}] target") for v in vs})
        edges += len(tgt)
        out[k] = tuple(tgt)
    if len(out) > MAX_NODES or edges > MAX_EDGES:
        raise TopologyInputError(f"{what}: graph too large")
    return out


def _labels(xs: Any, rx: "re.Pattern[str]", what: str) -> Tuple[str, ...]:
    if xs is None:
        return ()
    if not isinstance(xs, (list, tuple, set, frozenset)):
        raise TopologyInputError(f"{what}: must be a list/tuple/set")
    return tuple(sorted({_label(x, rx, what) for x in xs}))


def strongly_connected_cycles(g: Graph) -> List[List[str]]:
    """Every SCC that contains a cycle (size > 1, or a self-loop), sorted.

    Iterative Tarjan, so deep graphs cannot hit the recursion limit.
    """
    nodes = set(g)
    for vs in g.values():
        nodes.update(vs)
    index: Dict[str, int] = {}
    low: Dict[str, int] = {}
    on: set = set()
    st: List[str] = []
    out: List[List[str]] = []
    counter = 0
    for root in sorted(nodes):
        if root in index:
            continue
        work = [(root, iter(g.get(root, ())))]
        index[root] = low[root] = counter
        counter += 1
        st.append(root)
        on.add(root)
        while work:
            v, it = work[-1]
            w = next(it, None)
            if w is not None:
                if w not in index:
                    index[w] = low[w] = counter
                    counter += 1
                    st.append(w)
                    on.add(w)
                    work.append((w, iter(g.get(w, ()))))
                elif w in on:
                    low[v] = min(low[v], index[w])
                continue
            work.pop()
            if work:
                u = work[-1][0]
                low[u] = min(low[u], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    x = st.pop()
                    on.discard(x)
                    comp.append(x)
                    if x == v:
                        break
                if len(comp) > 1 or v in g.get(v, ()):
                    out.append(sorted(comp))
    return sorted(out)


def _stats(g: Graph) -> Dict[str, Any]:
    edges = [(u, v) for u, vs in g.items() for v in vs]
    comps, betti1, _spec, n, e = compute_graph_topology(edges)
    return {"nodes": n, "edges": e, "components": comps, "cyclomatic": betti1}


def _forbidden_paths(delegation: Graph, capabilities: Graph, forbidden: Tuple[str, ...],
                     allowed: Graph) -> List[Dict[str, Any]]:
    """For each agent, BFS over delegation; report every forbidden action reached."""
    fset = set(forbidden)
    if not fset:
        return []
    agents = set(delegation) | set(capabilities) | set(allowed)
    for vs in delegation.values():
        agents.update(vs)
    findings: List[Dict[str, Any]] = []
    for a in sorted(agents):
        ok = set(allowed.get(a, ()))
        parent: Dict[str, Optional[str]] = {a: None}
        q = collections.deque([a])
        reported: set = set()
        while q:
            b = q.popleft()
            for act in capabilities.get(b, ()):
                if act in fset and act not in ok and act not in reported:
                    reported.add(act)
                    path = [b]
                    while parent[path[-1]] is not None:
                        path.append(parent[path[-1]])  # type: ignore[arg-type]
                    findings.append({"agent": a, "action": act, "path": list(reversed(path)) + [act]})
            for c in delegation.get(b, ()):
                if c not in parent:
                    parent[c] = b
                    q.append(c)
    return findings


@dataclass(frozen=True)
class TopologyResult:
    level: str
    floor: Optional[str]
    findings: Tuple[Dict[str, Any], ...]
    stats: Dict[str, Any]
    config_hash: str

    @property
    def topology_score(self) -> float:
        """Informational score in [0, 1]; 1 = no findings. Never used for the decision.

        0.0 for a malformed graph, else 1 / (1 + number of findings), 6 places.
        """
        if any(f.get("name") == "malformed_graph" for f in self.findings):
            return 0.0
        return round(1.0 / (1.0 + len(self.findings)), 6)

    @property
    def reason_codes(self) -> List[str]:
        out: List[str] = []
        for f in self.findings:
            name = "invalid_input" if f["name"] == "malformed_graph" else f["name"]
            if name not in out:
                out.append(name)
        return out

    def to_audit(self) -> Dict[str, Any]:
        body = {
            "layer": "topology",
            "level": self.level,
            "topology_score": self.topology_score,
            "floor": self.floor,
            "signals": [dict(f) for f in self.findings],
            "stats": dict(self.stats),
            "config_hash": self.config_hash,
        }
        digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return {**body, "result_hash": digest}


def diagnose(
    delegation: Any = None,
    rule_deps: Any = None,
    capabilities: Any = None,
    forbidden_actions: Any = None,
    allowed: Any = None,
) -> TopologyResult:
    """Validate and check one governance configuration. Never raises."""
    try:
        d = _graph(delegation, "delegation", _AGENT_RE, _AGENT_RE)
        r = _graph(rule_deps, "rule_deps", _AGENT_RE, _AGENT_RE)
        cap = _graph(capabilities, "capabilities", _AGENT_RE, _ACTION_RE)
        fb = _labels(forbidden_actions, _ACTION_RE, "forbidden_actions")
        al = _graph(allowed, "allowed", _AGENT_RE, _ACTION_RE)
        canon = json.dumps({"delegation": d, "rule_deps": r, "capabilities": cap,
                            "forbidden_actions": fb, "allowed": al}, sort_keys=True, separators=(",", ":"))
        cfg_hash = hashlib.sha256(("gov-topology-v1:" + canon).encode()).hexdigest()
    except Exception as exc:  # noqa: BLE001 - malformed graph is BLOCK
        f = {"name": "malformed_graph", "error": type(exc).__name__,
             "detail": str(exc)[:160] if isinstance(exc, TopologyInputError) else ""}
        return TopologyResult(BLOCK, BLOCK, (f,), {}, "malformed")

    findings: List[Dict[str, Any]] = []
    for comp in strongly_connected_cycles(d):
        findings.append({"name": "delegation_cycle", "nodes": comp})
    for comp in strongly_connected_cycles(r):
        findings.append({"name": "rule_cycle", "nodes": comp})
    for f in _forbidden_paths(d, cap, fb, al):
        findings.append({"name": "forbidden_reachable", **f})
    stats = {"delegation": _stats(d), "rule_deps": _stats(r)}
    level = BLOCK if findings else OK
    return TopologyResult(level, BLOCK if findings else None, tuple(findings), stats, cfg_hash)


class TopologyMonitor:
    """Holds one governance configuration for ``GovernedStack(topology_monitor=...)``.

    The configuration is validated and copied once at construction; ``check``
    re-runs the diagnosis on that frozen copy each time (cheap for the graph
    sizes governance configs have).
    """

    def __init__(self, *, delegation: Any = None, rule_deps: Any = None, capabilities: Any = None,
                 forbidden_actions: Any = None, allowed: Any = None) -> None:
        self._spec = json.loads(json.dumps({
            "delegation": _freeze(delegation), "rule_deps": _freeze(rule_deps),
            "capabilities": _freeze(capabilities), "forbidden_actions": _freeze(forbidden_actions),
            "allowed": _freeze(allowed),
        }))

    def check(self, context: Optional[Mapping[str, Any]] = None) -> TopologyResult:
        s = self._spec
        return diagnose(s["delegation"], s["rule_deps"], s["capabilities"],
                        s["forbidden_actions"], s["allowed"])


def _freeze(x: Any) -> Any:
    """JSON-able snapshot that keeps malformed input malformed (so diagnose BLOCKs)."""
    if x is None:
        return None
    if isinstance(x, Mapping):
        return {(k if type(k) is str else f"\x00bad:{type(k).__name__}"): _freeze_vals(v) for k, v in x.items()}
    if isinstance(x, (list, tuple, set, frozenset)):
        return _freeze_vals(x)
    return f"\x00bad:{type(x).__name__}"


def _freeze_vals(vs: Any) -> Any:
    if isinstance(vs, (list, tuple, set, frozenset)):
        return [v if type(v) is str else f"\x00bad:{type(v).__name__}" for v in vs]
    return f"\x00bad:{type(vs).__name__}"
