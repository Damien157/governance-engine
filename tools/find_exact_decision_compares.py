#!/usr/bin/env python3
"""Find exact string compares against gate decisions (fail-open candidates).

    python tools/find_exact_decision_compares.py src/           # scan a tree
    python tools/find_exact_decision_compares.py path/to/f.py   # scan a file
    python tools/find_exact_decision_compares.py --strict src/  # also ALLOW-only

A decision that reaches a comparison un-normalised (``"block"``, ``" BLOCK"``,
``"Block"``) is not equal to ``"BLOCK"``, so ``x == "BLOCK"`` is False and
``x != "BLOCK"`` is True: both fail OPEN. Every hit must either

* go through ``governed_stack.decision_norm`` (``is_block`` / ``tighten`` /
  ``normalize_decision``), or
* be marked ``# decision-normalised: <reason>`` on the line of the comparison
  once you have confirmed the value always comes from a normalised source (a
  ``BioPolicyResult``, a ``GovernedStack.govern`` envelope, or a literal this
  module produced). The reason must be at least two words; a bare
  ``# decision-normalised`` marker does not count and is reported as a hit.

A compare is flagged when one side is a string literal naming a decision and
the operator is ``==``, ``!=``, ``in`` or ``not in`` (including a tuple, list
or set of literals), or when a ``match`` statement has a string-literal case
that names a decision. Output lines are ``path:line: FAIL-OPEN? <source>``.
Exit status is 1 on any hit, 0 on none, 2 on a parse/usage error.

AST-based, so strings, comments and docstrings that merely mention a decision
are not flagged. It does not follow data flow: a compare against a variable
holding "BLOCK" is not seen.
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import Iterable, List, Tuple

DECISIONS = frozenset({"ALLOW", "ALLOW_CANDIDATE", "REVIEW", "BLOCK"})
# "ALLOW" alone is the fail-closed direction: an un-normalised "allow" is simply
# not equal to "ALLOW", so ``== "ALLOW"`` denies and ``!= "ALLOW"`` denies. It is
# only reported with --strict. Any literal that names a stricter decision (or
# ALLOW_CANDIDATE, which a caller escalates) is always reported.
STRICT_ONLY = frozenset({"ALLOW"})
# A bare "# decision-normalised" is not enough: a reason of at least two
# words must follow the colon, e.g. "# decision-normalised: already passed denial()".
MARKER_RE = re.compile(r"#\s*decision-normalised:\s*\S+\s+\S+")
_OPS = (ast.Eq, ast.NotEq, ast.In, ast.NotIn)


def _decision_literals(node: ast.AST, strict: bool = False) -> bool:
    """True if ``node`` is a decision string literal or a collection of them."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        v = node.value.strip().upper()
        return v in DECISIONS and (strict or v not in STRICT_ONLY)
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return any(_decision_literals(e, strict) for e in node.elts)
    return False


def scan_source(
    source: str, filename: str = "<src>", strict: bool = False
) -> List[Tuple[int, str]]:
    """Return ``(lineno, source line)`` for each unmarked fail-open candidate."""
    tree = ast.parse(source, filename=filename)
    lines = source.splitlines()
    hits: List[Tuple[int, str]] = []

    def marked(node: ast.AST) -> bool:
        lo = getattr(node, "lineno", 1)
        hi = getattr(node, "end_lineno", lo) or lo
        return any(MARKER_RE.search(lines[i - 1]) for i in range(lo, hi + 1))

    for node in ast.walk(tree):
        flagged = False
        if isinstance(node, ast.Compare):
            operands = [node.left, *node.comparators]
            for i, op in enumerate(node.ops):
                if isinstance(op, _OPS) and (
                    _decision_literals(operands[i], strict)
                    or _decision_literals(operands[i + 1], strict)
                ):
                    flagged = True
        elif isinstance(node, ast.match_case):
            pat = node.pattern
            subs = pat.patterns if isinstance(pat, ast.MatchOr) else [pat]
            flagged = any(
                isinstance(p, ast.MatchValue) and _decision_literals(p.value, strict)
                for p in subs
            )
        if flagged and not marked(node):
            ln = getattr(node, "lineno", None) or node.pattern.lineno  # type: ignore[attr-defined]
            hits.append((ln, lines[ln - 1].strip()))
    return sorted(set(hits))


def _iter_py(paths: Iterable[str]) -> Iterable[Path]:
    for p in map(Path, paths):
        if p.is_dir():
            yield from sorted(
                f for f in p.rglob("*.py") if "__pycache__" not in f.parts
            )
        else:
            yield p


def scan_paths(paths: Iterable[str], strict: bool = False) -> List[str]:
    out: List[str] = []
    for f in _iter_py(paths):
        for ln, text in scan_source(f.read_text(encoding="utf-8"), str(f), strict):
            out.append(f"{f}:{ln}: FAIL-OPEN? {text}")
    return out


def main(argv: List[str]) -> int:
    strict = "--strict" in argv
    argv = [a for a in argv if a != "--strict"]
    if not argv:
        print(__doc__.split("\n\n")[0], file=sys.stderr)
        return 2
    try:
        hits = scan_paths(argv, strict)
    except (OSError, SyntaxError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for h in hits:
        print(h)
    print(f"{len(hits)} fail-open candidate(s)", file=sys.stderr)
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
