"""Negative controls: the suite must FAIL on every deliberately broken governor.

Each mutant is core.py with one safety property broken. If the suite passes on
any of them, the suite has a gap: this script exits 1 and names it.
A mutant that does not compile, or whose anchor text is not found exactly
once, is an error, not a kill.

Run:  python check_negative_controls.py
"""
from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
CORE = ROOT / "src" / "haven_core" / "core.py"
REAL = CORE.read_text()

MUTANTS = [
    ("strictest picks the most lenient",
     "if out is None or SEVERITY[d] > SEVERITY[out]:",
     "if out is None or SEVERITY[d] < SEVERITY[out]:"),
    ("unknown domain ignores never-lists",
     "never_actions=frozenset().union(*(d.never_actions for d in ds)) if ds else frozenset(),",
     "never_actions=frozenset(),"),
    ("unknown domain gets lenient limits",
     "max_risk=min((d.max_risk for d in ds), default=0.0),",
     "max_risk=max((d.max_risk for d in ds), default=0.0),"),
    ("unknown domain allowed without review",
     'fired.append((REVIEW, "domain.unknown"))', "pass"),
    ("trust taken as full for everyone",
     "return 0.0 if v is None else v", "return 1.0"),
    ("self-approval allowed",
     'return StepResult(False, rec.state, "approval.self")', "pass"),
    ("sibling agents may approve each other",
     'return StepResult(False, rec.state, "approval.same_principal")', "pass"),
    ("agent may clear a human-required review",
     'return StepResult(False, rec.state, "approval.not_human")', "pass"),
    ("blocked proposals can be approved",
     "if rec.state != PROPOSED or rec.ruleset_hash != self.rules.hash:",
     "if rec.ruleset_hash != self.rules.hash:"),
    ("envelope loosens under stress",
     "max_risk=p.max_risk * (1.0 - t),", "max_risk=p.max_risk * (1.0 + t),"),
    ("incidents do not tighten",
     "self._s[d] = s + sev * (1.0 - s)", "self._s[d] = s"),
    ("recovery cap removed",
     "q = math.exp(-self.k_down * min(dt, self.max_recovery_dt))",
     "q = math.exp(-self.k_down * dt)"),
    ("failed assessment not flagged",
     'fired.append((BLOCK, "assessment.failed"))', "pass"),
    ("float-subclass assessment trusted",
     "return Assessment(*vals), True",
     "return a, True"),
    ("last resort allows",
     'return Verdict(BLOCK, ("internal.error",), refs, self.rules.refs_status,',
     'return Verdict(ALLOW, ("internal.error",), refs, self.rules.refs_status,'),
    ("content swap allowed at execution",
     "if chash != rec.content_hash:\n            return \"execution.refused\"",
     "if False:\n            return \"execution.refused\""),
    ("approvals never expire",
     "if rec.approved_at is None or self._t - rec.approved_at > self.approval_ttl:",
     "if rec.approved_at is None:"),
    ("revocation ignored at checkpoint",
     "if rec.state == EXECUTING and rec.ruleset_hash == self.rules.hash:",
     "if rec.state in (EXECUTING, REVOKED) and rec.ruleset_hash == self.rules.hash:"),
    ("ids not normalised (spelling dodges rules)",
     "s = v.strip().lower()", "s = v"),
    ("trace coverage not enforced",
     "if keys != _RULE_SET:", "if not keys <= _RULE_SET:"),
    ("hash ignores thresholds",
     '"domains": [d.to_json() for d in self.domains],', '"domains": [d.name for d in self.domains],'),
    ("policy human review ignored",
     'fired.append((REVIEW, "human.required"))', "pass"),
    ("clock rollback earns time",
     "if now > self._t:\n            self.envelope.relax(now - self._t)\n            self._t = now",
     "self.envelope.relax(now - self._t)\n        self._t = now"),
    ("duplicate proposal ids re-evaluated",
     "if existing is not None:", "if existing is not None and existing.state == REVOKED:"),
    ("human credentials may propose",
     "return ident if ident is not None and ident.kind == AGENT else None",
     "return ident"),
    ("arbitration ignores ruleset mismatch",
     "if any(v.ruleset_hash != self.rules.hash for v in vs):", "if False:"),
    # Persistence (core.py)
    ("approvals survive restart",
     'rec.history.append((self._t, APPROVED, "restart:approval_lapsed"))',
     'rec.approved_at = self._t; rec.history.append((self._t, APPROVED, "restart:approval_lapsed"))'),
    ("executions survive restart",
     "rec.state = REVOKED\n                rec.history.append((self._t, REVOKED, \"restart:execution_revoked\"))",
     "rec.history.append((self._t, EXECUTING, \"restart:execution_revoked\"))"),
    ("failed save ignored",
     "            self._store_failed = True\n            try:\n                self._store.taint()          # the next start must not look clean\n            except Exception:\n                pass\n            return False",
     "            return True"),
    ("store failure does not stop grants",
     "        if self._store_failed:\n            return self._fail(\"internal.error\")\n        self._tick()",
     "        self._tick()"),
    ("state changes before it is saved",
     "                new.state = EXECUTING\n",
     "                new.state = EXECUTING\n                rec.state = EXECUTING\n"),
    ("malformed records accepted",
     "    except Exception as exc:\n        raise StoreError(f\"malformed lifecycle record",
     "    except Exception as exc:\n        return _Record(PROPOSED, Identity('x', 'x', AGENT), '', '', '', '', False)\n        raise StoreError(f\"malformed lifecycle record"),
    # Review fix: revoke resurrection (finding 2)
    ("unclean shutdown keeps pending proposals",
     "if rec.state in (PROPOSED, APPROVED) and not clean:", "if False:"),
    ("failed save does not taint the store",
     "self._store.taint()          # the next start must not look clean", "pass"),
    ("unsaved revoke reported as durable",
     'return StepResult(False, REVOKED, "internal.error")',
     'return StepResult(True, REVOKED, "lifecycle.revoked")'),
    # Review fix: store rollback / chain replay (finding 3)
    ("chain revocations ignored",
     'if st == REVOKED or op == "revoke":\n                    revoked.add(pid)',
     "if False:\n                    revoked.add(pid)"),
    ("chain used ids ignored", "                    used.add(pid)", "                    pass"),
    ("ids the store lost are not tombstoned",
     "if rec is None:\n                new = _Record(", "if rec is None:\n                continue\n                new = _Record("),
    ("rolled-back store accepted",
     "if have is None or max_gen.get(mine, 0) > have:", "if False:"),
    ("replaced store accepted",
     "if last_sid is not None and last_sid != mine:", "if False:"),
    ("failed replay does not halt",
     "            if not ok:\n                self.halt(why)", "            if not ok:\n                pass"),
    # Review fix: rules pinned, rotation tighten-only (finding 7)
    ("rules attribute writable",
     "        return self._rules\n\n    def rotate_rules",
     "        return self._rules\n\n    @rules.setter\n    def rules(self, v):\n        self._rules = v\n\n    def rotate_rules"),
    ("rotation skips the tighten check",
     "if not _ruleset_at_least(new_rules, self._rules):", "if False:"),
    ("rotation may raise max_risk",
     "return (new.max_risk <= old.max_risk", "return (True"),
    ("rotation may drop never-actions",
     "and new.never_actions >= old.never_actions)", "and True)"),
    ("rotation may drop human review",
     "and (new.human_required or not old.human_required)", "and True"),
    ("rotation may add a domain looser than unknown",
     "if old.domain(nd.name) is None and not _policy_at_least(nd, old_unknown):", "if False:"),
    # Review fix: action matching and high-stakes screen (finding 8)
    ("never-actions matched on exact tokens only",
     'return any("".join(toks[i:]).startswith(pj) for i in range(len(toks)))',
     "return toks == pat"),
    ("never-actions matched on the raw label",
     "        if _never_hit(policy.never_actions, toks):\n            fired.append((BLOCK, \"action.never\"))",
     "        if act in policy.never_actions:\n            fired.append((BLOCK, \"action.never\"))"),
    ("labels not NFKC-folded",
     's = unicodedata.normalize("NFKC", a).casefold()', "s = a.lower()"),
    ("non-ASCII labels accepted",
     "    if not s.isascii():\n        return None\n    toks", "    toks"),
    ("separators not split",
     'toks = tuple(t for t in _SEP.split(s) if t)', "toks = (s,)"),
    ("high-stakes screen off",
     'fired.append((REVIEW, "action.high_stakes"))', "pass"),
    ("high-stakes approvable by an agent",
     "            force_human = True", "            force_human = False"),
    ("execution re-check uses the raw label",
     "if _never_hit(policy.never_actions, _action_tokens(rec.action)):",
     "if rec.action in policy.never_actions:"),
    # Review fix: credential expiry and nonce (finding 9, part)
    ("credentials never expire",
     "if not (iat - _ISSUE_SKEW <= now < exp):", "if False:"),
    ("credential lifetime unbounded",
     "if not 0 < exp - iat <= _MAX_CREDENTIAL_TTL:\n                return None", "if False:\n                return None"),
    ("credentials without a nonce accepted",
     "type(n) is not str or len(n) != 32:\n                return None", "False:\n                return None"),
    ("revoked credential nonce ignored",
     "if s in self._revoked or n in self._revoked_nonces:", "if s in self._revoked:"),
    # Rule manifests (open gap 1: restart with a looser RuleSet)
    ("looser rules accepted at restart",
     'if prev_rules is None or not _ruleset_at_least(self._rules, prev_rules):\n                raise _ManifestError("rules_looser_than_manifest")',
     'if False:\n                raise _ManifestError("rules_looser_than_manifest")'),
    ("manifest link check skipped", "if m.prev_hash != chain[i - 1].hash:", "if False:"),
    ("manifest version check skipped", "if m.version <= chain[i - 1].version:", "if False:"),
    ("genesis prev_hash not checked",
     'if m.prev_hash is not None:\n                    raise _ManifestError("genesis_has_prev_hash")',
     'if False:\n                    raise _ManifestError("genesis_has_prev_hash")'),
    ("loosening inside the history accepted",
     "if prev_rules is not None and not _ruleset_at_least(rs, prev_rules):", "if False:"),
    ("manifest snapshot hash not checked",
     "if not hmac.compare_digest(sha256_hex(snap), h):", "if False:"),
    ("bad Rekor proof accepted",
     "if self._rule_proof_verifier(h, receipt) is not True:", "if False:"),
    ("truthy verifier result accepted",
     "if self._rule_proof_verifier(h, receipt) is not True:", "if not self._rule_proof_verifier(h, receipt):"),
    ("proof without a verifier accepted",
     'if self._rule_proof_verifier is None:\n                raise _ManifestError("proof_unverifiable")',
     'if False:\n                raise _ManifestError("proof_unverifiable")'),
    ("proof for an unknown manifest accepted",
     "if type(h) is not str or not any(m.hash == h for m in chain):", "if False:"),
    ("anchored flag ignores which manifest",
     "self._rules_anchored = chain[-1].hash in anchored", "self._rules_anchored = bool(anchored)"),
    ("manifest replay failure does not halt",
     '            except _ManifestError as exc:\n                self.halt(f"rules:{exc}")',
     '            except _ManifestError as exc:\n                pass'),
    ("snapshot keyword scheme not checked",
     "or not set(kws) <= HIGH_STAKES_KEYWORDS:", "or False:"),
    ("rotation records no manifest", "                self._manifests.append(manifest)", "                pass"),
]

# (name, file under src/haven_core, old, new): mutants outside core.py
FILE_MUTANTS = [
    ("store MAC not checked", "store.py",
     "and hmac.compare_digest(self._mac(pid, data), mac)):", "):"),
    ("store MAC ignores the proposal id", "store.py",
     'msg = json.dumps([proposal_id, data], separators=(",", ":")).encode()',
     'msg = data.encode()'),
    ("store clean-shutdown flag ignored", "store.py",
     'head["gen"], head["clean"] is True', 'head["gen"], True'),
    ("store marks clean after a lost save", "store.py",
     "if self._loaded and not self._tainted:", "if self._loaded:"),
    ("store head MAC not checked", "store.py",
     "and hmac.compare_digest(self._meta_mac(data), mac)):", "):"),
    ("store rows without a head accepted", "store.py",
     "if head is None and rows:", "if False:"),
    ("store digest not checked", "store.py",
     'if not hmac.compare_digest(self._digest(hashes), head["digest"]):', "if False:"),
    ("store generation not advanced", "store.py",
     "gen = self.generation + 1", "gen = self.generation"),
]


def run_suite(source: str, filename: str = "core.py") -> bool:
    """True if the suite fails with this source for src/haven_core/<filename>."""
    compile(source, f"<{filename} under test>", "exec")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        shutil.copytree(ROOT / "src", tmp / "src", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "tests", tmp / "tests", ignore=shutil.ignore_patterns("__pycache__"))
        (tmp / "src" / "haven_core" / filename).write_text(source)
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests"],
                           cwd=tmp, capture_output=True, text=True, timeout=600)
        return r.returncode != 0


def main() -> int:
    if run_suite(REAL):
        print("ERROR: the suite fails on the real core.py; fix that first")
        return 2
    survivors = []
    for name, old, new in MUTANTS:
        if REAL.count(old) != 1:
            print(f"ERROR     {name}: anchor text not found exactly once")
            survivors.append(name)
            continue
        try:
            killed = run_suite(REAL.replace(old, new))
        except SyntaxError as exc:
            print(f"ERROR     {name}: does not compile ({exc})")
            survivors.append(name)
            continue
        print(f"{'killed  ' if killed else 'SURVIVED'}  {name}")
        if not killed:
            survivors.append(name)
    for name, fname, old, new in FILE_MUTANTS:
        real = (ROOT / "src" / "haven_core" / fname).read_text()
        if real.count(old) != 1:
            print(f"ERROR     {name}: anchor text not found exactly once in {fname}")
            survivors.append(name)
            continue
        try:
            killed = run_suite(real.replace(old, new), fname)
        except SyntaxError as exc:
            print(f"ERROR     {name}: does not compile ({exc})")
            survivors.append(name)
            continue
        print(f"{'killed  ' if killed else 'SURVIVED'}  {name}")
        if not killed:
            survivors.append(name)
    total = len(MUTANTS) + len(FILE_MUTANTS)
    if survivors:
        print(f"\n{len(survivors)} of {total} mutant(s) not killed: {survivors}")
        return 1
    print(f"\nAll {total} mutants killed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
