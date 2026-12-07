import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from haven_core import (  # noqa: E402
    Assessment, Governor, IdentityAuthority, Proposal, TrustStore, HUMAN,
)
from haven_core.example_rules import example_ruleset  # noqa: E402

KEY = b"k" * 32
GOOD = Assessment(risk=0.01, legality=1.0, safety=1.0, confidence=1.0)


class Clock:
    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t


class World:
    """A governor plus credentials for a few agents and one human."""

    def __init__(self, assessment=GOOD, **kw):
        self.clock = Clock()
        self.ids = IdentityAuthority(KEY)
        self.trust = TrustStore()
        self.assessment = assessment
        self.gov = Governor(example_ruleset(), self.ids, self.assess, trust=self.trust,
                            clock=self.clock, **kw)
        self.a1 = self.ids.issue("agent-1", "team-a")
        self.a2 = self.ids.issue("agent-2", "team-a")      # same principal as agent-1
        self.b1 = self.ids.issue("agent-b", "team-b")
        self.human = self.ids.issue("alice", "alice", HUMAN)
        for s in ("agent-1", "agent-2", "agent-b"):
            self.trust.set(s, 1.0)
        self._n = 0

    def assess(self, proposal, ident):
        return self.assessment

    def prop(self, domain="logistics", action="ship_parcel", content=None, pid=None):
        self._n += 1
        return Proposal(pid or f"p{self._n}", domain, action, content or {"n": self._n})


@pytest.fixture
def w():
    return World()
