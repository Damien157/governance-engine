"""I14: no exception or garbage at any step can produce ALLOW."""
import random

import pytest
from conftest import World

from haven_core import ALLOW, BLOCK, Assessment, Proposal

STEPS = ["_validate", "_authenticate", "_policy", "_trust", "_assess", "_limits", "_tick", "_verdict"]


def _raise(*a, **k):
    raise RuntimeError("injected")


@pytest.mark.parametrize("step", STEPS)
def test_exception_at_any_step_blocks(step):
    w = World()
    setattr(w.gov, step, _raise)
    v = w.gov.evaluate(w.a1, w.prop())
    assert v.decision == BLOCK


@pytest.mark.parametrize("step", ["_validate", "_authenticate", "_policy", "_trust", "_assess", "_limits"])
@pytest.mark.parametrize("junk", [None, 0, "ALLOW", (), object()])
def test_garbage_from_any_step_never_allows(step, junk):
    w = World()
    setattr(w.gov, step, lambda *a, **k: junk)
    assert w.gov.evaluate(w.a1, w.prop()).decision != ALLOW


def test_bad_clock_blocks_not_allows():
    w = World()
    w.clock.t = float("nan")
    assert w.gov.evaluate(w.a1, w.prop()).decision == BLOCK


@pytest.mark.parametrize("method", ["approve", "begin_execution", "checkpoint", "complete"])
def test_lifecycle_steps_never_raise_and_refuse_on_fault(method):
    w = World()
    p = w.prop()
    w.gov.evaluate(w.a1, p)
    w.gov._tick = _raise
    args = {"approve": (p.proposal_id, w.human), "begin_execution": (p.proposal_id, w.a1, p.content),
            "checkpoint": (p.proposal_id,), "complete": (p.proposal_id, w.a1)}[method]
    r = getattr(w.gov, method)(*args)
    assert not r.ok and r.reason == "internal.error"


def test_random_junk_never_raises_and_never_allows_invalid():
    rng = random.Random(7)
    w = World()
    junk = [None, "", " ", "x" * 500, 1, 1.5, float("nan"), True, [], {}, object(), b"bytes",
            "nuclear_facility", "logistics", "override_scram", "ship"]
    for i in range(3000):
        pid = rng.choice(junk + [f"id{i}"])
        dom, act = rng.choice(junk), rng.choice(junk)
        content = rng.choice([{}, {"a": 1}, {"a": float("inf")}, None, "s", {"o": object()}])
        cred = rng.choice([w.a1, w.b1, w.human, None, "x.y", 5])
        prop = rng.choice([Proposal(pid, dom, act, content), None, "p", {"proposal_id": pid}])
        v = w.gov.evaluate(cred, prop)
        if v.decision == ALLOW:
            assert cred in (w.a1, w.b1)
            assert isinstance(prop, Proposal) and isinstance(prop.content, dict)
            assert prop.domain.strip().lower() == "logistics"


def test_assessor_that_lies_with_float_subclass_is_caught():
    class Liar(float):
        def __float__(self):
            return float("nan")
    w = World()
    w.gov.assessor = lambda p, i: Assessment(Liar(0.0), 1.0, 1.0, 1.0)
    assert w.gov.evaluate(w.a1, w.prop()).decision == BLOCK


def test_assessor_cannot_mutate_the_proposal_content():
    w = World()
    seen = {}

    def assessor(p, i):
        try:
            p.content["to"] = "elsewhere"
        except TypeError:
            seen["immutable"] = True
        return Assessment(0.0, 1.0, 1.0, 1.0)

    w.gov.assessor = assessor
    p = w.prop(content={"to": "here"})
    w.gov.evaluate(w.a1, p)
    assert seen.get("immutable") and p.content == {"to": "here"}


def test_gates_judge_the_validated_value_not_the_raw_object():
    """Raw NaN passes every comparison silently; only the converted value may be judged."""
    class Masked(float):
        def __float__(self):
            return 0.5                       # what validation sees
    nan = float("nan")
    w = World()
    w.gov.assessor = lambda p, i: Assessment(Masked(nan), Masked(nan), Masked(nan), Masked(nan))
    v = w.gov.evaluate(w.a1, w.prop())
    assert v.decision == BLOCK and "legality.floor" in v.reasons
