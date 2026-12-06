import pytest

from governed_stack.sealed_mail import env_flag
from governed_stack.sidecar import load_sidecar_config

NAME = "GOVERNANCE_DRAFT_ALLOW_ANY_RECIPIENT"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1", True),
        ("TRUE", True),
        (" yes ", True),
        ("On", True),
        (None, False),  # unset
        ("", False),
        ("0", False),
        ("false", False),
        ("2", False),
        ("y", False),
        ("enabled", False),
    ],
)
def test_draft_allow_any_recipient_matches_env_flag(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv(NAME, raising=False)
    else:
        monkeypatch.setenv(NAME, value)

    assert env_flag(NAME) is expected
    assert load_sidecar_config()["draft_allow_any_recipient"] is expected
