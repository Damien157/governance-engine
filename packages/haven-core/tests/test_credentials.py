"""Review fix (finding 9, part): credentials expire and carry a nonce."""
import base64
import hashlib
import hmac
import json

import pytest
from conftest import KEY, Clock

from haven_core import AGENT, IdentityAuthority


def forge(body: dict, key=KEY) -> str:
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode() + "." + hmac.new(key, raw, hashlib.sha256).hexdigest()


def test_credential_expires():
    c = Clock(1000.0)
    ids = IdentityAuthority(KEY, ttl=60, clock=c)
    cred = ids.issue("agent-1", "team-a")
    assert ids.authenticate(cred) is not None
    c.t = 1059.9
    assert ids.authenticate(cred) is not None
    c.t = 1060.0
    assert ids.authenticate(cred) is None


def test_credential_from_the_future_is_refused():
    c = Clock(1000.0)
    ids = IdentityAuthority(KEY, clock=c)
    cred = ids.issue("agent-1", "team-a")
    c.t = 900.0                                    # checker's clock is far behind the issue time
    assert ids.authenticate(cred) is None


def test_credentials_without_expiry_or_nonce_are_refused():
    """The old format ({s, p, k} only) was valid forever."""
    ids = IdentityAuthority(KEY, clock=Clock(1000.0))
    assert ids.authenticate(forge({"s": "agent-1", "p": "team-a", "k": AGENT})) is None
    assert ids.authenticate(forge({"s": "agent-1", "p": "team-a", "k": AGENT,
                                   "iat": 1000.0, "exp": 2000.0})) is None
    assert ids.authenticate(forge({"s": "agent-1", "p": "team-a", "k": AGENT,
                                   "iat": 1000.0, "exp": 2000.0, "n": "0" * 32})) is not None


@pytest.mark.parametrize("iat,exp", [
    (1000.0, 1000.0 + 25 * 3600),       # lifetime over 24 h
    (1000.0, 999.0),                    # negative lifetime
    (True, 2000.0),                     # bool is not a time
    ("1000", 2000.0),
    (1000.0, float("inf")),
])
def test_bad_lifetimes_are_refused(iat, exp):
    ids = IdentityAuthority(KEY, clock=Clock(1000.0))
    body = {"s": "agent-1", "p": "team-a", "k": AGENT, "iat": iat, "exp": exp, "n": "0" * 32}
    assert ids.authenticate(forge(body)) is None        # json writes inf as Infinity


def test_each_credential_has_its_own_nonce_and_can_be_revoked_alone():
    ids = IdentityAuthority(KEY, clock=Clock(1000.0))
    c1, c2 = ids.issue("agent-1", "team-a"), ids.issue("agent-1", "team-a")
    assert c1 != c2
    assert ids.revoke_credential(c1)
    assert ids.authenticate(c1) is None and ids.authenticate(c2) is not None


def test_only_genuine_credentials_can_be_revoked():
    ids = IdentityAuthority(KEY, clock=Clock(1000.0))
    assert not ids.revoke_credential(forge({"n": "0" * 32}, key=b"x" * 32))
    assert not ids.revoke_credential("junk")


def test_broken_clock_refuses():
    def bad():
        raise RuntimeError("no time")
    ids = IdentityAuthority(KEY, clock=Clock(1000.0))
    cred = ids.issue("agent-1", "team-a")
    ids._clock = bad
    assert ids.authenticate(cred) is None
    ids._clock = lambda: float("nan")
    assert ids.authenticate(cred) is None


@pytest.mark.parametrize("ttl", [0, -1, 25 * 3600, float("nan"), True, "60"])
def test_bad_ttl_is_refused(ttl):
    with pytest.raises(ValueError):
        IdentityAuthority(KEY, ttl=ttl)
    with pytest.raises(ValueError):
        IdentityAuthority(KEY).issue("agent-1", "team-a", ttl=ttl)
