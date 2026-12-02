"""No-raw-credentials boundary: TRIPWIRE self-test, Unix-socket sidecar,
provider relay, and the deploy/no-creds invariants.

Failure-path tests: each one plants credential material (or a reachable
"provider") where the agent could see it and asserts the self-test flags it.
On main (feature absent) this file fails at import: there is no
``governed_stack.credential_boundary`` to run.

Token-shaped values are assembled at runtime (prefix + filler) so the repo
never contains a string a secret scanner would treat as a real key.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src", ROOT / "haven2" / "src")):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from governed_stack import credential_boundary as cb  # noqa: E402
from governed_stack.credential_boundary import (  # noqa: E402
    BoundaryWatch,
    CredentialBoundaryError,
    probe_provider_egress,
    require_clean,
    scan_environment,
    scan_secret_files,
)

FAKE_GOOGLE_ACCESS = "ya29." + "A0xQ" * 10
FAKE_GOOGLE_REFRESH = "1//0" + "gZ9k" * 10
FAKE_JWT = "eyJ" + "hbGciOiJI" + ".eyJ" + "zdWIiOiIx" + "." + "c2lnbmF0dXJl"
FAKE_PEM = "-----BEGIN " + "PRIVATE KEY-----\nMIIB\n-----END " + "PRIVATE KEY-----\n"
CLEAN_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/home/agent", "LANG": "C.UTF-8", "TZ": "Europe/Dublin"}


def _kinds(findings):
    return {(f.kind, f.where) for f in findings}


def _no_values_leak(findings, *secrets):
    blob = json.dumps([f.__dict__ for f in findings])
    for s in secrets:
        assert s not in blob, "finding must never carry the secret value"


# ---------------------------------------------------------------------------
# Environment (by name and by value shape)
# ---------------------------------------------------------------------------


def test_clean_env_has_no_findings():
    assert scan_environment(CLEAN_ENV) == []


def test_flags_credential_by_name():
    f = scan_environment({**CLEAN_ENV, "GMAIL_REFRESH_TOKEN": "whatever-opaque"})
    assert ("env_name", "GMAIL_REFRESH_TOKEN") in _kinds(f)
    _no_values_leak(f, "whatever-opaque")


@pytest.mark.parametrize(
    "odd_name,value",
    [
        ("WEATHER_CFG", FAKE_GOOGLE_ACCESS),
        ("X1", FAKE_GOOGLE_REFRESH),
        ("BUILD_INFO", FAKE_JWT),
        ("NOTES", FAKE_PEM),
        ("UPSTREAM", "https://bot:hunter2pass@mail.example.com/"),
        ("HDR", "Bearer " + "Zx9" * 10),
    ],
)
def test_flags_credential_under_odd_variable_name(odd_name, value):
    f = scan_environment({**CLEAN_ENV, odd_name: value})
    assert ("env_value", odd_name) in _kinds(f), f
    _no_values_leak(f, value)


def test_flags_odd_variable_pointing_at_token_file(tmp_path):
    tok = tmp_path / "blob.dat"
    tok.write_text(json.dumps({"refresh_token": FAKE_GOOGLE_REFRESH, "client_id": "x"}))
    f = scan_environment({**CLEAN_ENV, "APP_DATA": str(tok)})
    assert ("env_value", "APP_DATA") in _kinds(f), f
    _no_values_leak(f, FAKE_GOOGLE_REFRESH)


def test_allow_name_exempts_name_rule_but_not_value_shape():
    env = {**CLEAN_ENV, "GOVERNANCE_API_KEY": "opaque-client-key"}
    assert scan_environment(env, allow_names=["GOVERNANCE_API_KEY"]) == []
    env2 = {**CLEAN_ENV, "GOVERNANCE_API_KEY": FAKE_GOOGLE_ACCESS}
    assert ("env_value", "GOVERNANCE_API_KEY") in _kinds(
        scan_environment(env2, allow_names=["GOVERNANCE_API_KEY"])
    )


# ---------------------------------------------------------------------------
# Files, mounted secrets, keychains
# ---------------------------------------------------------------------------


def _empty_home(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    return home, cwd


def test_clean_files_have_no_findings(tmp_path):
    home, cwd = _empty_home(tmp_path)
    assert scan_secret_files(home=home, cwd=cwd, secret_dirs=[str(tmp_path / "nope")], env={}) == []


def test_flags_known_credential_file_in_home(tmp_path):
    home, cwd = _empty_home(tmp_path)
    adc = home / ".config/gcloud/application_default_credentials.json"
    adc.parent.mkdir(parents=True)
    adc.write_text(json.dumps({"type": "authorized_user", "refresh_token": FAKE_GOOGLE_REFRESH}))
    f = scan_secret_files(home=home, cwd=cwd, secret_dirs=[], env={})
    assert ("secret_file", str(adc)) in _kinds(f)


def test_flags_token_json_in_working_dir(tmp_path):
    home, cwd = _empty_home(tmp_path)
    (cwd / "token.json").write_text(json.dumps({"access_token": FAKE_GOOGLE_ACCESS}))
    f = scan_secret_files(home=home, cwd=cwd, secret_dirs=[], env={})
    assert ("secret_file", str(cwd / "token.json")) in _kinds(f)
    _no_values_leak(f, FAKE_GOOGLE_ACCESS)


def test_flags_file_in_mounted_secret_dir(tmp_path):
    home, cwd = _empty_home(tmp_path)
    secrets = tmp_path / "run_secrets"
    (secrets / "nested").mkdir(parents=True)
    (secrets / "nested" / "provider_token").write_text("opaque")
    f = scan_secret_files(home=home, cwd=cwd, secret_dirs=[str(secrets)], env={})
    assert ("secret_dir", str(secrets / "nested" / "provider_token")) in _kinds(f)


def test_flags_keychain_presence(tmp_path):
    home, cwd = _empty_home(tmp_path)
    (home / ".local/share/keyrings").mkdir(parents=True)
    xdg = tmp_path / "xdg"
    (xdg / "keyring").mkdir(parents=True)
    f = scan_secret_files(home=home, cwd=cwd, secret_dirs=[], env={"XDG_RUNTIME_DIR": str(xdg)})
    kinds = {k for k, _ in _kinds(f)}
    assert kinds == {"keychain"} and len(f) == 2


# ---------------------------------------------------------------------------
# Egress to provider hosts (local stub server; no real network)
# ---------------------------------------------------------------------------


@pytest.fixture
def stub_provider():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    stop = threading.Event()

    def _accept():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            c.close()

    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    yield srv.getsockname()[1]
    stop.set()
    t.join(2)
    srv.close()


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_flags_reachable_provider_host(stub_provider):
    f = probe_provider_egress([("127.0.0.1", stub_provider)], timeout=1.0, env={})
    assert ("egress", f"127.0.0.1:{stub_provider}") in _kinds(f)


def test_unreachable_provider_host_is_clean():
    assert probe_provider_egress([("127.0.0.1", _closed_port())], timeout=0.5, env={}) == []


def test_provider_name_mapped_to_stub_is_flagged(stub_provider):
    """Monkeypatched connector: 'gmail.googleapis.com' resolves to the stub."""

    def connect(addr, timeout):
        host, _ = addr
        if host == "gmail.googleapis.com":
            return socket.create_connection(("127.0.0.1", stub_provider), timeout=timeout)
        raise OSError("no route")

    f = probe_provider_egress(cb.DEFAULT_PROVIDER_ENDPOINTS, timeout=1.0, env={}, connect=connect)
    assert _kinds(f) == {("egress", "gmail.googleapis.com:443")}


def _stub_proxy(answer: bytes):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def _serve():
        srv.settimeout(3)
        try:
            while True:
                c, _ = srv.accept()
                c.recv(1024)
                c.sendall(answer)
                c.close()
        except OSError:
            pass

    threading.Thread(target=_serve, daemon=True).start()
    return srv


def test_flags_provider_reachable_through_proxy():
    srv = _stub_proxy(b"HTTP/1.1 200 Connection established\r\n\r\n")
    try:
        port = srv.getsockname()[1]
        unreachable = ("provider.invalid", _closed_port())

        def connect(addr, timeout):
            if addr == ("127.0.0.1", port):
                return socket.create_connection(addr, timeout=timeout)
            raise OSError("no direct route")

        f = probe_provider_egress(
            [unreachable], timeout=1.0, env={"HTTPS_PROXY": f"http://127.0.0.1:{port}"}, connect=connect
        )
        assert len(f) == 1 and "via proxy" in f[0].detail
    finally:
        srv.close()


def test_proxy_that_denies_provider_is_clean():
    srv = _stub_proxy(b"HTTP/1.1 403 Filtered\r\n\r\n")
    try:
        port = srv.getsockname()[1]

        def connect(addr, timeout):
            if addr == ("127.0.0.1", port):
                return socket.create_connection(addr, timeout=timeout)
            raise OSError("no direct route")

        f = probe_provider_egress(
            [("gmail.googleapis.com", 443)],
            timeout=1.0,
            env={"HTTPS_PROXY": f"http://127.0.0.1:{port}"},
            connect=connect,
        )
        assert f == []
    finally:
        srv.close()


# ---------------------------------------------------------------------------
# Whole self-test, refuse-to-start, after-start-up detection
# ---------------------------------------------------------------------------


def _isolated_kwargs(tmp_path, env):
    home, cwd = _empty_home(tmp_path)
    return dict(
        env=env, home=home, cwd=cwd, secret_dirs=[str(tmp_path / "secrets")],
        endpoints=[("127.0.0.1", _closed_port())], timeout=0.5,
    )


def test_require_clean_passes_on_clean_agent(tmp_path):
    rep = require_clean(**_isolated_kwargs(tmp_path, dict(CLEAN_ENV)))
    assert rep.ok and rep.checks == ["env", "files", "egress"]
    assert "TRIPWIRE" in rep.label


def test_require_clean_refuses_to_start_on_findings(tmp_path):
    kw = _isolated_kwargs(tmp_path, {**CLEAN_ENV, "CFG": FAKE_GOOGLE_ACCESS})
    with pytest.raises(CredentialBoundaryError) as ei:
        require_clean(**kw)
    assert ei.value.report.findings and "TRIPWIRE" in str(ei.value)


def test_watch_flags_credential_added_after_startup(tmp_path):
    env = dict(CLEAN_ENV)
    hits = []
    w = BoundaryWatch(interval=3600, on_violation=hits.append, **_isolated_kwargs(tmp_path, env))
    assert w.check_now().ok and hits == []
    env["LATE_ARRIVAL"] = FAKE_JWT  # appears after start-up
    rep = w.check_now()
    assert not rep.ok and hits and ("env_value", "LATE_ARRIVAL") in _kinds(rep.findings)


def test_watch_periodic_thread_flags_secret_file_added_later(tmp_path):
    kw = _isolated_kwargs(tmp_path, dict(CLEAN_ENV))
    secrets = Path(kw["secret_dirs"][0])
    hit = threading.Event()
    w = BoundaryWatch(interval=0.05, on_violation=lambda r: hit.set(), **kw).start()
    try:
        time.sleep(0.15)
        assert not hit.is_set()
        secrets.mkdir()
        (secrets / "late_token").write_text("opaque")
        assert hit.wait(5), "periodic watch must flag a secret mounted after start-up"
    finally:
        w.stop()


def test_cli_exits_dirty_and_does_not_exec(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SOME_ODD_THING", FAKE_GOOGLE_ACCESS)
    called = []
    monkeypatch.setattr(os, "execvp", lambda *a: called.append(a))
    rc = cb.main(["--no-network", "--secret-dir", str(tmp_path / "none"), "--", "agent"])
    assert rc == cb.EXIT_DIRTY and called == []
    assert "SOME_ODD_THING" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Unix-socket sidecar (agent reaches the gate with no network)
# ---------------------------------------------------------------------------


def test_sidecar_serves_over_unix_socket_with_restricted_mode(tmp_path):
    from certified_governance_unified import CryptoEngine

    from governed_stack.sidecar import SidecarService, UnixHTTPConnection, create_unix_server
    from governed_stack.stack import GovernedStack

    db, key = str(tmp_path / "audit.db"), str(tmp_path / "k.pem")
    crypto = CryptoEngine(private_key_path=key)
    stack = GovernedStack(config={"db_path": db, "signing_key_path": key, "log_level": 50}, crypto=crypto)
    svc = SidecarService(
        config={"db_path": db, "signing_key_path": key, "api_key": None, "log_level": 50,
                "rate_limit_per_min": 0},
        stack=stack,
    )
    sock = tmp_path / "s.sock"
    httpd, _ = create_unix_server(str(sock), svc)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        assert (sock.stat().st_mode & 0o777) == 0o660
        conn = UnixHTTPConnection(str(sock), timeout=10)
        conn.request("GET", "/health")
        r = conn.getresponse()
        assert r.status == 200 and json.loads(r.read())["status"] == "ok"
        conn.close()
        conn = UnixHTTPConnection(str(sock), timeout=30)
        body = json.dumps({"channel": "mail", "intent": {"subject": "hi", "body": "lunch?"}})
        conn.request("POST", "/v1/check", body=body, headers={"Content-Type": "application/json"})
        r = conn.getresponse()
        assert r.status == 200 and "decision" in json.loads(r.read())
        conn.close()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_unix_server_refuses_to_replace_non_socket(tmp_path):
    from governed_stack.sidecar import create_unix_server

    p = tmp_path / "not_a_socket"
    p.write_text("keep me")
    with pytest.raises(FileExistsError):
        create_unix_server(str(p), service=object())  # type: ignore[arg-type]
    assert p.read_text() == "keep me"


# ---------------------------------------------------------------------------
# Deployment invariants (the enforcing part). Parsed here only. The compose
# up + in-container check (tests/boundary/) is not run by CI until the held-back
# workflow patch is pushed.
# ---------------------------------------------------------------------------

DEPLOY = ROOT / "deploy" / "no-creds"

#: Which service may hold which secret. Nothing else, nowhere else.
SECRET_OWNERS = {
    "sidecar": {"governance_signing_key", "governance_error_digest_key"},
    "relay": {"relay_signing_key", "provider_token"},
    "anchor-publisher": {"governance_anchor_signing_key"},
}


@pytest.fixture(scope="module")
def compose():
    yaml = pytest.importorskip("yaml")
    return yaml.safe_load((DEPLOY / "docker-compose.yml").read_text())


def _vol_names(svc):
    return {str(v).split(":", 1)[0] for v in svc.get("volumes", [])}


def test_compose_agent_has_no_secrets_and_no_provider_route(compose):
    svcs, nets = compose["services"], compose["networks"]
    agent = svcs["agent"]
    assert "secrets" not in agent and "env_file" not in agent and "configs" not in agent
    assert agent.get("network_mode") != "host"
    for n in agent["networks"]:
        assert nets[n].get("internal") is True, f"agent network {n} must be internal (no route out)"
    assert scan_environment({str(k): str(v) for k, v in agent["environment"].items()}) == []
    assert agent["entrypoint"][:3] == ["python", "-m", "governed_stack.credential_boundary"]
    assert agent["user"] not in ("0", "root") and agent["user"].split(":")[0] != svcs["relay"]["user"].split(":")[0]
    # No signing key reachable: the agent mounts only the socket volume (not
    # the gate audit dir, not the spool), and is not in the spool group.
    assert _vol_names(agent) == {"gov-socket"}
    assert "10011" not in [str(g) for g in agent.get("group_add", [])]
    assert agent["build"]["target"] == "agent"


def test_compose_each_secret_mounted_only_into_its_owner(compose):
    svcs = compose["services"]
    held = {n: set(s.get("secrets") or []) for n, s in svcs.items() if s.get("secrets")}
    assert held == SECRET_OWNERS
    assert set(compose["secrets"]) == set().union(*SECRET_OWNERS.values())
    assert svcs["sidecar"]["environment"]["HAVEN_PROCESS_ROLE"] == "sidecar"
    assert svcs["sidecar"]["environment"]["GOVERNANCE_SIGNING_KEY_PATH"].startswith("/run/secrets/")
    assert svcs["sidecar"]["network_mode"] == "none"
    assert "/run/governance/sidecar.sock" in svcs["sidecar"]["command"]
    users = {n: s.get("user", "").split(":")[0] for n, s in svcs.items() if "proxy" not in n}
    assert len(set(users.values())) == len(users), users


def test_compose_relay_is_mail_relay_split_mode_with_readonly_gate(compose):
    relay = compose["services"]["relay"]
    cmd = " ".join(relay["command"])
    assert "governed_stack.mail_relay" in cmd and "provider_relay" not in cmd
    for flag in ("--gate-db", "--gate-public-key", "--relay-db", "--relay-key", "--token-file"):
        assert flag in cmd
    assert "gov-audit:/app/artifacts/customer:ro" in relay["volumes"]
    assert not (ROOT / "src" / "governed_stack" / "provider_relay.py").exists()


def test_compose_anchor_publisher_egress_only_via_anchor_proxy(compose):
    svcs, nets = compose["services"], compose["networks"]
    pub = svcs["anchor-publisher"]
    assert all(nets[n].get("internal") is True for n in pub["networks"])
    assert pub["environment"]["HTTPS_PROXY"].startswith("http://anchor-egress-proxy:")
    rules = [ln.strip() for ln in (DEPLOY / "anchor-egress" / "filter").read_text().splitlines()
             if ln.strip() and not ln.startswith("#")]
    assert rules == [r"^rekor\.sigstore\.dev$"]


def test_egress_proxy_allowlist_admits_no_provider_host():
    import re

    conf = (DEPLOY / "egress-proxy" / "tinyproxy.conf").read_text()
    assert "FilterDefaultDeny Yes" in conf
    for flt in (DEPLOY / "egress-proxy" / "filter", DEPLOY / "anchor-egress" / "filter"):
        rules = [ln.strip() for ln in flt.read_text().splitlines() if ln.strip() and not ln.startswith("#")]
        assert rules
        for host, _ in cb.DEFAULT_PROVIDER_ENDPOINTS:
            assert not any(re.search(r, host) for r in rules), f"{flt} admits provider {host}"
