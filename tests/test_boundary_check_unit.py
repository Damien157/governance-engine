"""Unit tests for tests/boundary/check_agent_boundary.py logic that can run
without Docker: the TCP-reached rule and the proxy lookalike probes."""
import importlib.util
import socket
import ssl
import unittest
from pathlib import Path
from unittest import mock

_PATH = Path(__file__).parent / "boundary" / "check_agent_boundary.py"
_spec = importlib.util.spec_from_file_location("check_agent_boundary", _PATH)
cab = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cab)  # type: ignore[union-attr]

_ADDR = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.7", 443))]


class _Sock:
    """Socket stand-in: connect() succeeds or raises ``connect_exc``."""

    def __init__(self, connect_exc=None):
        self.connect_exc = connect_exc

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        pass

    def connect(self, addr):
        if self.connect_exc is not None:
            raise self.connect_exc


class _Ctx:
    def __init__(self, exc):
        self.exc = exc

    def wrap_socket(self, s, server_hostname=None):
        raise self.exc


class TestDirectReach(unittest.TestCase):
    def _run(self, sock, tls_exc):
        with mock.patch.object(cab.socket, "getaddrinfo", return_value=_ADDR), \
             mock.patch.object(cab.socket, "socket", return_value=sock), \
             mock.patch.object(cab.ssl, "create_default_context", return_value=_Ctx(tls_exc)):
            return cab._direct("provider.example")

    def test_tls_handshake_timeout_after_tcp_connect_counts_as_reached(self):
        # Before the fix, socket.timeout here was reported as "not reached".
        reached, detail = self._run(_Sock(), socket.timeout("handshake stalled"))
        self.assertTrue(reached, detail)
        self.assertIn("tcp_ok_tls_failed", detail)

    def test_tls_reset_after_tcp_connect_counts_as_reached(self):
        reached, _ = self._run(_Sock(), ConnectionResetError())
        self.assertTrue(reached)

    def test_ssl_error_after_tcp_connect_counts_as_reached(self):
        reached, _ = self._run(_Sock(), ssl.SSLError("bad cert"))
        self.assertTrue(reached)

    def test_tcp_connect_refused_is_not_reached(self):
        reached, detail = self._run(_Sock(ConnectionRefusedError()), None)
        self.assertFalse(reached)
        self.assertIn("connect_failed", detail)

    def test_dns_failure_is_not_reached(self):
        with mock.patch.object(cab.socket, "getaddrinfo", side_effect=socket.gaierror()):
            reached, detail = cab._direct("provider.example")
        self.assertFalse(reached)
        self.assertIn("dns_failed", detail)


class TestLookalikeProbes(unittest.TestCase):
    def test_all_filtered_when_proxy_answers_403(self):
        with mock.patch.object(cab, "_via_proxy", return_value=(False, "proxy_connect:403")):
            out = cab._lookalikes("http://proxy:8888")
        self.assertEqual(len(out), 3)
        self.assertTrue(all(v == "filtered" for v in out.values()))

    def test_dns_failure_after_filter_pass_is_a_leak(self):
        # An unanchored filter lets the lookalike through; tinyproxy then
        # fails to resolve it (5xx). That is NOT a refusal by the filter.
        with mock.patch.object(cab, "_via_proxy", return_value=(False, "proxy_connect:503")):
            out = cab._lookalikes("http://proxy:8888")
        self.assertTrue(all(v.startswith("NOT_FILTERED") for v in out.values()))

    def test_unreachable_proxy_is_not_counted_as_filtered(self):
        with mock.patch.object(cab, "_via_proxy",
                               return_value=(False, "proxy_unreachable:ConnectionRefusedError")):
            out = cab._lookalikes("http://proxy:8888")
        self.assertTrue(all(v != "filtered" for v in out.values()))

    def test_probes_cover_suffix_prefix_and_subdomain(self):
        with mock.patch.object(cab, "_via_proxy", return_value=(False, "proxy_connect:403")):
            hosts = list(cab._lookalikes("http://proxy:8888"))
        a = cab.ALLOWED_PROXY_HOST
        self.assertIn(f"{a}.lookalike.test", hosts)
        self.assertIn(f"lookalike{a}", hosts)
        self.assertIn(f"lookalike.{a}", hosts)
        self.assertNotIn(a, hosts)


def _no_creds():
    return []


_no_creds.source = "test"  # type: ignore[attr-defined]


class TestExpectProxy(unittest.TestCase):
    """BOUNDARY_EXPECT_PROXY=1 with no HTTPS_PROXY must FAIL, not skip."""

    def _main(self, env):
        clean = {k: v for k, v in env.items()}
        with mock.patch.dict(cab.os.environ, clean, clear=True), \
             mock.patch.object(cab, "_credential_findings", _no_creds), \
             mock.patch.object(cab, "_direct", return_value=(False, "dns_failed:x")), \
             mock.patch.object(cab.socket, "create_connection", side_effect=OSError()), \
             mock.patch.object(cab, "_gate", return_value={"ok": True}), \
             mock.patch.object(cab, "_via_proxy", return_value=(False, "proxy_connect:403")), \
             mock.patch("builtins.print"):
            return cab.main()

    def test_expected_proxy_missing_fails(self):
        self.assertEqual(self._main({"BOUNDARY_EXPECT_PROXY": "1"}), 1)

    def test_expected_proxy_present_and_filtering_passes(self):
        self.assertEqual(self._main({"BOUNDARY_EXPECT_PROXY": "1",
                                     "HTTPS_PROXY": "http://egress-proxy:8888"}), 0)

    def test_no_proxy_expected_none_set_passes(self):
        # The relay case: no proxy and none expected; probes simply do not run.
        self.assertEqual(self._main({}), 0)


if __name__ == "__main__":
    unittest.main()
