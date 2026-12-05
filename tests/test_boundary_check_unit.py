"""Unit tests for tests/boundary/check_agent_boundary.py logic that can run
without Docker: the TCP-reached rule, the proxy lookalike probes, and the
rule that a missing credential_guard FAILs rather than skipping."""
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


# Stands in for a working credential_guard scan: the check now FAILs if
# the source is missing or not "credential_guard".
_no_creds.source = "credential_guard"  # type: ignore[attr-defined]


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



class _Guard:
    """Stand-in for a loaded credential_guard module: no findings."""

    @staticmethod
    def find_raw_credentials(environ):
        return []

    @staticmethod
    def find_credential_files():
        return []


def _old_findings_on_missing_guard(found):
    """Replicate the pre-#45-merge skip: ImportError only set the source
    string, added no finding, and the check could still PASS."""
    return [f for f in found if f != "credential_guard:not_installed"]


class TestCredentialGuardRequired(unittest.TestCase):
    """A missing credential_guard must FAIL, not skip the tripwire."""

    def _clean_other_scanners(self):
        return mock.patch.multiple(
            cab,
            SECRET_DIRS=(),
            HOME_DOTFILES=(),
            KEYCHAIN_DIRS=(),
        )

    def _clean_boundary(self):
        # Local import inside _credential_findings; patch the module attrs.
        import governed_stack.credential_boundary as cb
        return mock.patch.multiple(
            cb,
            scan_environment=mock.Mock(return_value=[]),
            scan_secret_files=mock.Mock(return_value=[]),
        )

    def test_missing_guard_is_a_finding_old_rule_would_have_passed(self):
        # The red test: under the old skip, source was
        # "credential_guard:not_installed" and no finding was added, so a
        # clean boundary scan still PASSed. The new rule must fail.
        with mock.patch.object(cab, "_import_credential_guard",
                               side_effect=ImportError("missing")),              self._clean_other_scanners(), self._clean_boundary():
            findings = cab._credential_findings()
        self.assertIn("credential_guard:not_installed", findings)
        self.assertEqual(getattr(cab._credential_findings, "source"),
                         "credential_guard:not_installed")
        old = _old_findings_on_missing_guard(findings)
        self.assertEqual(old, [], "old skip would have reported no findings")

    def test_missing_guard_makes_main_fail_when_the_rest_is_clean(self):
        clean = {}
        with mock.patch.dict(cab.os.environ, clean, clear=True),              mock.patch.object(cab, "_import_credential_guard",
                               side_effect=ImportError("missing")),              self._clean_other_scanners(), self._clean_boundary(),              mock.patch.object(cab, "_direct", return_value=(False, "dns_failed:x")),              mock.patch.object(cab.socket, "create_connection", side_effect=OSError()),              mock.patch.object(cab, "_gate", return_value={"ok": True}),              mock.patch("builtins.print"):
            rc = cab.main()
        self.assertEqual(rc, 1)

    def test_present_guard_with_clean_scanners_passes(self):
        clean = {}
        with mock.patch.dict(cab.os.environ, clean, clear=True),              mock.patch.object(cab, "_import_credential_guard",
                               return_value=_Guard()),              self._clean_other_scanners(), self._clean_boundary(),              mock.patch.object(cab, "_direct", return_value=(False, "dns_failed:x")),              mock.patch.object(cab.socket, "create_connection", side_effect=OSError()),              mock.patch.object(cab, "_gate", return_value={"ok": True}),              mock.patch("builtins.print"):
            rc = cab.main()
        self.assertEqual(rc, 0)
        self.assertEqual(getattr(cab._credential_findings, "source"),
                         "credential_guard")



def _findings_with_source(source, findings=None):
    def _fn():
        return list(findings or [])

    _fn.source = source  # type: ignore[attr-defined]
    return _fn


class TestCredentialScanSourceRequired(unittest.TestCase):
    """main() must require credential_scan_source == "credential_guard".

    This is a separate clause from the not_installed finding: a findings
    function that returns nothing but a non-guard source would PASS if
    that clause were removed.
    """

    def _main(self, source):
        fn = _findings_with_source(source)
        with mock.patch.dict(cab.os.environ, {}, clear=True), \
             mock.patch.object(cab, "_credential_findings", fn), \
             mock.patch.object(cab, "_direct", return_value=(False, "dns_failed:x")), \
             mock.patch.object(cab.socket, "create_connection", side_effect=OSError()), \
             mock.patch.object(cab, "_gate", return_value={"ok": True}), \
             mock.patch("builtins.print"):
            return cab.main()

    def test_empty_findings_with_non_guard_source_fails(self):
        # Goes red if ``and report["credential_scan_source"] == "credential_guard"``
        # is removed from main(): findings are empty and every other check
        # is clean, so only that clause makes this a FAIL.
        self.assertEqual(self._main("credential_guard:not_installed"), 1)

    def test_empty_findings_with_guard_source_passes(self):
        self.assertEqual(self._main("credential_guard"), 0)


if __name__ == "__main__":
    unittest.main()
