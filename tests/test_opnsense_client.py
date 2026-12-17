import base64
import json
from pathlib import Path
import sys
import unittest
from urllib.error import HTTPError, URLError
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parent.parent
GATEWAY_DIR = ROOT / "deploy" / "gateway"
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

from opnsense_client import (
    AuthenticationError,
    NotFoundError,
    OPNsenseClient,
    UnreachableError,
    ValidationError,
)


class FakeResponse:
    def __init__(self, payload=b"{}"):
        self.body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()

    def read(self, size=-1):
        return self.body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class OPNsenseClientTests(unittest.TestCase):
    def setUp(self):
        self.calls = []

        def opener(request, timeout, context):
            self.calls.append((request, timeout, context))
            if request.full_url.endswith(("/api/firewall/alias/addItem", "/api/firewall/filter/addRule")):
                return FakeResponse({"uuid": "created-id"})
            return FakeResponse({"rows": [], "total": 0})

        self.sleeper = Mock()
        self.client = OPNsenseClient(
            {"opnsense": {"url": "https://firewall.local/", "api_key": "key", "api_secret": "secret"}},
            opener=opener,
            sleeper=self.sleeper,
        )

    def test_tls_verifies_by_default_and_accepts_an_explicit_ca_bundle(self):
        self.assertTrue(self.client._ssl_context.check_hostname)
        self.assertEqual(self.client._ssl_context.verify_mode, 2)
        self.assertTrue(self.client.verify_tls)
        factory = Mock(return_value=object())
        ca_bundle = str(ROOT / "test-ca.pem")
        with patch("opnsense_client.ssl.create_default_context", factory):
            client = OPNsenseClient("https://firewall.local", "key", "secret", ca_bundle=ca_bundle)
        factory.assert_called_once_with(cafile=ca_bundle)
        self.assertTrue(client.verify_tls)
        insecure = OPNsenseClient("https://firewall.local", "key", "secret", verify_tls=False)
        self.assertFalse(insecure._ssl_context.check_hostname)
        self.assertEqual(insecure._ssl_context.verify_mode, 0)

    def test_alias_and_rule_crud_use_documented_paths_and_auth(self):
        self.client.list_aliases()
        self.client.add_alias({"name": "HOSTS"})
        self.client.update_alias("alias/1", {"name": "HOSTS"})
        self.client.delete_alias("alias/1")
        self.client.list_filter_rules()
        self.client.add_filter_rule({"descr": "example"})
        self.client.update_filter_rule("rule 1", {"descr": "updated"})
        self.client.delete_filter_rule("rule 1")
        self.client.apply()
        self.client.reconfigure_aliases()

        observed = [(request.method, request.full_url.split("?", 1)[0], request.data) for request, _, _ in self.calls]
        self.assertEqual([item[:2] for item in observed], [
            ("GET", "https://firewall.local/api/firewall/alias/searchItem"),
            ("POST", "https://firewall.local/api/firewall/alias/addItem"),
            ("POST", "https://firewall.local/api/firewall/alias/setItem/alias%2F1"),
            ("POST", "https://firewall.local/api/firewall/alias/delItem/alias%2F1"),
            ("GET", "https://firewall.local/api/firewall/filter/searchRule"),
            ("POST", "https://firewall.local/api/firewall/filter/addRule"),
            ("POST", "https://firewall.local/api/firewall/filter/setRule/rule%201"),
            ("POST", "https://firewall.local/api/firewall/filter/delRule/rule%201"),
            ("POST", "https://firewall.local/api/firewall/filter/apply"),
            ("POST", "https://firewall.local/api/firewall/alias/reconfigure"),
        ])
        auth = "Basic " + base64.b64encode(b"key:secret").decode("ascii")
        self.assertTrue(all(request.get_header("Authorization") == auth for request, _, _ in self.calls))
        self.assertEqual(json.loads(observed[1][2]), {"alias": {"name": "HOSTS"}})
        self.assertEqual(json.loads(observed[5][2]), {"rule": {"descr": "example"}})

    def test_read_only_endpoints_support_dnsmasq_kea_and_legacy_dhcpv4(self):
        self.client.read_dhcp_leases()
        self.client.read_dhcp_leases("kea")
        self.client.read_dhcp_leases("dhcpv4")
        self.client.read_gateway_status()
        self.client.read_interface_status()
        self.client.read_interface_status("wan")
        self.assertEqual([request.full_url.split("?", 1)[0] for request, _, _ in self.calls], [
            "https://firewall.local/api/dnsmasq/leases/search",
            "https://firewall.local/api/kea/leases/search",
            "https://firewall.local/api/dhcpv4/leases/searchLease",
            "https://firewall.local/api/routes/gateway/status",
            "https://firewall.local/api/interfaces/overview/interfacesInfo/1",
            "https://firewall.local/api/interfaces/overview/getInterface/wan",
        ])

    def test_error_statuses_map_to_specific_exception_types_without_retry(self):
        cases = ((401, AuthenticationError), (403, AuthenticationError), (404, NotFoundError), (422, ValidationError))
        for status_code, error_type in cases:
            with self.subTest(status=status_code):
                opener = Mock(side_effect=HTTPError("https://firewall.local/api/test", status_code, "failed", {}, None))
                client = OPNsenseClient("https://firewall.local", "key", "secret", opener=opener, sleeper=self.sleeper)
                with self.assertRaises(error_type):
                    client.read_gateway_status()
                opener.assert_called_once()

    def test_retries_server_errors_and_connection_failures_with_bounded_backoff(self):
        attempts = [0]

        def flaky(request, timeout, context):
            attempts[0] += 1
            if attempts[0] < 3:
                raise HTTPError(request.full_url, 503, "busy", {}, None)
            return FakeResponse({"status": "ok"})

        sleeper = Mock()
        client = OPNsenseClient("https://firewall.local", "key", "secret", retries=2, backoff=0.5, opener=flaky, sleeper=sleeper)
        self.assertEqual(client.read_gateway_status(), {"status": "ok"})
        self.assertEqual(attempts[0], 3)
        self.assertEqual([call.args[0] for call in sleeper.call_args_list], [0.5, 1.0])

        opener = Mock(side_effect=URLError(ConnectionError("offline")))
        client = OPNsenseClient("https://firewall.local", "key", "secret", retries=1, opener=opener, sleeper=sleeper)
        with self.assertRaises(UnreachableError):
            client.read_gateway_status()
        self.assertEqual(opener.call_count, 2)

    def test_fatal_errors_are_not_retried_and_response_validation_is_typed(self):
        opener = Mock(return_value=FakeResponse({"result": "failed", "validations": {"name": "required"}}))
        client = OPNsenseClient("https://firewall.local", "key", "secret", opener=opener, sleeper=self.sleeper)
        with self.assertRaises(ValidationError):
            client.add_alias({})
        opener.assert_called_once()

        opener = Mock(side_effect=HTTPError("https://firewall.local/api/test", 400, "bad request", {}, None))
        client = OPNsenseClient("https://firewall.local", "key", "secret", opener=opener, sleeper=self.sleeper)
        with self.assertRaises(ValidationError):
            client.read_gateway_status()
        opener.assert_called_once()

    def test_config_and_retry_arguments_are_validated(self):
        with self.assertRaises(ValueError):
            OPNsenseClient({"opnsense": {"url": "https://fw", "api_key": "key", "api_secret": "secret", "verify_tls": "false"}})
        with self.assertRaises(ValueError):
            OPNsenseClient("http://firewall.example", "key", "secret")
        with self.assertRaises(ValueError):
            OPNsenseClient("https://firewall.local", "key", "secret", retries=99)


if __name__ == "__main__":
    unittest.main()
