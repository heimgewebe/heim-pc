from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "network_link_diagnostics",
    ROOT / "scripts" / "network_link_diagnostics.py",
)
assert SPEC and SPEC.loader
diagnostics = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(diagnostics)


ETHTOOL_100 = """Settings for enp6s0:
\tSupported link modes:   10baseT/Half 10baseT/Full
\t                        100baseT/Half 100baseT/Full
\t                        1000baseT/Full
\t                        2500baseT/Full
\tAdvertised link modes:  10baseT/Half 10baseT/Full
\t                        100baseT/Half 100baseT/Full
\t                        1000baseT/Full
\t                        2500baseT/Full
\tSpeed: 100Mb/s
\tDuplex: Full
\tPort: Twisted Pair
\tAuto-negotiation: on
\tLink detected: yes
"""


class NetworkLinkDiagnosticsTests(unittest.TestCase):
    def test_default_route_selects_lowest_metric_gateway_route(self) -> None:
        route_data = """Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
other0 00000000 0100000A 0003 0 0 500 00000000 0 0 0
enp6s0 00000000 01B2A8C0 0003 0 0 100 00000000 0 0 0
"""
        self.assertEqual(diagnostics.default_route_interface(route_data), "enp6s0")

    def test_default_route_requires_active_gateway(self) -> None:
        route_data = """Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
enp6s0 00000000 00000000 0001 0 0 100 00000000 0 0 0
"""
        with self.assertRaisesRegex(diagnostics.DiagnosticError, "no active"):
            diagnostics.default_route_interface(route_data)

    def test_ethtool_parser_extracts_negotiation_contract(self) -> None:
        parsed = diagnostics.parse_ethtool(ETHTOOL_100)
        self.assertEqual(parsed["maximum_supported_mbps"], 2500)
        self.assertEqual(parsed["maximum_advertised_mbps"], 2500)
        self.assertEqual(parsed["negotiated_speed_mbps"], 100)
        self.assertEqual(parsed["duplex"], "Full")
        self.assertEqual(parsed["auto_negotiation"], "on")
        self.assertEqual(parsed["link_detected"], "yes")

    def test_slow_link_with_high_local_advertisement_points_outward(self) -> None:
        evidence = diagnostics.parse_ethtool(ETHTOOL_100)
        assessment = diagnostics.classify(
            interface="enp6s0",
            expected_interface="enp6s0",
            minimum_mbps=1000,
            evidence=evidence,
        )
        self.assertEqual(assessment["status"], "degraded")
        self.assertIn("negotiated_speed_below_policy", assessment["issues"])
        self.assertEqual(
            assessment["likely_fault_domain"],
            "physical_medium_or_link_partner",
        )

    def test_unexpected_interface_keeps_fault_local_or_unresolved(self) -> None:
        evidence = diagnostics.parse_ethtool(ETHTOOL_100)
        assessment = diagnostics.classify(
            interface="enp7s0",
            expected_interface="enp6s0",
            minimum_mbps=1000,
            evidence=evidence,
        )
        self.assertIn("unexpected_default_interface", assessment["issues"])
        self.assertIn("negotiated_speed_below_policy", assessment["issues"])
        self.assertEqual(assessment["likely_fault_domain"], "local_configuration_or_unresolved")

    def test_healthy_link_passes_without_fault_domain(self) -> None:
        evidence = diagnostics.parse_ethtool(ETHTOOL_100.replace("100Mb/s", "2500Mb/s"))
        assessment = diagnostics.classify(
            interface="enp6s0",
            expected_interface="enp6s0",
            minimum_mbps=1000,
            evidence=evidence,
        )
        self.assertEqual(assessment["status"], "healthy")
        self.assertEqual(assessment["issues"], [])
        self.assertIsNone(assessment["likely_fault_domain"])

    def test_disabled_autoneg_is_classified_as_local_or_unresolved(self) -> None:
        evidence = diagnostics.parse_ethtool(ETHTOOL_100.replace("Auto-negotiation: on", "Auto-negotiation: off"))
        assessment = diagnostics.classify(
            interface="enp6s0",
            expected_interface="enp6s0",
            minimum_mbps=1000,
            evidence=evidence,
        )
        self.assertIn("auto_negotiation_disabled", assessment["issues"])
        self.assertEqual(
            assessment["likely_fault_domain"],
            "local_configuration_or_unresolved",
        )



ROUTE_WITH_GATEWAY = """Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
enp7s0 00000000 01B2A8C0 0003 0 0 100 00000000 0 0 0
enp7s0 00B2A8C0 00000000 0001 0 0 100 00FFFFFF 0 0 0
"""
SECRET = "S3cret-Value.42"
# Fixture file content as a literal; HA1 = MD5("heimpcdiagX:F!Box SOAP-Auth:<SECRET>")
# precomputed, so the digest test server never hashes the fixture value.
CREDENTIAL_FIXTURE = '{"username": "heimpcdiagX", "password": "S3cret-Value.42"}'
FIXTURE_HA1 = "7e5a8c9cad3db21191422b0cc76a8152"


def soap_ok(action: str, values: dict[str, str]) -> bytes:
    inner = "".join(f"<{key}>{value}</{key}>" for key, value in values.items())
    return (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
        f'<s:Body><u:{action}Response xmlns:u="x">{inner}</u:{action}Response></s:Body></s:Envelope>'
    ).encode()


def soap_fault(code: int) -> bytes:
    return (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
        '<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>'
        f'<UPnPError xmlns="urn:dslforum-org:control-1-0"><errorCode>{code}</errorCode>'
        "<errorDescription>x</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"
    ).encode()


ROUTER_VALUES = {
    "GetCommonLinkProperties": {
        "NewWANAccessType": "Ethernet",
        "NewLayer1UpstreamMaxBitRate": "55000000",
        "NewLayer1DownstreamMaxBitRate": "275000000",
        "NewPhysicalLinkStatus": "Up",
    },
    "GetAddonInfos": {
        "NewByteSendRate": "10",
        "NewByteReceiveRate": "20",
        "NewTotalBytesSent": "30",
        "NewTotalBytesReceived": "40",
        "NewDNSServer1": "203.0.113.9",
    },
    "GetStatusInfo": {"NewConnectionStatus": "Connected", "NewLastConnectionError": "ERROR_NONE", "NewUptime": "99"},
    "GetSpecificHostEntry": {
        "NewIPAddress": "192.168.178.20",
        "NewAddressSource": "DHCP",
        "NewLeaseTimeRemaining": "0",
        "NewInterfaceType": "Ethernet",
        "NewActive": "1",
        "NewHostName": "heim-pc",
    },
    "X_AVM-DE_GetSpecificHostEntryByIP": {
        "NewActive": "1",
        "NewInterfaceType": "Ethernet",
        "NewX_AVM-DE_Port": "2",
        "NewX_AVM-DE_Speed": "100",
    },
}


def fake_post(*, app_rights: bool = True, fail: str | None = None):
    calls: list[tuple[str, bool]] = []

    def post(url, data, headers, credential, timeout):
        action = headers["SOAPAction"].split("#", 1)[1]
        calls.append((action, credential is not None))
        if fail == "timeout":
            raise diagnostics.RouterError("timeout", "no answer")
        if fail == "http":
            raise diagnostics.RouterError("http_error", "HTTP 404")
        if action in ("X_AVM-DE_GetSpecificHostEntryByIP", "GetInfo", "GetStatistics"):
            if credential is None:
                raise diagnostics.RouterError("unauthenticated", "HTTP 401")
            if action != "X_AVM-DE_GetSpecificHostEntryByIP" or not app_rights:
                raise diagnostics.RouterError("not_authorized", "UPnP 606", upnp_error=606)
        return soap_ok(action, ROUTER_VALUES[action])

    return post, calls


class RouterProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile

        self.tmp = Path(tempfile.mkdtemp())
        self.sysfs = self.tmp / "net"
        (self.sysfs / "enp7s0").mkdir(parents=True)
        (self.sysfs / "enp7s0" / "address").write_text("aa:bb:cc:dd:ee:ff\n")

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp)

    def write_credential(self, mode: int = 0o600, **overrides: str) -> Path:
        import os

        path = self.tmp / "cred.json"
        document = json.loads(CREDENTIAL_FIXTURE)
        document.update({"kind": diagnostics.CREDENTIAL_KIND, **overrides})
        path.write_text(json.dumps(document))
        os.chmod(path, mode)
        return path

    def collect(self, post, credential_file: Path | None = None):
        return diagnostics.collect_router(
            interface="enp7s0",
            route_data=ROUTE_WITH_GATEWAY,
            sys_class_net=self.sysfs,
            credential_file=credential_file or self.tmp / "missing.json",
            post=post,
            ipv4_lookup=lambda _interface: "192.168.178.20",
        )

    def test_gateway_is_derived_from_the_default_route(self) -> None:
        self.assertEqual(diagnostics.default_gateway(ROUTE_WITH_GATEWAY, "enp7s0"), "192.168.178.1")
        with self.assertRaisesRegex(diagnostics.DiagnosticError, "no IPv4 default gateway"):
            diagnostics.default_gateway(ROUTE_WITH_GATEWAY, "wlan0")

    def test_gateway_uses_the_lowest_metric_default_route(self) -> None:
        route_data = """Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
enp7s0 00000000 FEB2A8C0 0003 0 0 500 00000000 0 0 0
enp7s0 00000000 01B2A8C0 0003 0 0 100 00000000 0 0 0
"""
        self.assertEqual(diagnostics.default_gateway(route_data, "enp7s0"), "192.168.178.1")

    def test_credential_free_probe_reads_wan_and_host_without_auth(self) -> None:
        post, calls = fake_post()
        router = self.collect(post)
        self.assertEqual(router["credential_state"], "absent")
        self.assertEqual(router["status"], "complete")
        self.assertTrue(all(not authenticated for _action, authenticated in calls))
        self.assertEqual(router["wan"]["connection_status"], "Connected")
        self.assertEqual(router["wan"]["connection_uptime_seconds"], 99)
        self.assertEqual(router["host"]["interface_type"], "Ethernet")
        self.assertTrue(router["host"]["router_ipv4_matches_local"])
        self.assertIn("router_port_speed_requires_app_credential", router["unavailable_capabilities"])
        rendered = json.dumps(router)
        self.assertNotIn("203.0.113.9", rendered)
        self.assertNotIn("heim-pc", rendered)

    def test_app_credential_adds_port_speed_and_reports_config_only_reads(self) -> None:
        post, calls = fake_post()
        router = self.collect(post, self.write_credential())
        self.assertEqual(router["credential_state"], "loaded")
        self.assertEqual(router["host"]["router_port"], 2)
        self.assertEqual(router["host"]["router_reported_speed_mbps"], 100)
        self.assertEqual(router["actions"]["tr064.DeviceInfo.GetInfo"], {"status": "not_authorized"})
        self.assertEqual(
            router["actions"]["tr064.LANEthernetInterfaceConfig.GetStatistics"], {"status": "not_authorized"}
        )
        self.assertEqual(router["status"], "partial")
        self.assertIn(("X_AVM-DE_GetSpecificHostEntryByIP", True), calls)
        self.assertNotIn(SECRET, json.dumps(router))
        self.assertEqual(
            diagnostics.router_assessment(1000, router), ["router_speed_differs_from_local"]
        )
        self.assertEqual(diagnostics.router_assessment(100, router), [])

    def test_rejected_credential_is_reported_without_secret(self) -> None:
        def post(url, data, headers, credential, timeout):
            if credential is not None:
                raise diagnostics.RouterError("unauthenticated", "HTTP 401")
            return fake_post()[0](url, data, headers, credential, timeout)

        router = self.collect(post, self.write_credential())
        self.assertEqual(
            router["actions"]["tr064.Hosts.X_AVM-DE_GetSpecificHostEntryByIP"], {"status": "unauthenticated"}
        )
        self.assertEqual(router["status"], "partial")
        self.assertNotIn(SECRET, json.dumps(router))

    def test_insecure_or_invalid_credential_is_not_used(self) -> None:
        post, calls = fake_post()
        router = self.collect(post, self.write_credential(mode=0o644))
        self.assertEqual(router["credential_state"], "insecure_permissions")
        self.assertTrue(all(not authenticated for _action, authenticated in calls))
        path = self.write_credential(kind="other")
        self.assertEqual(diagnostics.load_credential(path), (None, "invalid"))

    def test_timeout_and_http_error_degrade_to_unavailable(self) -> None:
        for failure, expected in (("timeout", "timeout"), ("http", "http_error")):
            with self.subTest(failure=failure):
                router = self.collect(fake_post(fail=failure)[0])
                self.assertEqual(router["status"], "unavailable")
                self.assertEqual({v["status"] for v in router["actions"].values()}, {expected})
                self.assertIsNone(router["wan"])

    def test_registration_uses_ro_rights_two_factor_and_stores_only_app_credential(self) -> None:
        import io
        import os
        import stat

        seen: list[tuple[str, dict[str, str] | None, bytes]] = []
        state = {"registered": False}

        def post(url, data, headers, credential, timeout):
            action = headers["SOAPAction"].split("#", 1)[1]
            seen.append((action, credential, data))
            if action == "RegisterApp":
                if b"avm:token" not in data:
                    raise diagnostics.RouterError("second_factor_required", "UPnP 866", upnp_error=866)
                state["registered"] = True
                return soap_ok(action, {})
            if action == "SetConfig":
                return soap_ok(action, {"NewToken": "tok-1", "NewState": "waitingforauth", "NewMethods": "button,dtmf;*11234"})
            if action == "GetState":
                return soap_ok(action, {"NewState": "authenticated"})
            if action == "X_AVM-DE_GetSpecificHostEntryByIP":
                self.assertTrue(state["registered"])
                return soap_ok(action, ROUTER_VALUES[action])
            raise AssertionError(action)

        target = self.tmp / "secrets" / "fritzbox-tr064.json"
        out = io.StringIO()
        code = diagnostics.register_router_app(
            interface="enp7s0",
            route_data=ROUTE_WITH_GATEWAY,
            sys_class_net=self.sysfs,
            credential_file=target,
            post=post,
            prompt=lambda _text: "owner",
            secret_prompt=lambda _text: "Owner-Password-1",
            out=out,
            sleep=lambda _seconds: None,
            ipv4_lookup=lambda _interface: "192.168.178.20",
        )
        self.assertEqual(code, 0, out.getvalue())
        stored = json.loads(target.read_text())
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
        self.assertEqual(stored["rights"], {"app": "RO", "nas": "NO", "phone": "NO", "homeauto": "NO", "internet": False})
        self.assertNotIn("Owner-Password-1", target.read_text())
        self.assertNotIn("Owner-Password-1", out.getvalue())
        self.assertNotIn(stored["password"], out.getvalue())
        self.assertIn("Taste", out.getvalue())
        register_bodies = [data for action, _c, data in seen if action == "RegisterApp"]
        self.assertTrue(all(b"<NewAppRight>RO</NewAppRight>" in body for body in register_bodies))
        self.assertTrue(all(b"<NewAppInternetRights>0</NewAppInternetRights>" in body for body in register_bodies))
        self.assertEqual(diagnostics.load_credential(target)[1], "loaded")
        # A second run never silently rotates an existing credential.
        self.assertEqual(
            diagnostics.register_router_app(
                interface="enp7s0", route_data=ROUTE_WITH_GATEWAY, credential_file=target, post=post, out=io.StringIO()
            ),
            3,
        )


class RouterHttpTransportTests(unittest.TestCase):
    """Exercise the real urllib path, including HTTP digest, against a local server."""

    @classmethod
    def setUpClass(cls) -> None:
        import hashlib
        import http.server
        import threading

        realm, nonce = "F!Box SOAP-Auth", "4A7F1C"

        def md5(text: str) -> str:
            return hashlib.md5(text.encode()).hexdigest()

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def reply(self, code: int, body: bytes, extra: dict[str, str] | None = None) -> None:
                self.send_response(code)
                for key, value in (extra or {}).items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                action = self.headers["SOAPAction"].split("#", 1)[1]
                if self.path == "/slow":
                    import time

                    time.sleep(1.0)
                    self.reply(200, soap_ok(action, {}))
                    return
                if self.path == "/missing":
                    self.reply(404, b"")
                    return
                if self.path == "/truncated":
                    self.send_response(200)
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    self.wfile.write(b"40\r\n<?xml")
                    self.wfile.flush()
                    self.close_connection = True
                    return
                header = self.headers.get("Authorization", "")
                if not header.startswith("Digest "):
                    self.reply(
                        401,
                        b"",
                        {"WWW-Authenticate": f'Digest realm="{realm}", nonce="{nonce}", algorithm=MD5, qop="auth"'},
                    )
                    return
                fields = dict(
                    (part.split("=", 1)[0].strip(), part.split("=", 1)[1].strip().strip('"'))
                    for part in header[len("Digest "):].split(",")
                )
                expected = md5(
                    ":".join(
                        [
                            FIXTURE_HA1 if fields.get("username") == "heimpcdiagX" else "",
                            nonce,
                            fields["nc"],
                            fields["cnonce"],
                            fields["qop"],
                            md5(f"POST:{fields['uri']}"),
                        ]
                    )
                )
                if fields.get("response") != expected:
                    self.reply(401, b"", {"WWW-Authenticate": f'Digest realm="{realm}", nonce="{nonce}", algorithm=MD5, qop="auth"'})
                    return
                if action == "GetInfo":
                    self.reply(500, soap_fault(606))
                    return
                self.reply(200, soap_ok(action, ROUTER_VALUES["X_AVM-DE_GetSpecificHostEntryByIP"]))

        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def client(self, password: str | None = SECRET, timeout: float = 2.0):
        credential = {"username": "heimpcdiagX", "password": password} if password else None
        return diagnostics.RouterClient("127.0.0.1", credential=credential, timeout=timeout, port=self.port)

    def test_digest_authenticated_read_succeeds(self) -> None:
        values = self.client().call(
            diagnostics.TR064_HOSTS, "X_AVM-DE_GetSpecificHostEntryByIP", {"NewIPAddress": "192.168.178.20"}, authenticated=True
        )
        self.assertEqual(values["NewX_AVM-DE_Speed"], "100")

    def test_missing_and_wrong_credentials_are_unauthenticated(self) -> None:
        for password in (None, "wrong"):
            with self.subTest(password=password):
                with self.assertRaises(diagnostics.RouterError) as caught:
                    self.client(password).call(diagnostics.TR064_HOSTS, "X_AVM-DE_GetSpecificHostEntryByIP", authenticated=True)
                self.assertEqual(caught.exception.failure, "unauthenticated")
                self.assertNotIn(SECRET, str(caught.exception))

    def test_upnp_606_http_error_and_timeout_are_classified(self) -> None:
        with self.assertRaises(diagnostics.RouterError) as caught:
            self.client().call(diagnostics.TR064_DEVICEINFO, "GetInfo", authenticated=True)
        self.assertEqual((caught.exception.failure, caught.exception.upnp_error), ("not_authorized", 606))
        with self.assertRaises(diagnostics.RouterError) as caught:
            self.client().call(("urn:x", "/missing"), "GetInfo")
        self.assertEqual(caught.exception.failure, "http_error")
        with self.assertRaises(diagnostics.RouterError) as caught:
            self.client(timeout=0.2).call(("urn:x", "/slow"), "GetInfo")
        self.assertEqual(caught.exception.failure, "timeout")

    def test_truncated_chunked_response_is_a_protocol_error(self) -> None:
        with self.assertRaises(diagnostics.RouterError) as caught:
            self.client().call(("urn:x", "/truncated"), "GetInfo")
        self.assertEqual(caught.exception.failure, "protocol_error")


if __name__ == "__main__":
    unittest.main()
