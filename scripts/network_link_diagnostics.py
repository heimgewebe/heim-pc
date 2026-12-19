#!/usr/bin/env python3
"""Report bounded default-route Ethernet negotiation evidence without changing the link."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "config/network-identity.v1.json"
PROC_ROUTE = Path("/proc/net/route")
SYS_CLASS_NET = Path("/sys/class/net")
SPEED_RE = re.compile(r"^(\d+)(?:baseT)/(?:Half|Full)$")


class DiagnosticError(RuntimeError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_policy(path: Path = POLICY_PATH) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        value = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise DiagnosticError(f"cannot load network policy: {exc}") from exc
    if not isinstance(value, dict):
        raise DiagnosticError("network policy must be an object")
    if value.get("schema_version") != 1 or value.get("kind") != "heim_pc_network_identity_policy":
        raise DiagnosticError("unsupported network policy identity")
    interface = value.get("expected_default_interface")
    minimum = value.get("minimum_link_speed_mbps")
    if not isinstance(interface, str) or not interface:
        raise DiagnosticError("network policy expected_default_interface is invalid")
    if isinstance(minimum, bool) or not isinstance(minimum, int) or minimum < 100:
        raise DiagnosticError("network policy minimum_link_speed_mbps is invalid")
    return {
        "raw_sha256": sha256(raw),
        "expected_default_interface": interface,
        "minimum_link_speed_mbps": minimum,
    }


def default_route_interface(route_data: str) -> str:
    lines = route_data.splitlines()
    if not lines:
        raise DiagnosticError("route table is empty")
    candidates: list[tuple[int, str]] = []
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 8 or fields[1] != "00000000" or fields[7] != "00000000":
            continue
        try:
            flags = int(fields[3], 16)
            metric = int(fields[6])
        except ValueError as exc:
            raise DiagnosticError("route table contains invalid numeric fields") from exc
        if flags & 0x1 and flags & 0x2:
            candidates.append((metric, fields[0]))
    if not candidates:
        raise DiagnosticError("no active IPv4 default route found")
    candidates.sort()
    return candidates[0][1]


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def read_int(path: Path) -> int | None:
    value = read_text(path)
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def ethtool_output(interface: str) -> str:
    completed = subprocess.run(
        ["ethtool", interface],
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise DiagnosticError(f"ethtool failed for {interface}: {detail[:500]}")
    return completed.stdout


def parse_ethtool(text: str) -> dict[str, Any]:
    supported: list[str] = []
    advertised: list[str] = []
    section: str | None = None
    scalars: dict[str, str] = {}
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("Supported link modes:"):
            section = "supported"
            remainder = stripped.split(":", 1)[1].strip()
            if remainder:
                supported.extend(remainder.split())
            continue
        if stripped.startswith("Advertised link modes:"):
            section = "advertised"
            remainder = stripped.split(":", 1)[1].strip()
            if remainder:
                advertised.extend(remainder.split())
            continue
        if raw_line.startswith("\t                        ") and section:
            tokens = stripped.split()
            if tokens and all("baseT" in token for token in tokens):
                (supported if section == "supported" else advertised).extend(tokens)
                continue
        section = None
        if ":" in stripped:
            key, value = stripped.split(":", 1)
            scalars[key] = value.strip()
    def maximum(modes: list[str]) -> int | None:
        speeds = [int(match.group(1)) for mode in modes if (match := SPEED_RE.fullmatch(mode))]
        return max(speeds) if speeds else None
    speed_text = scalars.get("Speed")
    negotiated = None
    if speed_text and speed_text.endswith("Mb/s"):
        try:
            negotiated = int(speed_text.removesuffix("Mb/s"))
        except ValueError:
            negotiated = None
    return {
        "supported_link_modes": supported,
        "advertised_link_modes": advertised,
        "maximum_supported_mbps": maximum(supported),
        "maximum_advertised_mbps": maximum(advertised),
        "negotiated_speed_mbps": negotiated,
        "duplex": scalars.get("Duplex"),
        "auto_negotiation": scalars.get("Auto-negotiation"),
        "link_detected": scalars.get("Link detected"),
        "port": scalars.get("Port"),
    }


def classify(
    *,
    interface: str,
    expected_interface: str,
    minimum_mbps: int,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    speed = evidence.get("negotiated_speed_mbps")
    advertised = evidence.get("maximum_advertised_mbps")
    autoneg = evidence.get("auto_negotiation")
    link = evidence.get("link_detected")
    issues: list[str] = []
    if interface != expected_interface:
        issues.append("unexpected_default_interface")
    if link != "yes":
        issues.append("link_not_detected")
    if speed is None:
        issues.append("negotiated_speed_unknown")
    elif speed < minimum_mbps:
        issues.append("negotiated_speed_below_policy")
    if autoneg != "on":
        issues.append("auto_negotiation_disabled")
    if advertised is None:
        issues.append("advertised_speed_unknown")
    elif advertised < minimum_mbps:
        issues.append("local_adapter_not_advertising_policy_speed")
    if not issues:
        status = "healthy"
        likely_fault_domain = None
    elif (
        "negotiated_speed_below_policy" in issues
        and interface == expected_interface
        and autoneg == "on"
        and isinstance(advertised, int)
        and advertised >= minimum_mbps
        and link == "yes"
    ):
        status = "degraded"
        likely_fault_domain = "physical_medium_or_link_partner"
    else:
        status = "degraded"
        likely_fault_domain = "local_configuration_or_unresolved"
    return {
        "status": status,
        "issues": issues,
        "likely_fault_domain": likely_fault_domain,
    }


def collect(
    *,
    policy_path: Path = POLICY_PATH,
    route_path: Path = PROC_ROUTE,
    sys_class_net: Path = SYS_CLASS_NET,
) -> dict[str, Any]:
    policy = load_policy(policy_path)
    try:
        route_data = route_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DiagnosticError(f"cannot read route table: {exc}") from exc
    interface = default_route_interface(route_data)
    interface_root = sys_class_net / interface
    if interface_root.is_symlink():
        interface_root = interface_root.resolve()
    if not interface_root.exists() or not interface_root.is_dir():
        raise DiagnosticError(f"default interface sysfs path is unavailable: {interface}")
    ethtool = parse_ethtool(ethtool_output(interface))
    counters = {
        name: read_int(interface_root / "statistics" / name)
        for name in (
            "rx_errors",
            "tx_errors",
            "rx_dropped",
            "tx_dropped",
            "rx_crc_errors",
            "rx_missed_errors",
        )
    }
    evidence = {
        **ethtool,
        "carrier": read_int(interface_root / "carrier"),
        "operstate": read_text(interface_root / "operstate"),
        "sysfs_speed_mbps": read_int(interface_root / "speed"),
        "sysfs_duplex": read_text(interface_root / "duplex"),
        "mtu": read_int(interface_root / "mtu"),
        "statistics": counters,
    }
    assessment = classify(
        interface=interface,
        expected_interface=policy["expected_default_interface"],
        minimum_mbps=policy["minimum_link_speed_mbps"],
        evidence=evidence,
    )
    receipt: dict[str, Any] = {
        "schema_version": 1,
        "kind": "heim_pc_network_link_diagnostic",
        "generated_at_unix": int(time.time()),
        "default_interface": interface,
        "policy": policy,
        "evidence": evidence,
        "assessment": assessment,
        "mutations_performed": [],
        "does_not_establish": [
            "exact_faulty_cable_pair",
            "link_partner_port_capability",
            "safe_remote_link_flap",
            "physical_repair_completion",
        ],
    }
    receipt["receipt_sha256"] = sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    return receipt


# ---------------------------------------------------------------------------
# Router (FRITZ!Box) read path.
#
# Two tiers, both strictly read-only towards the router:
#   1. credential-free: IGD UPnP WAN status and the TR-064 host entry of this
#      machine (AVM rights "-"), available without any owner action;
#   2. optional credential: a dedicated FRITZ!OS app account (AppRight=RO,
#      AVM right "A") adds the router-side port and negotiated speed of this
#      host. AVM never grants app accounts configuration rights, so actions
#      that need "C" (LAN port statistics, device log, uptime) are reported
#      as not authorized instead of being worked around.
# Secret values never enter the receipt, stdout, stderr or exceptions.
# ---------------------------------------------------------------------------

TR064_PORT = 49000
ROUTER_TIMEOUT_SECONDS = 4.0
CREDENTIAL_ENV = "HEIM_PC_FRITZBOX_CREDENTIAL"
CREDENTIAL_KIND = "heim_pc_fritzbox_tr064_credential"
DEFAULT_CREDENTIAL_RELATIVE = Path(".config/grabowski/secrets/fritzbox-tr064.json")
SOAP_ENV = "http://schemas.xmlsoap.org/soap/envelope/"
UPNP_CONTROL_NS = "urn:dslforum-org:control-1-0"
IGD_COMMON = ("urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", "/igdupnp/control/WANCommonIFC1")
IGD_IP = ("urn:schemas-upnp-org:service:WANIPConnection:1", "/igdupnp/control/WANIPConn1")
TR064_HOSTS = ("urn:dslforum-org:service:Hosts:1", "/upnp/control/hosts")
TR064_DEVICEINFO = ("urn:dslforum-org:service:DeviceInfo:1", "/upnp/control/deviceinfo")
TR064_LANETH = ("urn:dslforum-org:service:LANEthernetInterfaceConfig:1", "/upnp/control/lanethernetifcfg")
TR064_APPSETUP = ("urn:dslforum-org:service:X_AVM-DE_AppSetup:1", "/upnp/control/x_appsetup")
TR064_AUTH = ("urn:dslforum-org:service:X_AVM-DE_Auth:1", "/upnp/control/x_auth")
APP_ID = "heimpcnetworkdiagnostics"
APP_DISPLAY_NAME = "heim-pc network diagnostics (read only)"


class RouterError(RuntimeError):
    """Classified router failure; the message never contains secret values."""

    def __init__(self, failure: str, detail: str = "", *, upnp_error: int | None = None) -> None:
        super().__init__(f"{failure}: {detail}" if detail else failure)
        self.failure = failure
        self.upnp_error = upnp_error


def default_gateway(route_data: str, interface: str) -> str:
    """Return the gateway of the lowest-metric active default route on interface.

    Uses the same ordering as default_route_interface(), so router evidence
    always describes the gateway that carries default traffic.
    """
    candidates: list[tuple[int, int]] = []
    for line in route_data.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8 or fields[0] != interface or fields[1] != "00000000" or fields[7] != "00000000":
            continue
        try:
            flags = int(fields[3], 16)
            raw = int(fields[2], 16)
            metric = int(fields[6])
        except ValueError as exc:
            raise DiagnosticError("route table contains invalid gateway fields") from exc
        if flags & 0x1 and flags & 0x2 and raw:
            candidates.append((metric, raw))
    if not candidates:
        raise DiagnosticError(f"no IPv4 default gateway on {interface}")
    raw = min(candidates)[1]
    return ".".join(str((raw >> shift) & 0xFF) for shift in (0, 8, 16, 24))


def interface_ipv4(interface: str) -> str | None:
    import fcntl
    import socket
    import struct

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            packed = fcntl.ioctl(
                sock.fileno(), 0x8915, struct.pack("256s", interface.encode("ascii")[:15])
            )
        except OSError:
            return None
    return socket.inet_ntoa(packed[20:24])


def _xml_escape(value: str) -> str:
    from xml.sax.saxutils import escape

    return escape(value, {'"': "&quot;", "'": "&apos;"})


def soap_envelope(service_type: str, action: str, arguments: dict[str, str], token: str | None = None) -> bytes:
    body = "".join(f"<{key}>{_xml_escape(value)}</{key}>" for key, value in arguments.items())
    header = (
        f'<s:Header><avm:token xmlns:avm="avm.de" s:mustUnderstand="1">{_xml_escape(token)}</avm:token></s:Header>'
        if token
        else ""
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<s:Envelope xmlns:s="{SOAP_ENV}" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        f'{header}<s:Body><u:{action} xmlns:u="{service_type}">{body}</u:{action}></s:Body></s:Envelope>'
    ).encode("utf-8")


def parse_soap_response(payload: bytes, action: str) -> dict[str, str]:
    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(payload)
    except ET.ParseError as exc:
        raise RouterError("malformed_response", "invalid XML") from exc
    body = root.find(f"{{{SOAP_ENV}}}Body")
    if body is None or len(body) != 1:
        raise RouterError("malformed_response", "missing SOAP body")
    response = body[0]
    if not response.tag.endswith(f"}}{action}Response"):
        raise RouterError("malformed_response", f"unexpected element for {action}")
    return {child.tag.rsplit("}", 1)[-1]: (child.text or "") for child in response}


def parse_soap_fault(payload: bytes) -> int | None:
    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return None
    code = root.find(f".//{{{UPNP_CONTROL_NS}}}errorCode")
    if code is None or not (code.text or "").strip().isdigit():
        return None
    return int(code.text.strip())


def _http_post(url: str, data: bytes, headers: dict[str, str], credential: dict[str, str] | None, timeout: float) -> bytes:
    import http.client
    import urllib.error
    import urllib.request

    handlers: list[Any] = []
    if credential is not None:
        manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        manager.add_password(None, url, credential["username"], credential["password"])
        handlers.append(urllib.request.HTTPDigestAuthHandler(manager))
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.read(1_048_576)
    except urllib.error.HTTPError as exc:
        payload = b""
        try:
            payload = exc.read(65_536)
        except OSError:
            pass
        finally:
            exc.close()
        if exc.code == 401:
            raise RouterError("unauthenticated", "HTTP 401") from None
        if exc.code == 503:
            raise RouterError("rate_limited", "HTTP 503") from None
        upnp = parse_soap_fault(payload) if exc.code == 500 else None
        if upnp == 606:
            raise RouterError("not_authorized", "UPnP 606", upnp_error=606) from None
        if upnp == 866:
            raise RouterError("second_factor_required", "UPnP 866", upnp_error=866) from None
        if upnp in (867, 868):
            raise RouterError("second_factor_unavailable", f"UPnP {upnp}", upnp_error=upnp) from None
        if upnp in (401, 602):
            raise RouterError("unsupported_action", f"UPnP {upnp}", upnp_error=upnp) from None
        if upnp is not None:
            raise RouterError("upnp_error", f"UPnP {upnp}", upnp_error=upnp) from None
        raise RouterError("http_error", f"HTTP {exc.code}") from None
    except http.client.HTTPException as exc:
        # Truncated chunked bodies, bad status lines and similar protocol
        # faults must degrade to unavailable router evidence, never abort
        # the link receipt.
        raise RouterError("protocol_error", type(exc).__name__) from None
    except (TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, TimeoutError) or "timed out" in str(reason):
            raise RouterError("timeout", f"no answer within {timeout:g}s") from None
        raise RouterError("unreachable", type(reason).__name__) from None


class RouterClient:
    def __init__(
        self,
        host: str,
        *,
        credential: dict[str, str] | None = None,
        timeout: float = ROUTER_TIMEOUT_SECONDS,
        post: Any = _http_post,
        port: int = TR064_PORT,
    ) -> None:
        self.base = f"http://{host}:{port}"
        self.credential = credential
        self.timeout = timeout
        self._post = post

    def call(
        self,
        service: tuple[str, str],
        action: str,
        arguments: dict[str, str] | None = None,
        *,
        authenticated: bool = False,
        credential: dict[str, str] | None = None,
        token: str | None = None,
    ) -> dict[str, str]:
        service_type, control_url = service
        auth = credential if credential is not None else (self.credential if authenticated else None)
        payload = self._post(
            self.base + control_url,
            soap_envelope(service_type, action, arguments or {}, token),
            {"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f"{service_type}#{action}"},
            auth,
            self.timeout,
        )
        return parse_soap_response(payload, action)


def credential_path(explicit: Path | None = None) -> Path:
    if explicit is not None:
        return explicit
    import os

    override = os.environ.get(CREDENTIAL_ENV)
    if override:
        return Path(override)
    return Path.home() / DEFAULT_CREDENTIAL_RELATIVE


def load_credential(path: Path) -> tuple[dict[str, str] | None, str]:
    """Return (credential, state). States: absent, loaded, insecure_permissions, invalid."""
    import os
    import stat

    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, "absent"
    except OSError:
        return None, "unreadable"
    if not stat.S_ISREG(info.st_mode):
        return None, "invalid"
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        return None, "insecure_permissions"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, "invalid"
    if (
        not isinstance(value, dict)
        or value.get("kind") != CREDENTIAL_KIND
        or not isinstance(value.get("username"), str)
        or not isinstance(value.get("password"), str)
        or not value["username"]
        or not value["password"]
    ):
        return None, "invalid"
    return {"username": value["username"], "password": value["password"]}, "loaded"


def _observe(results: dict[str, Any], name: str, function: Any) -> dict[str, str] | None:
    try:
        values = function()
    except RouterError as exc:
        results[name] = {"status": exc.failure}
        return None
    results[name] = {"status": "ok"}
    return values


def _int_or_none(value: str | None) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except ValueError:
        return None


def probe_router(
    client: RouterClient,
    *,
    mac_address: str | None,
    ipv4: str | None,
    credential_state: str,
) -> dict[str, Any]:
    actions: dict[str, Any] = {}
    router: dict[str, Any] = {"credential_state": credential_state, "actions": actions}

    common = _observe(actions, "igd.GetCommonLinkProperties", lambda: client.call(IGD_COMMON, "GetCommonLinkProperties"))
    addon = _observe(actions, "igd.GetAddonInfos", lambda: client.call(IGD_COMMON, "GetAddonInfos"))
    status = _observe(actions, "igd.GetStatusInfo", lambda: client.call(IGD_IP, "GetStatusInfo"))
    wan: dict[str, Any] = {}
    if common:
        wan.update(
            access_type=common.get("NewWANAccessType"),
            physical_link_status=common.get("NewPhysicalLinkStatus"),
            layer1_upstream_max_bps=_int_or_none(common.get("NewLayer1UpstreamMaxBitRate")),
            layer1_downstream_max_bps=_int_or_none(common.get("NewLayer1DownstreamMaxBitRate")),
        )
    if status:
        wan.update(
            connection_status=status.get("NewConnectionStatus"),
            last_connection_error=status.get("NewLastConnectionError"),
            connection_uptime_seconds=_int_or_none(status.get("NewUptime")),
        )
    if addon:
        wan.update(
            byte_send_rate=_int_or_none(addon.get("NewByteSendRate")),
            byte_receive_rate=_int_or_none(addon.get("NewByteReceiveRate")),
            total_bytes_sent=_int_or_none(addon.get("NewTotalBytesSent")),
            total_bytes_received=_int_or_none(addon.get("NewTotalBytesReceived")),
        )
    router["wan"] = wan or None

    host: dict[str, Any] = {}
    if mac_address:
        entry = _observe(
            actions,
            "tr064.Hosts.GetSpecificHostEntry",
            lambda: client.call(TR064_HOSTS, "GetSpecificHostEntry", {"NewMACAddress": mac_address}),
        )
        if entry:
            host.update(
                active=entry.get("NewActive") == "1",
                interface_type=entry.get("NewInterfaceType"),
                address_source=entry.get("NewAddressSource"),
                router_ipv4_matches_local=(entry.get("NewIPAddress") == ipv4) if ipv4 else None,
            )

    if client.credential is not None and ipv4:
        detail = _observe(
            actions,
            "tr064.Hosts.X_AVM-DE_GetSpecificHostEntryByIP",
            lambda: client.call(
                TR064_HOSTS, "X_AVM-DE_GetSpecificHostEntryByIP", {"NewIPAddress": ipv4}, authenticated=True
            ),
        )
        if detail:
            host.update(
                router_port=_int_or_none(detail.get("NewX_AVM-DE_Port")),
                router_reported_speed_mbps=_int_or_none(detail.get("NewX_AVM-DE_Speed")),
            )
            if "interface_type" not in host:
                host.update(active=detail.get("NewActive") == "1", interface_type=detail.get("NewInterfaceType"))
        # Configuration-right reads: expected to be refused for an app account.
        info = _observe(
            actions, "tr064.DeviceInfo.GetInfo", lambda: client.call(TR064_DEVICEINFO, "GetInfo", authenticated=True)
        )
        if info:
            router["device"] = {
                "model": info.get("NewModelName"),
                "software_version": info.get("NewSoftwareVersion"),
                "uptime_seconds": _int_or_none(info.get("NewUpTime")),
            }
        stats = _observe(
            actions,
            "tr064.LANEthernetInterfaceConfig.GetStatistics",
            lambda: client.call(TR064_LANETH, "GetStatistics", authenticated=True),
        )
        if stats:
            router["lan_statistics"] = {
                key.removeprefix("New"): _int_or_none(value) for key, value in stats.items()
            }
    router["host"] = host or None
    statuses = {value["status"] for value in actions.values()}
    if statuses == {"ok"}:
        router["status"] = "complete"
    elif "ok" in statuses:
        router["status"] = "partial"
    else:
        router["status"] = "unavailable"
    router["unavailable_capabilities"] = sorted(
        name for name, value in actions.items() if value["status"] != "ok"
    )
    if client.credential is None:
        router["unavailable_capabilities"].append("router_port_speed_requires_app_credential")
    return router


def router_assessment(local_speed: int | None, router: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    host = router.get("host") or {}
    if host.get("active") is False:
        issues.append("router_reports_host_inactive")
    if host.get("interface_type") not in (None, "Ethernet"):
        issues.append("router_reports_non_ethernet_interface")
    reported = host.get("router_reported_speed_mbps")
    if isinstance(reported, int) and reported > 0 and isinstance(local_speed, int) and reported != local_speed:
        issues.append("router_speed_differs_from_local")
    wan = router.get("wan") or {}
    if wan.get("physical_link_status") not in (None, "Up") or wan.get("connection_status") not in (None, "Connected"):
        issues.append("router_wan_not_connected")
    return issues


def collect_router(
    *,
    interface: str,
    route_data: str,
    sys_class_net: Path = SYS_CLASS_NET,
    credential_file: Path | None = None,
    timeout: float = ROUTER_TIMEOUT_SECONDS,
    post: Any = _http_post,
    ipv4_lookup: Any = interface_ipv4,
) -> dict[str, Any]:
    gateway = default_gateway(route_data, interface)
    credential, state = load_credential(credential_path(credential_file))
    client = RouterClient(gateway, credential=credential, timeout=timeout, post=post)
    mac = read_text(sys_class_net / interface / "address")
    router = probe_router(client, mac_address=mac, ipv4=ipv4_lookup(interface), credential_state=state)
    router["gateway_is_private"] = gateway.startswith(("192.168.", "10.", "172."))
    return router


def register_router_app(
    *,
    interface: str,
    route_data: str,
    sys_class_net: Path = SYS_CLASS_NET,
    credential_file: Path | None = None,
    replace: bool = False,
    post: Any = _http_post,
    prompt: Any = input,
    secret_prompt: Any = None,
    out: Any = None,
    sleep: Any = time.sleep,
    ipv4_lookup: Any = interface_ipv4,
) -> int:
    """Owner-only, interactive: register a read-only FRITZ!OS app account once.

    The owner's box password is read without echo, used only for this
    registration call and never stored. Only the generated app credential
    is written (0600). This is the one router configuration change of the
    feature; ordinary diagnostics never mutate the router.
    """
    import getpass
    import os
    import secrets
    import string

    out = out or sys.stdout
    secret_prompt = secret_prompt or getpass.getpass
    target = credential_path(credential_file)
    if target.exists() and not replace:
        print(f"credential already present at {target}; use --replace to rotate it", file=out)
        return 3
    gateway = default_gateway(route_data, interface)
    client = RouterClient(gateway, post=post, timeout=10.0)
    admin_user = prompt("FRITZ!Box-Benutzername (Administrator): ").strip()
    admin_password = secret_prompt("FRITZ!Box-Kennwort (wird nicht gespeichert): ")
    if not admin_user or not admin_password:
        print("abgebrochen: Benutzername und Kennwort sind erforderlich", file=out)
        return 2
    admin = {"username": admin_user, "password": admin_password}
    alphabet = string.ascii_letters + string.digits
    app_username = "heimpcdiag" + "".join(secrets.choice(alphabet) for _ in range(8))
    specials = "-_.:+="
    while True:
        password = "".join(secrets.choice(alphabet + specials) for _ in range(28))
        if (
            any(c.islower() for c in password)
            and any(c.isupper() for c in password)
            and any(c.isdigit() for c in password)
            and any(c in specials for c in password)
        ):
            break
    mac = read_text(sys_class_net / interface / "address") or ""
    arguments = {
        "NewAppId": APP_ID,
        "NewAppDisplayName": APP_DISPLAY_NAME,
        "NewAppDeviceMAC": mac,
        "NewAppUsername": app_username,
        "NewAppPassword": password,
        "NewAppRight": "RO",
        "NewNasRight": "NO",
        "NewPhoneRight": "NO",
        "NewHomeautoRight": "NO",
        "NewAppInternetRights": "0",
    }
    token: str | None = None
    try:
        try:
            client.call(TR064_APPSETUP, "RegisterApp", arguments, credential=admin)
        except RouterError as exc:
            if exc.failure != "second_factor_required":
                raise
            started = client.call(TR064_AUTH, "SetConfig", {"NewAction": "start"}, credential=admin)
            token = started.get("NewToken") or None
            methods = started.get("NewMethods", "")
            print(
                "Bestätigung an der FRITZ!Box erforderlich: "
                + ("eine Taste am Gerät drücken" if "button" in methods else "")
                + (" oder " if "button" in methods and "dtmf" in methods else "")
                + (f"am Telefon {methods.split('dtmf;', 1)[1].split(',', 1)[0]} wählen" if "dtmf;" in methods else ""),
                file=out,
            )
            deadline = time.monotonic() + 120
            state = started.get("NewState", "")
            while state != "authenticated":
                if state in ("blocked", "failure", "stopped") or time.monotonic() > deadline:
                    print(f"Bestätigung nicht erfolgt ({state or 'timeout'}); nichts registriert", file=out)
                    return 4
                sleep(2)
                state = client.call(TR064_AUTH, "GetState", credential=admin, token=token).get("NewState", "")
            client.call(TR064_APPSETUP, "RegisterApp", arguments, credential=admin, token=token)
    except RouterError as exc:
        print(f"Registrierung fehlgeschlagen: {exc.failure}", file=out)
        return 5
    finally:
        admin_password = ""
        admin = {}
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(
            {
                "schema_version": 1,
                "kind": CREDENTIAL_KIND,
                "app_id": APP_ID,
                "rights": {"app": "RO", "nas": "NO", "phone": "NO", "homeauto": "NO", "internet": False},
                "username": app_username,
                "password": password,
            },
            handle,
        )
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, target)
    app_client = RouterClient(gateway, credential={"username": app_username, "password": password}, post=post)
    ipv4 = ipv4_lookup(interface)
    try:
        if ipv4:
            app_client.call(TR064_HOSTS, "X_AVM-DE_GetSpecificHostEntryByIP", {"NewIPAddress": ipv4}, authenticated=True)
    except RouterError as exc:
        print(f"App-Zugang gespeichert, Lesetest aber fehlgeschlagen: {exc.failure}", file=out)
        return 6
    print(f"Lesender App-Zugang registriert und unter {target} (0600) gespeichert; Lesetest erfolgreich.", file=out)
    return 0



def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=POLICY_PATH)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument(
        "--router",
        action="store_true",
        help="add read-only router evidence (IGD/TR-064) from the default gateway",
    )
    parser.add_argument("--router-credential", type=Path, default=None)
    parser.add_argument(
        "--register-router-app",
        action="store_true",
        help="owner-only, interactive: register a read-only FRITZ!OS app account once",
    )
    parser.add_argument("--replace", action="store_true", help="with --register-router-app: rotate credential")
    args = parser.parse_args()
    if args.register_router_app:
        if not sys.stdin.isatty():
            print("--register-router-app needs an interactive terminal", file=sys.stderr)
            return 2
        try:
            route_data = PROC_ROUTE.read_text(encoding="utf-8")
            return register_router_app(
                interface=default_route_interface(route_data),
                route_data=route_data,
                credential_file=args.router_credential,
                replace=args.replace,
            )
        except (DiagnosticError, OSError) as exc:
            print(f"registration not started: {exc}", file=sys.stderr)
            return 1
    try:
        receipt = collect(policy_path=args.policy)
        if args.router:
            route_data = PROC_ROUTE.read_text(encoding="utf-8")
            try:
                router = collect_router(
                    interface=receipt["default_interface"],
                    route_data=route_data,
                    credential_file=args.router_credential,
                )
            except DiagnosticError as exc:
                router = {"status": "unavailable", "error": str(exc)}
            receipt.pop("receipt_sha256", None)
            receipt["router"] = router
            receipt["assessment"]["router_issues"] = router_assessment(
                receipt["evidence"].get("negotiated_speed_mbps"), router
            )
            receipt["receipt_sha256"] = sha256(
                json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
            )
    except (DiagnosticError, OSError, subprocess.SubprocessError, ValueError) as exc:
        print(
            json.dumps({"kind": "heim_pc_network_link_diagnostic_error", "error": str(exc)}, sort_keys=True),
            file=sys.stderr,
        )
        return 1
    print(json.dumps(receipt, ensure_ascii=False, sort_keys=True))
    if args.strict and receipt["assessment"]["status"] != "healthy":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
