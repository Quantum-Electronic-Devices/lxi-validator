import asyncio
import errno
import socket
import struct
import threading
from http.server import ThreadingHTTPServer
from socketserver import BaseRequestHandler, UDPServer
from ssl import SSLContext
from typing import override

import pytest
from conftest import FakeDevice, Reply

from lxi_validator import ipv6, mdns
from lxi_validator.checks import Result, Status, run
from lxi_validator.device import Device

DOCUMENT = "GET /lxi/identification"
PAGE = "GET /lxi"
SETTINGS = "GET /settings"
STABLE = "2001:db8::2"
LINK_LOCAL = "fe80::2"
DOCUMENT_CHECK = "21.1.6"
API = "21.1.6-api"
CONTROL = "21.1.3"
MDNS = "21.4.2"
WEB = "21.11.1"
HISLIP = "21.1.7"
CONNECTIONS = [DOCUMENT_CHECK, API, CONTROL, WEB, HISLIP]

type Streams = tuple[asyncio.StreamReader, asyncio.StreamWriter]


@pytest.fixture
def device(fake: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> FakeDevice:
    """A device with IPv6. Its addresses lead to those of IPv4, as not every computer has it."""
    fake.replace(
        DOCUMENT,
        "</LXIExtendedFunctions>",
        '<Function FunctionName="LXI IPv6" Version="2.1"/></LXIExtendedFunctions>',
    )
    fake.replace(
        DOCUMENT,
        "</Interface>",
        f'</Interface><Interface InterfaceType="LXI" IPType="IPv6"><IPAddress>{LINK_LOCAL}'
        f"</IPAddress><IPAddress>{STABLE}</IPAddress></Interface>",
    )
    fake.replace(PAGE, "<td>192.168.1.2</td>", f"<td>192.168.1.2, {LINK_LOCAL}, {STABLE}</td>")
    fields = "Address Prefix Length Privacy Mode Disabled"
    fake.replace(SETTINGS, "</form>", f"IPv6 {fields}</form>")
    for service in fake.services.values():
        service.ipv6_address = STABLE
    connect = asyncio.open_connection

    async def redirect(host: str, port: int, *, ssl: SSLContext | None = None) -> Streams:
        if host == STABLE or host.startswith(f"{LINK_LOCAL}%"):
            host = "127.0.0.1"
        return await connect(host, port, ssl=ssl)

    async def find(addresses: set[str], hostname: str) -> bool:
        return addresses >= {LINK_LOCAL} and hostname == "example.local."

    monkeypatch.setattr(asyncio, "open_connection", redirect)
    monkeypatch.setattr(ipv6, "find_over_ipv6", find)
    return fake


def _check(fake: FakeDevice) -> dict[str, Result]:
    target = Device(
        "127.0.0.1",
        https_port=fake.https.server_port,
        http_port=fake.http.server_port,
        timeout=5,
        password="secret",
    )
    results = asyncio.run(run(ipv6.registry.checks, target))
    return {result.check.id: result for result in results}


def _others(fake: FakeDevice) -> dict[str, Status]:
    """Return the checks that did not pass."""
    results = _check(fake)
    return {id: result.status for id, result in results.items() if result.status != Status.PASSED}


def test_good_device(device: FakeDevice) -> None:
    assert _others(device) == {}


def test_device_without_ipv6(fake: FakeDevice) -> None:
    assert {result.status for result in _check(fake).values()} == {Status.SKIPPED}


def test_only_a_link_local_address(device: FakeDevice) -> None:
    device.replace(DOCUMENT, f"<IPAddress>{STABLE}</IPAddress>", "")
    assert _others(device) == {}


def test_no_address(device: FakeDevice) -> None:
    for address in (STABLE, LINK_LOCAL):
        device.replace(DOCUMENT, f"<IPAddress>{address}</IPAddress>", "")
    assert _others(device) == dict.fromkeys(["21.14", *CONNECTIONS], Status.FAILED) | {
        MDNS: Status.BY_HAND
    }


@pytest.mark.parametrize("address", [STABLE, LINK_LOCAL])
def test_address_missing_on_the_page(device: FakeDevice, address: str) -> None:
    device.replace(PAGE, address, "")
    assert _others(device) == {"21.11.3": Status.FAILED}


def test_other_spelling_of_the_address(device: FakeDevice) -> None:
    device.replace(PAGE, STABLE, "2001:0DB8:0:0:0:0:0:2")
    assert _others(device) == {}


def test_no_aaaa_record(device: FakeDevice) -> None:
    for service in device.services.values():
        service.ipv6_address = None
    assert _others(device) == {"21.4.3": Status.WARNING}


@pytest.mark.parametrize(
    ("setting", "check"),
    [("Prefix Length", "21.11.6"), ("Privacy Mode", "21.2.10"), ("Disabled", "21.11.7")],
)
def test_missing_setting(device: FakeDevice, setting: str, check: str) -> None:
    device.replace(SETTINGS, setting, "")
    assert _others(device) == {check: Status.FAILED}


def test_no_mdns_over_ipv6(device: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    async def find(*args: object) -> bool:
        return False

    monkeypatch.setattr(ipv6, "find_over_ipv6", find)
    assert _others(device) == {MDNS: Status.BY_HAND}


def test_device_without_the_api(device: FakeDevice) -> None:
    del device.replies["GET /lxi/common-configuration"]
    del device.replies["GET /lxi/api/common-configuration"]
    del device.replies["GET /lxi/device-specific-configuration"]
    del device.replies["GET /lxi/api/device-specific-configuration"]
    device.realm = "other"
    assert _others(device) == {API: Status.SKIPPED}


def test_control_only_with_the_raw_scpi_port(
    device: FakeDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    """HiSLIP only uses IPv4, but one way to control the device is enough."""
    port = device.https.server_port
    device.replace(
        DOCUMENT,
        "</InstrumentAddressString>",
        "</InstrumentAddressString>"
        f"<InstrumentAddressString>TCPIP::192.168.1.2::{port}::SOCKET</InstrumentAddressString>",
    )
    connect = asyncio.open_connection

    async def refuse_hislip(host: str, port: int, *, ssl: SSLContext | None = None) -> Streams:
        if port == device.hislip.port:
            raise ConnectionRefusedError(errno.ECONNREFUSED, "Refused")
        return await connect(host, port, ssl=ssl)

    monkeypatch.setattr(asyncio, "open_connection", refuse_hislip)
    assert _others(device) == {HISLIP: Status.FAILED}


def test_separate_page_for_ipv6(device: FakeDevice) -> None:
    device.replies["GET /ipv6"] = device.replies[SETTINGS]
    device.replace(SETTINGS, "Prefix Length", "")
    device.replace(PAGE, "</body>", '<a href="/ipv6">IPv6 Configuration</a></body>')
    # The fake device asks for a password only at /settings
    assert _others(device) == {}


def test_servers_that_only_use_ipv4(device: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    async def refuse(*args: object, **kwargs: object) -> None:
        raise ConnectionRefusedError(errno.ECONNREFUSED, "Refused")

    monkeypatch.setattr(asyncio, "open_connection", refuse)
    assert _others(device) == dict.fromkeys(CONNECTIONS, Status.FAILED)


def test_computer_without_ipv6(device: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    async def fail(*args: object, **kwargs: object) -> None:
        raise OSError(errno.ENETUNREACH, "No way")

    monkeypatch.setattr(asyncio, "open_connection", fail)
    assert _others(device) == dict.fromkeys(CONNECTIONS, Status.BY_HAND)


def test_other_web_page(device: FakeDevice) -> None:
    device.replies[PAGE] = Reply(404, "text/html", "")
    assert _check(device)[WEB].status is Status.FAILED


def _has_ipv6() -> bool:
    try:
        with socket.socket(socket.AF_INET6) as sock:
            sock.bind(("::1", 0))
    except OSError:
        return False
    return True


class _Ipv6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


@pytest.mark.skipif(not _has_ipv6(), reason="This computer has no IPv6")
def test_real_connection(device: FakeDevice) -> None:
    """The web server also uses IPv6 here, but HiSLIP does not."""
    device.replace(DOCUMENT, STABLE, "::1")
    device.replace(PAGE, STABLE, "::1")
    handler = device.https.RequestHandlerClass
    with _Ipv6Server(("::1", device.https.server_port), handler) as server:
        threading.Thread(target=server.serve_forever, args=[0.01], daemon=True).start()
        try:
            assert _others(device) == dict.fromkeys([CONTROL, HISLIP], Status.FAILED)
        finally:
            server.shutdown()


class _MdnsServer(UDPServer):
    address_family = socket.AF_INET6


@pytest.mark.skipif(not _has_ipv6(), reason="This computer has no IPv6")
@pytest.mark.parametrize("address", ["::1", STABLE])
def test_real_mdns(monkeypatch: pytest.MonkeyPatch, address: str) -> None:
    """Only the answer of the device itself counts."""

    class Handler(BaseRequestHandler):
        @override
        def handle(self) -> None:
            packet, sock = self.request
            header = packet[:2] + struct.pack("!5H", 0x8400, 1, 1, 0, 0)
            record = struct.pack("!3HIH", 0xC00C, 28, 1, 10, 16) + bytes(16)
            sock.sendto(header + packet[12:] + record, self.client_address)

    monkeypatch.setattr(mdns, "_WAIT", 0.05)
    monkeypatch.setattr(mdns, "MDNS_IPV6_ADDRESS", "::1")
    with _MdnsServer(("::1", 0), Handler) as server:
        monkeypatch.setattr(mdns, "MDNS_ADDRESS", ("", server.server_address[1]))
        threading.Thread(target=server.serve_forever, args=[0.01], daemon=True).start()
        try:
            is_found = asyncio.run(mdns.find_over_ipv6({address}, "example.local."))
        finally:
            server.shutdown()
    assert is_found == (address == "::1")
