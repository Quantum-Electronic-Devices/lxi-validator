import ipaddress
import socket
import ssl
import struct
import threading
from base64 import b64encode
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import BaseRequestHandler, UDPServer
from typing import NamedTuple, override

import pytest
import trustme
from fake_certificates import FakeCertificates
from fake_hislip import FakeHislip

from lxi_validator import hislip_checks, mdns
from lxi_validator.__main__ import CHECKS
from lxi_validator.checks import Result, run
from lxi_validator.device import Device

NAMESPACE = "http://lxistandard.org/schemas/InstrumentIdentification/2.0"
PROBLEM = b"""<LXIProblemDetails xmlns="http://lxistandard.org/schemas/LXIProblemDetails/1.0">
<Title>Not allowed</Title></LXIProblemDetails>"""
SCHEMA = f'<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="{NAMESPACE}"/>'
DOCUMENT = f"""<?xml version="1.0" encoding="UTF-8"?>
<LXIDevice xmlns="{NAMESPACE}" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
 xsi:schemaLocation="{NAMESPACE} https://example.local:PORT/lxi/schemas/InstrumentIdentification/2.0">
<Manufacturer>Example Maker</Manufacturer>
<Model>Model 1</Model>
<SerialNumber>42</SerialNumber>
<FirmwareRevision>1.0</FirmwareRevision>
<Interface InterfaceType="LXI">
<InstrumentAddressString>TCPIP::192.168.1.2::hislip0,HISLIP::INSTR</InstrumentAddressString>
<Hostname>example.local</Hostname>
<IPAddress>192.168.1.2</IPAddress>
</Interface>
<LXIVersion>1.6</LXIVersion>
<LXIExtendedFunctions>
<Function FunctionName="LXI HiSLIP" Version="1.4"><Port>HISLIP</Port></Function>
</LXIExtendedFunctions>
</LXIDevice>"""
COMMON = """<LXICommonConfiguration HSMPresent="false"
 xmlns="http://lxistandard.org/schemas/LXICommonConfiguration/1.0">
<Interface name="LXI" LXIConformant="1.6"><Network><IPv4/></Network><HTTPS/></Interface>
<!-- Users -->
</LXICommonConfiguration>"""
USERS = '<ClientAuthentication><ClientCredential user="admin"/></ClientAuthentication>'
DEVICE_SPECIFIC = """<LXIDeviceSpecificConfiguration name="LXI"
 xmlns="http://lxistandard.org/schemas/LXIDeviceSpecificConfiguration/1.0">
<IPv4Device address="192.168.1.2"/></LXIDeviceSpecificConfiguration>"""
ENTRIES = (
    b"txtvers=1",
    b"Manufacturer=Example Maker",
    b"Model=Model 1",
    b"SerialNumber=42",
    b"FirmwareVersion=1.0",
)
PAGE = """<!DOCTYPE html>
<html><head><title>LXI – Example Maker-Model 1-42</title></head><body>
<img src="logo.png" alt="LXI">
<table>
<tr><th>Manufacturer</th><td>Example Maker</td></tr>
<tr><th>Model</th><td>Model 1</td></tr>
<tr><th>Serial Number</th><td>42</td></tr>
<tr><th>Description</th><td>On the left table</td></tr>
<tr><th>LXI Extended Functions</th><td>LXI HiSLIP</td></tr>
<tr><th>LXI Version</th><td>1.6</td></tr>
<tr><th>Host Name</th><td>example.local.</td></tr>
<tr><th>MAC Address</th><td>02-00-00-00-00-01</td></tr>
<tr><th>IP Address</th><td>192.168.1.2</td></tr>
<tr><th>Firmware</th><td>1.0</td></tr>
<tr><th>Address</th><td>TCPIP::example.local::hislip0::INSTR</td></tr>
</table>
<a href="/settings">LAN Configuration</a>
</body></html>"""

SETTINGS = """<!DOCTYPE html>
<html lang="en"><head><title>LAN Configuration</title></head><body><form method="post">
<label>Hostname <input name="hostname"></label>
<label>Description <input name="description"></label>
<label>DHCP <input type="checkbox" name="dhcp"></label>
<label>IP Address <input name="address"></label>
<label>Subnet Mask <input name="mask"></label>
<label>Default Gateway <input name="gateway"></label>
<label>DNS Servers <input name="dns"></label>
</form></body></html>"""


class Reply(NamedTuple):
    status: int
    content_type: str
    body: str | bytes
    headers: tuple[tuple[str, str], ...] = ()


class FakeService:
    """What the device announces about one service. None leaves a record out."""

    def __init__(self, type: str, port: int, *entries: bytes) -> None:
        self.type = type
        self.name = b"On the left table"
        self.hostname = b"example.local"
        self.port: int | None = port
        self.address: str | None = "127.0.0.1"
        self.ipv6_address: str | None = None
        self.txt: list[bytes] | None = list(entries)

    def answer(self, name: bytes, type: int) -> bytes | None:
        """Return the data of the record with this name and type, or None."""
        full_name = _name(self.name, *self.type.encode().split(b"."), b"local")
        if (name, type) == (_name(*self.type.encode().split(b"."), b"local"), 12):
            return full_name
        if (name, type) == (full_name, 33) and self.port is not None:
            return struct.pack("!3H", 0, 0, self.port) + _name(*self.hostname.split(b"."))
        if (name, type) == (full_name, 16) and self.txt is not None:
            return b"".join(bytes([len(text)]) + text for text in self.txt or [b""])
        if (name, type) == (_name(*self.hostname.split(b".")), 1) and self.address is not None:
            return socket.inet_aton(self.address)
        if (name, type) == (_name(*self.hostname.split(b".")), 28) and self.ipv6_address:
            return ipaddress.IPv6Address(self.ipv6_address).packed
        return None


def _name(*labels: bytes) -> bytes:
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


class FakeDevice:
    """A web server on this computer that follows all rules, until a test changes an answer."""

    def __init__(self, *, multicast: bool = False) -> None:
        """With multicast, the device answers mDNS at the official address instead of its own."""
        self.replies = {
            "GET /lxi": Reply(200, "text/html; charset=utf-8", PAGE),
            "GET /settings": Reply(200, "text/html; charset=utf-8", SETTINGS),
            "GET /lxi/identification": Reply(200, "text/xml", DOCUMENT),
            "GET /lxi/schemas/InstrumentIdentification/2.0": Reply(200, "text/xml", SCHEMA),
            "GET /InstrumentIdentification/2.0": Reply(200, "text/xml", SCHEMA),
            "POST /lxi/identification": Reply(405, "application/xml", PROBLEM),
        }
        for path, schema, document, protected in (
            ("common", "LXICommonConfiguration", COMMON, COMMON.replace("<!-- Users -->", USERS)),
            ("device-specific", "LXIDeviceSpecificConfiguration", DEVICE_SPECIFIC, DEVICE_SPECIFIC),
        ):
            self.replies |= {
                f"GET /lxi/{path}-configuration": Reply(200, "application/xml", document),
                f"GET /lxi/api/{path}-configuration": Reply(200, "application/xml", protected),
                f"GET /lxi/schemas/{schema}/1.0": Reply(
                    200, "text/xml", SCHEMA.replace("InstrumentIdentification/2.0", f"{schema}/1.0")
                ),
            }
        self.refusal = Reply(401, "application/xml", PROBLEM)
        """The answer without a login."""
        self.http_refusal = Reply(403, "application/xml", PROBLEM)
        """The answer of the LXI API without encryption."""
        self.certificates: FakeCertificates | None = None
        """Answers the requests about certificates."""
        self.realm = "LXI-API"
        self.protocol = "HTTP/1.1"
        self.new_names: tuple[bytes, bytes] | None = None
        """The service name and the hostname to use after another device has taken the old ones."""
        self.logins = {("admin", "secret")}
        """Who can see the settings and use the LXI API. Everyone can if this is empty."""
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        trustme.CA().issue_cert("example.local").configure_cert(self.context)
        self.https = self._start(encrypted=True)
        self.http = self._start(encrypted=False)
        self.hislip = FakeHislip(self.context)
        self.replace("GET /lxi/identification", "HISLIP", str(self.hislip.port))
        self.services = {
            "http": FakeService("_http._tcp", self.http.server_port),
            "lxi": FakeService("_lxi._tcp", self.http.server_port, *ENTRIES),
            "hislip": FakeService("_hislip._tcp", self.hislip.port, *ENTRIES),
        }
        self.mdns = self._start_mdns(multicast)

    def replace(self, request: str, old: str, new: str) -> None:
        """Change a part of the answer to a request."""
        reply = self.replies[request]
        assert isinstance(reply.body, str)
        assert old in reply.body
        self.replies[request] = reply._replace(body=reply.body.replace(old, new))

    async def check(self, *known_faults: str) -> dict[str, Result]:
        """Run all checks. The keys of the results are the numbers of the checks."""
        device = Device(
            "127.0.0.1",
            https_port=self.https.server_port,
            http_port=self.http.server_port,
            timeout=5,
        )
        return {result.check.id: result for result in await run(CHECKS, device, known_faults)}

    def write(self, path: str, content: bytes) -> Reply:
        """Store a configuration and return the answer. A test can replace this."""
        if not content.endswith(b">"):
            return Reply(400, "application/xml", PROBLEM)
        text = content.decode().replace('HSMPresent="true"', 'HSMPresent="false"')
        self.replies[f"GET {path}"] = Reply(200, "application/xml", text)
        return Reply(200, "text/plain", "")

    def close(self) -> None:
        self.hislip.close()
        for server in (self.https, self.http, self.mdns):
            server.shutdown()
            server.server_close()

    def _start_mdns(self, multicast: bool) -> UDPServer:
        fake = self

        class Handler(BaseRequestHandler):
            @override
            def handle(self) -> None:
                packet, sock = self.request
                if packet[2] & 0x80:
                    # Not a question, but the announcement of another device
                    if fake.new_names:
                        for service in fake.services.values():
                            service.name, service.hostname = fake.new_names
                    return
                name, type = packet[12:-4], struct.unpack("!2H", packet[-4:])[0]
                found = (service.answer(name, type) for service in fake.services.values())
                for data in dict.fromkeys(found):
                    if data is not None:
                        header = packet[:2] + struct.pack("!5H", 0x8400, 1, 1, 0, 0)
                        # The name of the record is a pointer to the one in the question
                        record = struct.pack("!3HIH", 0xC00C, type, 1, 10, len(data)) + data
                        sock.sendto(header + packet[12:] + record, self.client_address)

        class Server(UDPServer):
            # The computer may have a program for mDNS already
            allow_reuse_address = allow_reuse_port = multicast

        server = Server(mdns.MDNS_ADDRESS if multicast else ("127.0.0.1", 0), Handler)
        if multicast:
            membership = socket.inet_aton(mdns.MDNS_ADDRESS[0]) + socket.inet_aton("127.0.0.1")
            server.socket.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        threading.Thread(target=server.serve_forever, args=[0.01], daemon=True).start()
        return server

    def _start(self, *, encrypted: bool) -> ThreadingHTTPServer:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            @override
            def setup(self) -> None:
                if encrypted:
                    # In the thread of the connection, because a client may refuse the handshake
                    self.request = fake.context.wrap_socket(self.request, server_side=True)
                super().setup()

            @override
            def handle(self) -> None:
                self.protocol_version = fake.protocol
                super().handle()

            def _reply(self) -> None:
                missing = Reply(404, "text/plain", "Not found")
                reply = fake.replies.get(f"{self.command} {self.path}", missing)
                is_api = self.path.startswith("/lxi/api/")
                if is_api and not encrypted:
                    reply = fake.http_refusal
                elif (is_api or self.path == "/settings") and not self._is_logged_in():
                    reply = fake.refusal
                elif is_api:
                    content = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                    if fake.certificates and fake.certificates.is_for(self.path):
                        reply = Reply(*fake.certificates.answer(self.command, self.path, content))
                    elif self.command == "PUT":
                        reply = fake.write(self.path, content)
                body = reply.body.encode() if isinstance(reply.body, str) else reply.body
                body = body.replace(b"PORT", str(fake.https.server_port).encode())
                self.send_response(reply.status)
                if reply.status == 401:
                    self.send_header(
                        "WWW-Authenticate", f'Digest nonce="1", Basic realm="{fake.realm}"'
                    )
                self.send_header("Content-Type", reply.content_type)
                for header in reply.headers:
                    self.send_header(*header)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _is_logged_in(self) -> bool:
                if not fake.logins:
                    return True
                sent = self.headers.get("Authorization", "").removeprefix("Basic ")
                return sent in {
                    b64encode(":".join(login).encode()).decode() for login in fake.logins
                }

            do_GET = do_POST = do_PUT = do_DELETE = _reply

            @override
            def log_message(self, format: str, *args: object) -> None:
                pass

        class Server(ThreadingHTTPServer):
            @override
            def handle_error(self, request: object, client_address: object) -> None:
                pass

        server = Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, args=[0.01], daemon=True).start()
        return server


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeDevice]:
    # The fake device answers at once
    monkeypatch.setattr(mdns, "_WAIT", 0.05)
    monkeypatch.setattr(hislip_checks, "_SILENCE_SECONDS", 0.05)
    fake = FakeDevice()
    monkeypatch.setattr(mdns, "MDNS_ADDRESS", fake.mdns.server_address)
    yield fake
    fake.close()
