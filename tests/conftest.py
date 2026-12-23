import ssl
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import NamedTuple

import pytest
import trustme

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
<InstrumentAddressString>TCPIP::192.168.1.2::hislip0::INSTR</InstrumentAddressString>
<Hostname>example.local</Hostname>
<IPAddress>192.168.1.2</IPAddress>
</Interface>
<LXIVersion>1.6</LXIVersion>
<LXIExtendedFunctions><Function FunctionName="LXI HiSLIP" Version="1.4"/></LXIExtendedFunctions>
</LXIDevice>"""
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


class Reply(NamedTuple):
    status: int
    content_type: str
    body: str | bytes


class FakeDevice:
    """A web server on this computer that follows all rules, until a test changes an answer."""

    def __init__(self) -> None:
        self.replies = {
            "GET /lxi": Reply(200, "text/html; charset=utf-8", PAGE),
            "GET /lxi/identification": Reply(200, "text/xml", DOCUMENT),
            "GET /lxi/schemas/InstrumentIdentification/2.0": Reply(200, "text/xml", SCHEMA),
            "GET /InstrumentIdentification/2.0": Reply(200, "text/xml", SCHEMA),
            "POST /lxi/identification": Reply(405, "application/xml", PROBLEM),
        }
        self.protocol = "HTTP/1.1"
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        trustme.CA().issue_cert("example.local").configure_cert(self.context)
        self.https = self._start(encrypted=True)
        self.http = self._start(encrypted=False)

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

    def close(self) -> None:
        for server in (self.https, self.http):
            server.shutdown()
            server.server_close()

    def _start(self, *, encrypted: bool) -> ThreadingHTTPServer:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def setup(self) -> None:
                if encrypted:
                    # In the thread of the connection, because a client may refuse the handshake
                    self.request = fake.context.wrap_socket(self.request, server_side=True)
                super().setup()

            def handle(self) -> None:
                self.protocol_version = fake.protocol
                super().handle()

            def _reply(self) -> None:
                missing = Reply(404, "text/plain", "Not found")
                reply = fake.replies.get(f"{self.command} {self.path}", missing)
                body = reply.body.encode() if isinstance(reply.body, str) else reply.body
                body = body.replace(b"PORT", str(fake.https.server_port).encode())
                self.send_response(reply.status)
                self.send_header("Content-Type", reply.content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _reply

            def log_message(self, format: str, *args: object) -> None:
                pass

        class Server(ThreadingHTTPServer):
            def handle_error(self, request: object, client_address: object) -> None:
                pass

        server = Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, args=[0.01], daemon=True).start()
        return server


@pytest.fixture
def fake() -> Iterator[FakeDevice]:
    fake = FakeDevice()
    yield fake
    fake.close()
