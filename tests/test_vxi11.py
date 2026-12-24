import asyncio
import struct
import threading
import time
from collections.abc import Iterator
from socketserver import BaseRequestHandler, StreamRequestHandler, TCPServer, UDPServer
from typing import override

import pytest
from conftest import ENTRIES, FakeDevice, FakeService

from lxi_validator import rpc, vxi11
from lxi_validator.checks import Status, run
from lxi_validator.device import Device
from lxi_validator.identification import find_vxi_11_names

DOCUMENT = "GET /lxi/identification"
DISCOVERY = "10.1-vxi11"
IDENTITY = "10.1.2-vxi11"


def _text(data: bytes) -> bytes:
    return struct.pack("!I", len(data)) + data + bytes(-len(data) % 4)


class FakeVxi11:
    """The parts of VXI-11 that an LXI device needs, with the faults that a test turns on."""

    def __init__(self) -> None:
        self.answer = b"Example Maker,Model 1,42,1.0\n"
        self.delay = 0.0
        self.port_mapper_procedures = {3, 5}
        self.error = 0
        self.names: list[bytes] = []
        self.is_endless = False
        self.udp = UDPServer(("127.0.0.1", 0), self._make_port_mapper())
        self.tcp = TCPServer(("127.0.0.1", 0), self._make_core())
        for server in (self.udp, self.tcp):
            threading.Thread(target=server.serve_forever, args=[0.01], daemon=True).start()

    def close(self) -> None:
        for server in (self.udp, self.tcp):
            server.shutdown()
            server.server_close()

    def _make_port_mapper(self) -> type[BaseRequestHandler]:
        fake = self

        class Handler(BaseRequestHandler):
            @override
            def handle(self) -> None:
                call, sock = self.request
                kind, version, program, _, procedure = struct.unpack_from("!5I", call, 4)
                assert (kind, version, program) == (0, 2, 100000)
                assert struct.unpack_from("!2I", call, 40) == (0x0607AF, 1)
                if procedure not in fake.port_mapper_procedures:
                    return
                time.sleep(fake.delay)
                result = struct.pack("!I", fake.tcp.server_address[1])
                if procedure == 5:
                    result += _text(b"")
                sock.sendto(
                    call[:4] + struct.pack("!5I", 1, 0, 0, 0, 0) + result, self.client_address
                )

        return Handler

    def _make_core(self) -> type[BaseRequestHandler]:
        fake = self

        class Handler(StreamRequestHandler):
            @override
            def handle(self) -> None:
                position = 0
                while header := self.rfile.read(4):
                    call = self.rfile.read(int.from_bytes(header) & 0x7FFFFFFF)
                    procedure, arguments = int.from_bytes(call[20:24]), call[40:]
                    result = b""
                    if procedure == 10:
                        fake.names.append(arguments[16:].rstrip(b"\0"))
                        result = struct.pack("!3I", 7, 0, 1024)
                    elif procedure == 11:
                        assert arguments[20:].rstrip(b"\0") == b"*IDN?\n"
                        result = struct.pack("!I", 6)
                    elif procedure == 12:
                        # In parts, to see whether the client reads on
                        part = fake.answer[position : position + 10]
                        position += 10
                        is_end = position >= len(fake.answer) and not fake.is_endless
                        result = struct.pack("!I", 4 if is_end else 0) + _text(part)
                    answer = call[:4] + struct.pack("!6I", 1, 0, 0, 0, 0, fake.error) + result
                    # In two fragments
                    self.wfile.write(struct.pack("!I", 8) + answer[:8])
                    self.wfile.write(struct.pack("!I", 1 << 31 | len(answer) - 8) + answer[8:])

        return Handler


@pytest.fixture
def instrument(fake: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeVxi11]:
    """The VXI-11 server of a device that declares it."""
    fake.replace(
        DOCUMENT,
        "</LXIExtendedFunctions>",
        '<Function FunctionName="LXI VXI-11 Discovery and Identification" Version="1.1"/>'
        "</LXIExtendedFunctions>",
    )
    fake.replace(
        "GET /lxi", ">LXI HiSLIP<", ">LXI HiSLIP, LXI VXI-11 Discovery and Identification<"
    )
    instrument = FakeVxi11()
    fake.services["vxi-11"] = FakeService(
        "_vxi-11._tcp", instrument.tcp.server_address[1], *ENTRIES
    )
    monkeypatch.setattr(rpc, "PORT_MAPPER_PORT", instrument.udp.server_address[1])
    monkeypatch.setattr(rpc, "_BROADCAST", "127.0.0.1")
    yield instrument
    instrument.close()


def _check(fake: FakeDevice, max_seconds: float = 2) -> dict[str, Status]:
    device = Device("127.0.0.1", https_port=fake.https.server_port, timeout=max_seconds)
    results = asyncio.run(run(vxi11.registry.checks, device))
    return {result.check.id: result.status for result in results}


def test_good_device(fake: FakeDevice, instrument: FakeVxi11) -> None:
    results = asyncio.run(fake.check())
    assert Status.FAILED not in {result.status for result in results.values()}
    vxi_11 = {id: result.status for id, result in results.items() if "vxi11" in id}
    assert set(vxi_11.values()) == {Status.PASSED}
    assert len(vxi_11) == 4
    assert instrument.names == [b"inst0"]


def test_name_in_the_address(fake: FakeDevice, instrument: FakeVxi11) -> None:
    fake.replace(
        DOCUMENT,
        "::INSTR",
        "::INSTR</InstrumentAddressString>"
        "<InstrumentAddressString>TCPIP::example.local::inst3::INSTR",
    )
    assert _check(fake)[IDENTITY] is Status.PASSED
    assert instrument.names == [b"inst3"]


def test_not_announced(fake: FakeDevice, instrument: FakeVxi11) -> None:
    del fake.services["vxi-11"]
    assert asyncio.run(fake.check())["10.1.5.1-vxi11"].status is Status.WARNING


def test_port_mapper_that_only_forwards_calls(fake: FakeDevice, instrument: FakeVxi11) -> None:
    instrument.port_mapper_procedures = {5}
    assert _check(fake, 0.2) == {DISCOVERY: Status.PASSED, IDENTITY: Status.FAILED}


def test_no_port_mapper(fake: FakeDevice, instrument: FakeVxi11) -> None:
    instrument.port_mapper_procedures = set()
    assert _check(fake, 0.2) == {DISCOVERY: Status.FAILED, IDENTITY: Status.FAILED}


def test_slow_discovery(fake: FakeDevice, instrument: FakeVxi11) -> None:
    instrument.delay = 1.1
    assert _check(fake) == {DISCOVERY: Status.FAILED, IDENTITY: Status.PASSED}


def test_wrong_identity(fake: FakeDevice, instrument: FakeVxi11) -> None:
    instrument.answer = b"Hello\n"
    assert _check(fake) == {DISCOVERY: Status.PASSED, IDENTITY: Status.FAILED}


def test_error(fake: FakeDevice, instrument: FakeVxi11) -> None:
    instrument.error = 3
    assert _check(fake)[IDENTITY] is Status.FAILED


def test_endless_answer(fake: FakeDevice, instrument: FakeVxi11) -> None:
    instrument.is_endless = True
    assert _check(fake)[IDENTITY] is Status.FAILED


@pytest.mark.parametrize(
    ("text", "names"),
    [
        ("TCPIP::192.168.1.2::INSTR", []),
        ("TCPIP::192.168.1.2::inst0::INSTR", ["inst0"]),
        ("TCPIP::example.local::hislip0::INSTR", []),
        ("TCPIP::example.local::inst0,4880::INSTR", []),
    ],
)
def test_addresses(text: str, names: list[str]) -> None:
    assert find_vxi_11_names(text) == names
