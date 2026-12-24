import asyncio
import threading
from collections.abc import Iterator
from socketserver import StreamRequestHandler, TCPServer

import pytest
from conftest import FakeDevice, FakeService
from test_main import _arguments

from lxi_validator.__main__ import main
from lxi_validator.checks import Status

DOCUMENT = "GET /lxi/identification"


@pytest.fixture
def raw_port() -> Iterator[TCPServer]:
    """A raw SCPI port. The attribute answer is what it says."""

    class Handler(StreamRequestHandler):
        def handle(self) -> None:
            if self.rfile.readline() == b"*IDN?\n":
                self.wfile.write(server.answer)  # type: ignore[attr-defined]

    server = TCPServer(("127.0.0.1", 0), Handler)
    server.answer = b"Example Maker,Model 1,42,1.0\n"  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, args=[0.01], daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def test_missing_features_are_no_fault(fake: FakeDevice) -> None:
    fake.replace(DOCUMENT, 'FunctionName="LXI HiSLIP"', 'FunctionName="LXI Event Log"')
    fake.replace("GET /lxi", "LXI HiSLIP", "LXI Event Log")
    fake.replace(DOCUMENT, "::hislip0,", "::inst0,")
    del fake.services["hislip"]
    results = asyncio.run(fake.check())
    assert Status.FAILED not in {result.status for result in results.values()}
    assert results["20.6.2"].status is Status.SKIPPED
    assert results["10.4.3.10-idn"].status is Status.SKIPPED
    assert results["10.2.5-other"].status is Status.BY_HAND


@pytest.mark.parametrize("is_announced", [True, False])
def test_every_claim_counts(fake: FakeDevice, is_announced: bool) -> None:
    """HiSLIP must work if the device only announces it, or only has an address of it."""
    fake.replace(DOCUMENT, 'FunctionName="LXI HiSLIP"', 'FunctionName="LXI Event Log"')
    if is_announced:
        fake.replace(DOCUMENT, "::hislip0,", "::inst0,")
    else:
        del fake.services["hislip"]
    assert asyncio.run(fake.check())["20.6.2"].status is Status.PASSED
    fake.hislip.close()
    assert asyncio.run(fake.check())["20.6.2"].status is Status.FAILED


@pytest.mark.parametrize("is_announced", [True, False])
def test_raw_port(fake: FakeDevice, raw_port: TCPServer, is_announced: bool) -> None:
    port = raw_port.server_address[1]
    if is_announced:
        fake.services["raw"] = FakeService("_scpi-raw._tcp", port)
    else:
        fake.replace(
            DOCUMENT,
            "::INSTR",
            "::INSTR</InstrumentAddressString>"
            f"<InstrumentAddressString>TCPIP::example.local::{port}::SOCKET",
        )
    assert asyncio.run(fake.check())["10.4.3.10-idn"].status is Status.PASSED
    raw_port.answer = b"Hello\n"  # type: ignore[attr-defined]
    assert asyncio.run(fake.check())["10.4.3.10-idn"].status is Status.FAILED
    raw_port.server_close()
    assert asyncio.run(fake.check())["10.4.3.10-idn"].status is Status.FAILED


def test_required_features(
    fake: FakeDevice, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*_arguments(fake), "--require", "hislip, hislip-encryption"]) == 0
    monkeypatch.setenv("LXI_VALIDATOR_REQUIRE", "scpi-raw")
    assert main(_arguments(fake)) == 1
    assert "failed       10.4.3.10-idn" in capsys.readouterr().out
    # The option replaces the variable
    assert main([*_arguments(fake), "--require", ""]) == 0
    with pytest.raises(SystemExit):
        main([*_arguments(fake), "--require", "hislop"])
    assert "hislop" in capsys.readouterr().err
