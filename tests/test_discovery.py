import asyncio
from typing import Any

import pytest
from conftest import ENTRIES, FakeDevice

from lxi_validator.checks import Status
from lxi_validator.mdns import _find_records, _read_name


@pytest.mark.parametrize(
    ("service", "attribute", "value", "check"),
    [
        ("lxi", "type", "_other._tcp", "10.4.1"),
        ("lxi", "port", None, "10.3.1"),
        ("lxi", "hostname", b"example.com", "10.3.1"),
        ("lxi", "name", b"Another name", "10.4.2"),
        ("http", "type", "_other._tcp", "10.4.3"),
        ("lxi", "txt", ENTRIES[:-1], "10.4.3"),
        ("lxi", "txt", [*ENTRIES[:-1], b"FirmwareVersion=2.0"], "10.4.3"),
        ("http", "txt", None, "10.4.3.1"),
        ("http", "txt", [b"path"], "10.4.3.2"),
        ("http", "txt", [b"=/"], "10.4.3.2"),
        ("http", "txt", [b"p\xc3\xa4th.example.com=/"], "10.4.3.3"),
        ("http", "txt", [b"path=/", b"PATH=/"], "10.4.3.3"),
        ("http", "txt", [b"path=/", b"txtvers=1"], "10.4.3.6"),
        ("http", "txt", [b"LxiColour=blue"], "10.4.3.7"),
        ("http", "txt", [b"colour=blue"], "10.4.3.8"),
        ("hislip", "type", "_other._tcp", "20.7.1"),
        ("hislip", "txt", [], "20.7.4"),
        ("hislip", "port", 1, "20.7.6"),
    ],
)
def test_broken_rule(
    fake: FakeDevice, service: str, attribute: str, value: Any, check: str
) -> None:
    setattr(fake.services[service], attribute, value)
    assert asyncio.run(fake.check())[check].status is Status.FAILED


@pytest.mark.parametrize("address", [None, "192.168.1.3"])
def test_hostname_does_not_lead_to_the_device(fake: FakeDevice, address: str | None) -> None:
    for service in fake.services.values():
        service.address = address
    assert asyncio.run(fake.check())["10.3.1"].status is Status.FAILED


def test_recommendations(fake: FakeDevice) -> None:
    fake.services["http"].port = 81
    fake.services["http"].txt = [
        b"a.example.com=" + b"a" * 200,
        *[b"b.example.com=" + b"b" * 200] * 2,
    ]
    fake.replace(
        "GET /lxi/identification",
        "::INSTR",
        "::INSTR</InstrumentAddressString>"
        "<InstrumentAddressString>TCPIP::192.168.1.2::5025::SOCKET",
    )
    results = asyncio.run(fake.check())
    for check in ("10.4.3-port", "10.4.3.9", "10.4.3.10"):
        assert results[check].status is Status.WARNING


def test_vendor_key(fake: FakeDevice) -> None:
    fake.services["lxi"].txt = [*ENTRIES, b"Colour.example.com=blue"]
    assert asyncio.run(fake.check())["10.4.3.8"].status is Status.PASSED


def test_no_mdns(fake: FakeDevice) -> None:
    fake.services.clear()
    results = asyncio.run(fake.check())
    assert results["10.4.1"].status is Status.FAILED
    assert results["10.4.2"].status is Status.SKIPPED
    assert results["9.1.7"].status is Status.PASSED


def test_name_that_points_to_itself() -> None:
    with pytest.raises(ValueError, match="itself"):
        _read_name(b"\xc0\x00", 0)


def test_damaged_packet() -> None:
    header = b"\0\0\x84\0\0\0\0\1\0\0\0\0"
    for rest in (b"", b"\5ab", b"\xc0\x0c", b"\0\0\x01\0\x01\0\0\0\0\0\x04\x7f"):
        assert _find_records(header + rest, (), 1) == []  # type: ignore[arg-type]
