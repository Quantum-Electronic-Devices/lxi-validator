import asyncio
from collections.abc import Iterator

import pytest
from conftest import FakeDevice

from lxi_validator import mdns, name_conflicts
from lxi_validator.checks import Status, run
from lxi_validator.device import Device
from lxi_validator.mdns import RecordType, Service

NAME = b"On the left table"


@pytest.fixture
def neighbour(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeDevice]:
    """A device that notices what others announce."""
    monkeypatch.setattr(mdns, "_WAIT", 0.05)
    monkeypatch.setattr(name_conflicts, "_POLL_SECONDS", 0.05)
    # Not the real port, so that nothing else in the network takes part
    monkeypatch.setattr(mdns, "MDNS_ADDRESS", (mdns.MDNS_ADDRESS[0], 15353))
    fake = FakeDevice(multicast=True)
    yield fake
    fake.close()


def _check(seconds: float | None = 0.5) -> dict[str, Status]:
    device = Device("127.0.0.1", conflict_seconds=seconds)
    results = asyncio.run(run(name_conflicts.registry.checks, device))
    return {result.check.id: result.status for result in results}


@pytest.mark.parametrize(
    ("names", "service_status", "host_status"),
    [
        ((NAME + b" (2)", b"example-2.local"), Status.PASSED, Status.PASSED),
        ((NAME + b"3", b"Example3.local"), Status.PASSED, Status.PASSED),
        (None, Status.FAILED, Status.FAILED),
        ((NAME + b" (2)", b"example.local"), Status.PASSED, Status.FAILED),
        ((NAME, b"example-2.local"), Status.FAILED, Status.PASSED),
        ((b"Other", b"other.local"), Status.FAILED, Status.FAILED),
    ],
)
def test_new_names(
    neighbour: FakeDevice,
    names: tuple[bytes, bytes] | None,
    service_status: Status,
    host_status: Status,
) -> None:
    neighbour.new_names = names
    assert _check() == {"10.3.1.1": host_status, "10.4.2.3": service_status}


@pytest.mark.parametrize(
    ("before", "after"),
    [("example-2.local.", "example-3.local."), ("a" * 63 + ".local.", "a" * 61 + "-2.local.")],
)
def test_number_after_a_number_or_a_long_name(before: str, after: str) -> None:
    name_conflicts._expect_number(before, after)


def test_only_on_request(neighbour: FakeDevice) -> None:
    neighbour.new_names = (b"Other", b"other.local")
    assert set(_check(None).values()) == {Status.SKIPPED}
    assert neighbour.services["lxi"].name == NAME


def test_device_without_mdns(neighbour: FakeDevice) -> None:
    neighbour.services.clear()
    assert set(_check().values()) == {Status.SKIPPED}


def test_occupant_answers_questions(neighbour: FakeDevice) -> None:
    """A device asks for a name before it uses it, for example after a restart."""
    service = Service("_lxi._tcp", NAME.decode(), "example.local.", 80, frozenset(), ())
    occupant = mdns._Occupant([service])
    name = (b"EXAMPLE", b"local")
    question = bytes(5) + b"\1" + bytes(6) + mdns._write_name(name) + b"\0\xff\0\1"
    assert mdns._find_questions(question) == [(name, 255)]
    assert mdns._find_questions(question[:-3]) == []
    packet = occupant.announce(120)
    assert mdns._find_questions(packet) == []
    ((_, offset, length),) = mdns._find_records(packet, name, RecordType.A)
    assert packet[offset : offset + length] == bytes([192, 0, 2, 1])
