import asyncio
import socket

import pytest

from lxi_validator import ping
from lxi_validator.checks import Status, run
from lxi_validator.device import Device

IPV4 = "8.2"
IPV6 = "21.5.1"


def _can_ping(family: socket.AddressFamily, host: str) -> bool:
    try:
        with socket.socket(family, socket.SOCK_DGRAM, ping._PROTOCOL[family]) as sock:
            sock.connect((host, 0))
    except OSError:
        return False
    return True


def _check(address: str) -> dict[str, Status]:
    results = asyncio.run(run(ping.registry.checks, Device(address, timeout=1)))
    return {result.check.id: result.status for result in results}


@pytest.fixture(autouse=True)
def _ipv6_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    async def find_hosts(device: Device) -> list[str]:
        return ["::1"]

    monkeypatch.setattr(ping, "find_hosts", find_hosts)
    monkeypatch.setattr(ping, "_WAIT", 0.1)


@pytest.mark.parametrize(
    ("answers", "status"),
    [
        ([True], Status.PASSED),
        ([False], Status.FAILED),
        ([None], Status.BY_HAND),
        # A link-local address can only be reached in one of the networks of this computer
        ([None, False, True], Status.PASSED),
        ([None, False], Status.FAILED),
    ],
)
def test_answers(
    monkeypatch: pytest.MonkeyPatch, answers: list[bool | None], status: Status
) -> None:
    async def find_hosts(device: Device) -> list[str]:
        return [f"fe80::2%{index}" for index in range(len(answers))]

    async def answer(host: str, family: socket.AddressFamily) -> bool | None:
        return answers[int(host.partition("%")[2] or 0)]

    monkeypatch.setattr(ping, "find_hosts", find_hosts)
    monkeypatch.setattr(ping, "_is_answering", answer)
    assert _check("127.0.0.1")[IPV6] is status


@pytest.mark.parametrize(
    ("family", "host", "check"),
    [(socket.AF_INET, "127.0.0.1", IPV4), (socket.AF_INET6, "::1", IPV6)],
)
def test_real_ping(family: socket.AddressFamily, host: str, check: str) -> None:
    expected = Status.PASSED if _can_ping(family, host) else Status.BY_HAND
    assert _check("127.0.0.1")[check] is expected


@pytest.mark.skipif(
    not _can_ping(socket.AF_INET, "127.0.0.1"), reason="This computer allows no ping"
)
def test_no_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    # Nothing sends such an answer
    monkeypatch.setitem(ping._REPLY, socket.AF_INET, 255)
    assert _check("127.0.0.1")[IPV4] is Status.FAILED
