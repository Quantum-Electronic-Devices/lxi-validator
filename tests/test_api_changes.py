import asyncio
from collections.abc import Iterator

import pytest
from conftest import FakeDevice, Reply

from lxi_validator import api_changes
from lxi_validator.checks import Result, Status, run
from lxi_validator.device import Device

COMMON = "/lxi/api/common-configuration"
DEVICE = "/lxi/api/device-specific-configuration"
XML = "application/xml"


@pytest.fixture(autouse=True)
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_changes, "_POLL_SECONDS", 0.01)


@pytest.fixture
def written(fake: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """The addresses of everything that is written."""
    paths = []
    write = fake.write

    def record(path: str, content: bytes) -> Reply:
        paths.append(path)
        return write(path, content)

    monkeypatch.setattr(fake, "write", record)
    yield paths


def _check(
    fake: FakeDevice, password: str = "secret", *, allow_changes: bool = True, timeout: float = 5
) -> dict[str, Result]:
    device = Device(
        "127.0.0.1",
        https_port=fake.https.server_port,
        http_port=fake.http.server_port,
        timeout=timeout,
        password=password,
        allow_changes=allow_changes,
    )
    results = asyncio.run(run(api_changes.registry.checks, device))
    return {result.check.id: result for result in results}


def _others(fake: FakeDevice, timeout: float = 5) -> dict[str, Status]:
    """Return the checks that did not pass."""
    results = _check(fake, timeout=timeout)
    return {id: result.status for id, result in results.items() if result.status != Status.PASSED}


def _pending(url: str, *, needs_user: bool = False) -> Reply:
    return Reply(
        202,
        XML,
        '<LXIPendingDetails xmlns="http://lxistandard.org/schemas/LXIPendingDetails/1.0">'
        f"<URL>{url}</URL><UserActionRequired>{str(needs_user).lower()}</UserActionRequired>"
        "</LXIPendingDetails>",
    )


def test_good_device(fake: FakeDevice, written: list[str]) -> None:
    before = dict(fake.replies)
    assert _others(fake) == {}
    assert set(written) == {COMMON, DEVICE}
    # The users are still there, and nothing else has changed either
    text = str(fake.replies[f"GET {COMMON}"].body)
    assert "ClientCredential" in text
    assert fake.replies.keys() == before.keys()


@pytest.mark.parametrize(("password", "is_allowed"), [("secret", False), ("", True)])
def test_writes_nothing_without_permission(
    fake: FakeDevice, written: list[str], password: str, is_allowed: bool
) -> None:
    results = _check(fake, password, allow_changes=is_allowed)
    assert {result.status for result in results.values()} == {Status.SKIPPED}
    assert written == []


def test_does_not_send_back_a_broken_document(fake: FakeDevice, written: list[str]) -> None:
    fake.replace(f"GET {COMMON}", ' HSMPresent="false"', "")
    assert _others(fake)["23.10.9"] is Status.FAILED
    assert COMMON not in written


def test_refused_changes(fake: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fake, "write", lambda path, content: Reply(405, XML, ""))
    failed = {"23.10.9", "23.10.9.1", "23.10.11", "23.10.4.3-api"}
    assert _others(fake) == dict.fromkeys(failed, Status.FAILED)


def test_lost_settings(fake: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    write = fake.write
    monkeypatch.setattr(
        fake, "write", lambda path, content: write(path, content.replace(b"<IPv4/>", b""))
    )
    assert _others(fake) == {"23.10.9": Status.FAILED}


def test_read_only_attribute_changes(fake: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    write = fake.write

    def store(path: str, content: bytes) -> Reply:
        reply = write(path, content)
        if reply.status == 200:
            fake.replies[f"GET {path}"] = Reply(200, XML, content)
        return reply

    monkeypatch.setattr(fake, "write", store)
    assert _others(fake) == {"23.10.9.1": Status.FAILED}


def test_public_path(fake: FakeDevice) -> None:
    fake.replies["PUT /lxi/common-configuration"] = Reply(200, "text/plain", "")
    assert _others(fake) == {"23.10.9-path": Status.FAILED}


def test_pending_change(fake: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    write = fake.write

    def start(path: str, content: bytes) -> Reply:
        reply = write(path, content)
        # The name is one that only the device knows
        return reply if reply.status == 400 else _pending("https://example.local/pending?id=1")

    monkeypatch.setattr(fake, "write", start)
    fake.replies["GET /pending?id=1"] = _pending("/done")
    fake.replies["GET /done"] = Reply(200, "text/plain", "")
    assert _others(fake) == {}

    changes = {"23.10.9", "23.10.9.1", "23.10.11"}
    fake.replies["GET /pending?id=1"] = _pending("/done", needs_user=True)
    assert _others(fake) == dict.fromkeys(changes, Status.BY_HAND)
    fake.replies["GET /pending?id=1"] = _pending("/pending?id=1")
    assert _others(fake, timeout=1) == dict.fromkeys(changes, Status.BY_HAND)
    fake.replies["GET /pending?id=1"] = Reply(202, "text/plain", "Wait")
    assert _others(fake) == dict.fromkeys(changes, Status.FAILED)
