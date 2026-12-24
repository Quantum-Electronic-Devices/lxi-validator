import asyncio
import socket
import threading
from collections.abc import Iterator
from socketserver import BaseRequestHandler, ThreadingTCPServer
from typing import override

import pytest
from conftest import FakeDevice

from lxi_validator import sync
from lxi_validator.checks import Result, Status, run
from lxi_validator.device import Device

DOCUMENT = "GET /lxi/identification"
PAGE = "GET /lxi"
SETTINGS = "GET /settings"
CLOCK = "GET /clock"
EVENTS = "GET /events"
TRIGGERS = "GET /triggers"
FUNCTIONS = ("Clock Synchronization", "Event Messaging", "Wired Trigger Bus", "Timestamped Data")
CONNECTIONS = "3.3.1.1"


class _EventServer(ThreadingTCPServer):
    daemon_threads = True

    def __init__(self) -> None:
        self.limit = 8
        self.count = 0
        super().__init__(("127.0.0.1", 0), _EventHandler)


class _EventHandler(BaseRequestHandler):
    server: _EventServer
    request: socket.socket

    @override
    def handle(self) -> None:
        self.server.count += 1
        if self.server.count <= self.server.limit:
            self.request.recv(1)


@pytest.fixture
def events(monkeypatch: pytest.MonkeyPatch) -> Iterator[_EventServer]:
    with _EventServer() as server:
        monkeypatch.setattr(sync, "_EVENT_PORT", server.server_address[1])
        monkeypatch.setattr(sync, "_SETTLING_SECONDS", 0.1)
        threading.Thread(target=server.serve_forever, args=[0.01], daemon=True).start()
        yield server
        server.shutdown()


@pytest.fixture
def device(fake: FakeDevice, events: _EventServer) -> FakeDevice:
    """A device with all functions, and a separate page for each of them."""
    functions = "".join(
        f'<Function FunctionName="LXI {name}" Version="1.1"/>' for name in FUNCTIONS
    )
    fake.replace(DOCUMENT, "</LXIExtendedFunctions>", f"{functions}</LXIExtendedFunctions>")
    fake.replace(DOCUMENT, "<LXIVersion>", "<Domain>0</Domain><LXIVersion>")
    links = (
        '<p>Current PTP time: 12.5</p><a href="/clock">1588 Sync Configuration</a>'
        '<a href="/events">Event Sync Configuration</a>'
        '<a href="/triggers">Trigger Bus Sync Configuration</a>'
    )
    fake.replace(PAGE, "</body>", f"{links}</body>")
    clock = (
        "Current grandmaster clock, Parent clock, State, Current PTP time, Current grandmaster "
        "traceability to UTC, Current observed variance of parent clock, Current source of time, "
        "IEEE 1588 Domain, IEEE 1588 Version"
    )
    for path, text in ((CLOCK, clock), (EVENTS, "LXI Domain"), (TRIGGERS, "Wired OR Bias")):
        fake.replies[path] = fake.replies[SETTINGS]._replace(body=f"<p>{text}</p>")
    return fake


def _check(fake: FakeDevice) -> dict[str, Result]:
    target = Device(
        "127.0.0.1",
        https_port=fake.https.server_port,
        http_port=fake.http.server_port,
        timeout=5,
        password="secret",
    )
    results = asyncio.run(run(sync.registry.checks, target))
    return {result.check.id: result for result in results}


def _others(fake: FakeDevice) -> dict[str, Status]:
    """Return the checks that did not pass."""
    results = _check(fake)
    return {id: result.status for id, result in results.items() if result.status != Status.PASSED}


def test_good_device(device: FakeDevice) -> None:
    assert _others(device) == {}


def test_device_without_these_functions(fake: FakeDevice) -> None:
    assert {result.status for result in _check(fake).values()} == {Status.SKIPPED}


def test_one_page_for_all_functions(device: FakeDevice) -> None:
    pages = [device.replies.pop(path) for path in (CLOCK, EVENTS, TRIGGERS)]
    device.replies["GET /sync"] = pages[0]._replace(body="".join(str(page.body) for page in pages))
    for path in ("clock", "events", "triggers"):
        device.replace(PAGE, f"/{path}", "/sync")
    assert _others(device) == {}


@pytest.mark.parametrize(
    ("page", "text", "check"),
    [
        (PAGE, "PTP time", "3.2.13.1"),
        (CLOCK, "variance", "3.2.13.2"),
        (EVENTS, "LXI Domain", "4.5.1"),
        (TRIGGERS, "Wired OR Bias", "5.5.1"),
        (DOCUMENT, "<Domain>0</Domain>", "23.11.1.1-2"),
    ],
)
def test_missing_on_a_page(device: FakeDevice, page: str, text: str, check: str) -> None:
    device.replace(page, text, "")
    assert _others(device) == {check: Status.FAILED}


def test_no_link(device: FakeDevice) -> None:
    for path, name in (("clock", "1588"), ("events", "Event"), ("triggers", "Trigger Bus")):
        device.replace(PAGE, f'<a href="/{path}">{name} Sync Configuration</a>', "")
    assert _others(device) == {"9.4-sync": Status.FAILED} | dict.fromkeys(
        ["3.2.13.2", "4.5.1", "5.5.1"], Status.SKIPPED
    )


def test_timestamps_without_a_clock(device: FakeDevice) -> None:
    device.replace(DOCUMENT, "LXI Clock Synchronization", "LXI Event Log")
    assert _check(device)["1.4.4.2.6"].status is Status.FAILED


def test_too_few_event_connections(device: FakeDevice, events: _EventServer) -> None:
    events.limit = 7
    assert _others(device) == {CONNECTIONS: Status.FAILED}


def test_no_event_port(device: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.socket() as sock:
        # Nobody listens there, and nobody else can get this port
        sock.bind(("127.0.0.1", 0))
        monkeypatch.setattr(sync, "_EVENT_PORT", sock.getsockname()[1])
        assert _others(device) == {CONNECTIONS: Status.FAILED}
