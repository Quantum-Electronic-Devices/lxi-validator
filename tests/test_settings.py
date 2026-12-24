import asyncio

import pytest
from conftest import SETTINGS, FakeDevice, Reply

from lxi_validator import settings
from lxi_validator.checks import Result, Status, run
from lxi_validator.device import Device

LOGIN_PAGE = '<!DOCTYPE html><title>Login</title><form><input type="password"></form>'
PATH = "GET /settings"


def _check(fake: FakeDevice, password: str = "secret") -> dict[str, Result]:
    device = Device(
        "127.0.0.1",
        https_port=fake.https.server_port,
        http_port=fake.http.server_port,
        timeout=5,
        password=password,
    )
    results = asyncio.run(run(settings.registry.checks, device))
    return {result.check.id: result for result in results}


def _statuses(fake: FakeDevice, password: str = "secret") -> list[Status]:
    results = _check(fake, password)
    return [results[id].status for id in ("9.8", "9.8.1", "9.5")]


def test_good_page(fake: FakeDevice) -> None:
    assert _statuses(fake) == [Status.PASSED] * 3


def test_wrong_password(fake: FakeDevice) -> None:
    assert _statuses(fake, "wrong") == [Status.PASSED, Status.PASSED, Status.FAILED]


@pytest.mark.parametrize("user", ["admin", ""])
def test_blank_password(fake: FakeDevice, user: str) -> None:
    fake.logins.add((user, ""))
    assert _check(fake)["9.8.1"].status is Status.FAILED


@pytest.mark.parametrize("label", ["Hostname", "DHCP", "Subnet Mask", "DNS Servers"])
def test_missing_setting(fake: FakeDevice, label: str) -> None:
    fake.replace(PATH, label, "Other")
    assert _check(fake)["9.5"].status is Status.FAILED


def test_page_without_a_password(fake: FakeDevice) -> None:
    fake.logins.clear()
    assert _statuses(fake) == [Status.BY_HAND, Status.BY_HAND, Status.PASSED]


def test_login_on_a_page(fake: FakeDevice) -> None:
    fake.logins.clear()
    fake.replies[PATH] = Reply(200, "text/html", LOGIN_PAGE)
    assert _statuses(fake) == [Status.PASSED, Status.BY_HAND, Status.BY_HAND]


def test_dead_link(fake: FakeDevice) -> None:
    fake.logins.clear()
    del fake.replies[PATH]
    assert _statuses(fake) == [Status.FAILED] * 3


def test_link_to_the_lan_settings_is_preferred(fake: FakeDevice) -> None:
    fake.replace("GET /lxi", '<a href="/settings">', '<a href="/other">Settings</a><a href="/lan">')
    fake.replies["GET /lan"] = Reply(200, "text/html", SETTINGS)
    assert _check(fake)["9.5"].status is Status.PASSED


@pytest.mark.parametrize("target", ["https://example.org/settings", "#settings"])
def test_no_link(fake: FakeDevice, target: str) -> None:
    fake.replace("GET /lxi", 'href="/settings"', f'href="{target}"')
    assert _statuses(fake) == [Status.SKIPPED] * 3


def test_password_is_not_sent_without_encryption(fake: FakeDevice) -> None:
    url = f"http://example.local:{fake.http.server_port}/settings"
    fake.replace("GET /lxi", 'href="/settings"', f'href="{url}"')
    result = _check(fake)["9.5"]
    assert result.status is Status.FAILED
    assert "without encryption" in result.message
