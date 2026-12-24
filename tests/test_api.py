import asyncio

import pytest
from conftest import PROBLEM, FakeDevice, Reply

from lxi_validator import api
from lxi_validator.checks import Feature, Result, Status, run
from lxi_validator.device import Device

COMMON = "GET /lxi/common-configuration"
DEVICE = "GET /lxi/device-specific-configuration"
PROTECTED = "GET /lxi/api/common-configuration"
API = [
    request.replace("/lxi/", f"/lxi/{part}")
    for part in ("", "api/")
    for request in (COMMON, DEVICE)
]
DOCUMENT = "GET /lxi/identification"


def _check(fake: FakeDevice, password: str = "secret", *required: Feature) -> dict[str, Result]:
    device = Device(
        "127.0.0.1",
        https_port=fake.https.server_port,
        http_port=fake.http.server_port,
        timeout=5,
        password=password,
    )
    results = asyncio.run(run(api.registry.checks, device, (), required))
    return {result.check.id: result for result in results}


def _failed(fake: FakeDevice) -> set[str]:
    return {id for id, result in _check(fake).items() if result.status is Status.FAILED}


def test_good_device(fake: FakeDevice) -> None:
    assert {result.status for result in _check(fake).values()} == {Status.PASSED}


def test_device_without_the_api(fake: FakeDevice) -> None:
    for request in API:
        del fake.replies[request]
    fake.logins.clear()
    assert {result.status for result in _check(fake).values()} == {Status.SKIPPED}
    results = _check(fake, "secret", Feature.LXI_API)
    assert {result.status for result in results.values()} == {Status.FAILED}
    # LXI Security needs the API
    fake.replace(DOCUMENT, 'FunctionName="LXI HiSLIP"', 'FunctionName="LXI Security"')
    assert "23.10.8" in _failed(fake)


def test_api_with_only_the_protected_part(fake: FakeDevice) -> None:
    for request in (COMMON, DEVICE):
        del fake.replies[request]
    assert _failed(fake) == {"23.10.8", "23.10.10"}


@pytest.mark.parametrize(
    ("request_", "old", "new", "check"),
    [
        (COMMON, ' HSMPresent="false"', "", "23.10.8"),
        (COMMON, "LXICommonConfiguration/1.0", "Other/1.0", "23.10.8"),
        (DEVICE, "IPv4Device", "Other", "23.10.10"),
        (
            COMMON,
            "<!-- Users -->",
            '<ClientAuthentication><ClientCredential user="a"/></ClientAuthentication>',
            "23.10.8.1",
        ),
        (COMMON, "<HTTPS/>", "", "23.12.2.2"),
        (COMMON, "<IPv4/>", "", "23.12.2.2"),
        (DEVICE, ' name="LXI"', "", "23.13.1.1-1"),
        (DEVICE, ' name="LXI"', ' name="LAN"', "23.13.1.1-1"),
        (PROTECTED, 'user="admin"', 'user="admin" password="x"', "23.10.8-login"),
        ("GET /lxi/schemas/LXICommonConfiguration/1.0", "Common", "Other", "23.10.6.3-api"),
    ],
)
def test_broken_document(fake: FakeDevice, request_: str, old: str, new: str, check: str) -> None:
    fake.replace(request_, old, new)
    assert check in _failed(fake)


def test_wrong_content_type(fake: FakeDevice) -> None:
    fake.replies[COMMON] = fake.replies[COMMON]._replace(content_type="text/html")
    assert "23.10.8" in _failed(fake)


def test_open_api(fake: FakeDevice) -> None:
    fake.logins.clear()
    assert _failed(fake) == {"23.10.1.3", "23.10.1.2"}


@pytest.mark.parametrize("status", [200, 401])
def test_api_without_encryption(fake: FakeDevice, status: int) -> None:
    fake.http_refusal = Reply(status, "application/xml", PROBLEM)
    assert _failed(fake) == {"23.10.1-encryption"}


def test_wrong_realm(fake: FakeDevice) -> None:
    fake.realm = "Settings"
    assert _failed(fake) == {"23.10.1.2"}


def test_refusal_without_details(fake: FakeDevice) -> None:
    fake.refusal = Reply(401, "text/plain", "No")
    assert _failed(fake) == {"23.10.4.4-api"}


def test_login(fake: FakeDevice) -> None:
    assert _check(fake, "")["23.10.8-login"].status is Status.SKIPPED
    assert _check(fake, "wrong")["23.10.8-login"].status is Status.BY_HAND
