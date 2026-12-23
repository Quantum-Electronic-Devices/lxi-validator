import asyncio

import pytest
from conftest import FakeDevice

from lxi_validator import hislip_checks
from lxi_validator.checks import Result, Status, run
from lxi_validator.device import Device


def _check(fake: FakeDevice) -> dict[str, Result]:
    # A short time to wait, because some faults are that nothing comes
    device = Device(
        "127.0.0.1",
        https_port=fake.https.server_port,
        http_port=fake.http.server_port,
        timeout=0.5,
    )
    results = asyncio.run(run(hislip_checks.registry.checks, device))
    return {result.check.id.removeprefix("20.6.1-"): result for result in results}


@pytest.mark.parametrize(
    ("fault", "checks"),
    [
        ("short identity", {"20.6.2", "old-clients", "size", "exclusive-lock", "shared-lock"}),
        ("old version", {"version"}),
        ("ignores version", {"old-clients"}),
        ("no size", {"size"}),
        ("no request", {"status"}),
        ("no answer bit", {"status"}),
        ("answer stays", {"status"}),
        ("keeps answer", {"clear"}),
        ("keeps old answers", {"synchronized"}),
        ("loses answers", {"overlapped"}),
        ("ignores locks", {"exclusive-lock", "shared-lock"}),
        ("locks stay", {"lock-end"}),
        ("no lock info", {"lock-info"}),
        ("ignores messages", {"unknown-messages"}),
        ("accepts any header", {"damaged-header"}),
    ],
)
def test_faults(fake: FakeDevice, fault: str, checks: set[str]) -> None:
    fake.hislip.faults.add(fault)
    failed = {id for id, result in _check(fake).items() if result.status is Status.FAILED}
    assert checks <= failed


def test_sub_address_and_port_come_from_the_document(fake: FakeDevice) -> None:
    fake.replace("GET /lxi/identification", "::hislip0,", "::hislip_left,")
    assert _check(fake)["20.6.2"].status is Status.PASSED
    assert fake.hislip.sub_addresses == {b"hislip_left"}


def test_device_with_one_mode(fake: FakeDevice) -> None:
    fake.hislip.faults.add("one mode")
    assert _check(fake)["overlapped"].status is Status.SKIPPED


def test_encryption_is_not_a_fault(fake: FakeDevice) -> None:
    fake.hislip.first_control_code = 0b010
    assert {result.status for result in _check(fake).values()} == {Status.SKIPPED}


def test_nothing_answers(fake: FakeDevice) -> None:
    fake.replace("GET /lxi/identification", str(fake.hislip.port), "1")
    assert {result.status for result in _check(fake).values()} == {Status.FAILED}
