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
        ("refuses encryption", {"encryption", "encryption-end", "login"}),
        ("keeps encryption", {"encryption-end"}),
        ("wrong login error", {"login"}),
        ("any login", {"login"}),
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


def test_device_without_encryption(fake: FakeDevice) -> None:
    fake.hislip.faults.add("no encryption")
    results = _check(fake)
    for id in ("encryption", "encryption-end", "login"):
        assert results[id].status is Status.SKIPPED


def test_device_that_requires_encryption(fake: FakeDevice) -> None:
    fake.hislip.first_control_code = 0b010
    others = {
        id: result.status
        for id, result in _check(fake).items()
        if result.status is not Status.PASSED
    }
    assert others == {
        "old-clients": Status.SKIPPED,
        "encryption-end": Status.SKIPPED,
        "22.13.4": Status.SKIPPED,
    }


def test_required_encryption_can_be_left_out(fake: FakeDevice) -> None:
    fake.hislip.first_control_code = 0b010
    fake.hislip.faults.add("encryption is optional")
    assert _check(fake)["encryption-required"].status is Status.FAILED


def test_device_that_requires_a_password(fake: FakeDevice) -> None:
    fake.hislip.first_control_code = 0b010
    fake.hislip.mechanisms = "PLAIN"
    results = _check(fake)
    assert results["20.6.2"].status is Status.SKIPPED
    assert results["login"].status is Status.PASSED


@pytest.mark.parametrize(
    ("mechanisms", "status"),
    [("ANONYMOUS PLAIN SCRAM-SHA-256", Status.PASSED), ("ANONYMOUS PLAIN", Status.FAILED)],
)
def test_mechanisms(fake: FakeDevice, mechanisms: str, status: Status) -> None:
    function = '<Function FunctionName="LXI Security" Version="1.1"/></LXIExtendedFunctions>'
    fake.replace("GET /lxi/identification", "</LXIExtendedFunctions>", function)
    fake.hislip.mechanisms = mechanisms
    assert _check(fake)["22.13.4"].status is status


def test_nothing_answers(fake: FakeDevice) -> None:
    fake.replace("GET /lxi/identification", str(fake.hislip.port), "1")
    results = _check(fake)
    assert results.pop("22.13.4").status is Status.SKIPPED
    assert {result.status for result in results.values()} == {Status.FAILED}
