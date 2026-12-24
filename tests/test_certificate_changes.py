import asyncio

import pytest
from conftest import FakeDevice
from fake_certificates import FakeCertificates

from lxi_validator import certificate_changes
from lxi_validator.checks import Result, Status, run
from lxi_validator.device import Device


@pytest.fixture
def store(fake: FakeDevice) -> FakeCertificates:
    fake.replace("GET /lxi/identification", "LXI HiSLIP", "LXI Security")
    fake.certificates = FakeCertificates()
    return fake.certificates


def _check(
    fake: FakeDevice, password: str = "secret", *, allow_changes: bool = True
) -> dict[str, Result]:
    device = Device(
        "127.0.0.1",
        https_port=fake.https.server_port,
        http_port=fake.http.server_port,
        timeout=5,
        password=password,
        allow_changes=allow_changes,
    )
    results = asyncio.run(run(certificate_changes.registry.checks, device))
    return {result.check.id: result for result in results}


def _failed(fake: FakeDevice) -> set[str]:
    results = _check(fake)
    assert {result.status for result in results.values()} <= {Status.PASSED, Status.FAILED}
    # A broken check would also count as failed
    assert not any("broke" in result.message for result in results.values())
    return {id for id, result in results.items() if result.status is Status.FAILED}


def test_good_device(fake: FakeDevice, store: FakeCertificates) -> None:
    before = dict(store.items)
    assert _failed(fake) == set()
    # Everything that was added is gone again
    assert store.items == before
    assert store.disabled == set()


@pytest.mark.parametrize(("password", "is_allowed"), [("secret", False), ("", True)])
def test_changes_nothing_without_permission(
    fake: FakeDevice, store: FakeCertificates, password: str, is_allowed: bool
) -> None:
    results = _check(fake, password, allow_changes=is_allowed)
    assert {result.status for result in results.values()} == {Status.SKIPPED}
    assert store._count == 0


def test_device_without_security(fake: FakeDevice) -> None:
    assert {result.status for result in _check(fake).values()} == {Status.SKIPPED}


@pytest.mark.parametrize(
    ("fault", "checks"),
    [
        ("wrong name", {"23.10.16", "23.10.17"}),
        ("no DNS name", {"23.10.16", "23.10.17"}),
        ("no encoding", {"23.10.16", "23.10.16.1", "23.10.13"}),
        ("forgets requests", {"23.10.16.1", "23.10.13"}),
        ("keeps requests", {"23.10.13"}),
        ("accepts everything", {"23.10.17-malformed", "23.10.13", "23.10.13-foreign"}),
        ("ignores enabled", {"23.10.18"}),
        ("keeps deleted", {"23.10.15"}),
    ],
)
def test_broken_rule(
    fake: FakeDevice, store: FakeCertificates, fault: str, checks: set[str]
) -> None:
    store.faults.add(fault)
    assert _failed(fake) == checks


def test_certificate_that_can_not_be_deleted(fake: FakeDevice, store: FakeCertificates) -> None:
    store.faults.add("can't delete")
    result = _check(fake)["23.10.17"]
    assert result.status is Status.FAILED
    assert "do it by hand" in result.message
