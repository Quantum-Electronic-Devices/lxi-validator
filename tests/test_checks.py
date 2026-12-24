import asyncio
import socket
import ssl
import warnings

import pytest
from conftest import FakeDevice, Reply

from lxi_validator import api_changes, certificate_changes, ipv6, ping, sync
from lxi_validator.checks import Status
from lxi_validator.security import registry as security_checks

PAGE = "GET /lxi"
DOCUMENT = "GET /lxi/identification"
SCHEMA = "GET /lxi/schemas/InstrumentIdentification/2.0"
OLD_SCHEMA = "GET /InstrumentIdentification/2.0"
POST = "POST /lxi/identification"


def test_good_device(fake: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    async def is_answering(host: str, family: socket.AddressFamily) -> bool:
        return True

    # Not every computer lets the tests send a ping
    monkeypatch.setattr(ping, "_is_answering", is_answering)
    results = asyncio.run(fake.check())
    others = {id: result.status for id, result in results.items() if result.status != Status.PASSED}
    assert others == {
        # The device does not declare LXI Security
        **{check.id: Status.SKIPPED for check in security_checks.checks},
        "9.1.3": Status.WARNING,  # The fake device has no HTTP/2
        "10.4.3.10": Status.SKIPPED,  # It has no raw SCPI port
        "10.4.3.10-idn": Status.SKIPPED,
        "10.1.5.1-vxi11": Status.SKIPPED,  # It has no VXI-11
        "10.1.5.1-vxi11-identity": Status.SKIPPED,
        "10.1-vxi11": Status.SKIPPED,
        "10.1.2-vxi11": Status.SKIPPED,
        "9.1.4": Status.SKIPPED,  # It does not use port 443
        "20.6.1-encryption-required": Status.SKIPPED,  # HiSLIP works without encryption too
        "9.5": Status.SKIPPED,  # The validator does not know the password
        "23.10.8-login": Status.SKIPPED,
        "22.13.4": Status.SKIPPED,  # It does not declare LXI Security
        "10.3.1.1": Status.SKIPPED,  # The device keeps its names unless the user wants this
        "10.4.2.3": Status.SKIPPED,
        # The validator does not write unless the user wants this
        **{check.id: Status.SKIPPED for check in api_changes.registry.checks},
        **{check.id: Status.SKIPPED for check in certificate_changes.registry.checks},
        "9.3": Status.BY_HAND,
        "9.9": Status.BY_HAND,
        # The device does not declare LXI IPv6
        **{check.id: Status.SKIPPED for check in ipv6.registry.checks},
        "21.5.1": Status.SKIPPED,
        # It declares no function that synchronizes devices
        **{check.id: Status.SKIPPED for check in sync.registry.checks},
    }


@pytest.mark.parametrize(
    ("request_", "old", "new", "check"),
    [
        (DOCUMENT, "<Model>Model 1</Model>", "", "23.10.7"),
        (DOCUMENT, "https://example.local:PORT", "", "23.10.7.2"),
        (DOCUMENT, "https://example.local:PORT", "https://lxistandard.org", "23.10.7.2"),
        (DOCUMENT, 'InterfaceType="LXI"', 'InterfaceType="Other"', "23.11.1.1-1"),
        (DOCUMENT, "<LXIVersion>1.6</LXIVersion>", "", "23.11.1.1-3"),
        (DOCUMENT, "LXI HiSLIP", "HiSLIP", "10.2.5"),
        (DOCUMENT, 'Version="1.4"', 'Version=""', "10.2.5"),
        (DOCUMENT, "LXI HiSLIP", "LXI API", "23.7"),
        (DOCUMENT, "::hislip0,", "::inst0,", "20.9.1"),
        (DOCUMENT, "<Port>", "<Port>1", "20.9.2"),
        (DOCUMENT, "::hislip0,", "::hislip0,1", "20.7.6"),
        (SCHEMA, "InstrumentIdentification", "Other", "23.10.6.3"),
        (SCHEMA, "InstrumentIdentification", "Other", "23.10.7.2"),
        (OLD_SCHEMA, "InstrumentIdentification", "Other", "23.10.7-old-path"),
        (PAGE, "<td>42</td>", "<td>4200</td>", "9.2"),
        (PAGE, "Host Name", "Name", "9.2"),
        (PAGE, "02-00-00-00-00-01", "", "9.2"),
        (PAGE, "<td>192.168.1.2</td>", "<td></td>", "9.2"),
        (PAGE, "<td>LXI HiSLIP</td>", "<td></td>", "1.4.6"),
        (PAGE, "<td>1.6</td>", "<td>1.5</td>", "1.4.6"),
        (PAGE, "TCPIP::", "", "9.2.1"),
        (PAGE, "TCPIP::", "TCPIP0::", "9.2.1"),
        (PAGE, "<td>example.local.</td>", "<td>example.local</td>", "9.2.3.3"),
        (PAGE, '<a href="/settings">LAN Configuration</a>', "", "9.3"),
        (PAGE, '<a href="/settings">LAN Configuration</a>', "", "9.4"),
        (PAGE, '<img src="logo.png" alt="LXI">', "", "9.9"),
        (PAGE, "</table>", "</table><p>LXI API</p>", "23.6"),
        (PAGE, "::hislip0::", "::inst0::", "20.8.2"),
        (PAGE, "<td>example.local.</td>", "<td>other.local.</td>", "9.2.3"),
        (PAGE, "On the left table", "On the right table", "9.2.3.5"),
        (PAGE, "</table>", "</div>", "9.1-html"),
    ],
)
def test_broken_rule(fake: FakeDevice, request_: str, old: str, new: str, check: str) -> None:
    fake.replace(request_, old, new)
    assert asyncio.run(fake.check())[check].status is Status.FAILED


@pytest.mark.parametrize(
    ("request_", "reply", "check"),
    [
        (PAGE, Reply(404, "text/html", ""), "9.1.7"),
        (PAGE, Reply(200, "text/plain", "Hello"), "9.1.7"),
        (DOCUMENT, Reply(401, "text/xml", ""), "23.10.7"),
        (DOCUMENT, Reply(200, "text/xml", "<LXIDevice>"), "23.10.7"),
        (POST, Reply(200, "text/xml", ""), "23.10.4.3"),
        (POST, Reply(405, "text/plain", "No"), "23.10.4.4"),
        (POST, Reply(405, "application/xml", "<Error/>"), "23.10.4.4"),
    ],
)
def test_wrong_answer(fake: FakeDevice, request_: str, reply: Reply, check: str) -> None:
    fake.replies[request_] = reply
    assert asyncio.run(fake.check())[check].status is Status.FAILED


def test_wrong_content_type(fake: FakeDevice) -> None:
    fake.replies[DOCUMENT] = fake.replies[DOCUMENT]._replace(content_type="application/xml")
    results = asyncio.run(fake.check())
    assert results["23.10.7.1"].status is Status.FAILED
    assert results["23.10.7"].status is Status.PASSED


def test_scripts_need_a_person(fake: FakeDevice) -> None:
    fake.replace(PAGE, "<td>42</td>", "<td></td>")
    fake.replace(PAGE, "</table>", '</table><script src="app.js"></script>')
    assert asyncio.run(fake.check())["9.2"].status is Status.BY_HAND


def test_wrong_title_is_only_a_warning(fake: FakeDevice) -> None:
    fake.replace(PAGE, "<title>LXI – ", "<title>")
    assert asyncio.run(fake.check())["9.2.2"].status is Status.WARNING


def test_device_without_hislip(fake: FakeDevice) -> None:
    fake.replace(DOCUMENT, "LXI HiSLIP", "LXI IPv6")
    # An address would still be a claim
    fake.replace(DOCUMENT, "::hislip0,", "::inst0,")
    del fake.services["hislip"]
    results = asyncio.run(fake.check())
    hislip = {result.status for id, result in results.items() if id.startswith("20.")}
    assert hislip == {Status.SKIPPED}


def test_old_http(fake: FakeDevice) -> None:
    fake.protocol = "HTTP/1.0"
    assert asyncio.run(fake.check())["9.1-http"].status is Status.FAILED


def test_old_tls(fake: FakeDevice) -> None:
    fake.context.set_ciphers("ALL:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        fake.context.minimum_version = ssl.TLSVersion.TLSv1
    result = asyncio.run(fake.check())["9.1-tls"]
    if result.status is Status.SKIPPED:
        pytest.skip(result.message)
    assert result.status is Status.FAILED


def test_nothing_answers(fake: FakeDevice) -> None:
    fake.close()
    results = asyncio.run(fake.check())
    assert Status.PASSED not in {result.status for result in results.values()}
    assert results["23.10.7"].status is Status.FAILED
    assert results["9.1.7"].status is Status.FAILED


def test_known_faults(fake: FakeDevice) -> None:
    fake.replies[POST] = Reply(405, "text/plain", "No")
    results = asyncio.run(fake.check("23.10.4.4", "9.4"))
    assert results["23.10.4.4"].status is Status.KNOWN
    # This one passes, so the list is out of date
    assert results["9.4"].status is Status.FAILED
