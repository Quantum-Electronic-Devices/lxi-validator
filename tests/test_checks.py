import asyncio
import ssl
import warnings

import pytest
from conftest import FakeDevice, Reply

from lxi_validator.checks import Status

PAGE = "GET /lxi"
DOCUMENT = "GET /lxi/identification"
SCHEMA = "GET /lxi/schemas/InstrumentIdentification/2.0"
OLD_SCHEMA = "GET /InstrumentIdentification/2.0"
POST = "POST /lxi/identification"


def test_good_device(fake: FakeDevice) -> None:
    results = asyncio.run(fake.check())
    others = {id: result.status for id, result in results.items() if result.status != Status.PASSED}
    assert others == {
        "9.1.3": Status.WARNING,  # The fake device has no HTTP/2
        "9.1.4": Status.SKIPPED,  # It does not use port 443
        "9.3": Status.BY_HAND,
        "9.9": Status.BY_HAND,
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
        (DOCUMENT, "::hislip0::INSTR", "::inst0::INSTR", "20.9.1"),
        (DOCUMENT, "::hislip0::", "::hislip0,4881::", "20.9.2"),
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
    fake.replace(DOCUMENT, '<Function FunctionName="LXI HiSLIP" Version="1.4"/>', "")
    results = asyncio.run(fake.check())
    assert {results[id].status for id in ("20.8.2", "20.9.1", "20.9.2")} == {Status.SKIPPED}


def test_hislip_on_another_port(fake: FakeDevice) -> None:
    fake.replace(DOCUMENT, "::hislip0::", "::hislip0,4881::")
    fake.replace(DOCUMENT, 'Version="1.4"/>', 'Version="1.4"><Port>4881</Port></Function>')
    assert asyncio.run(fake.check())["20.9.2"].status is Status.PASSED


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
