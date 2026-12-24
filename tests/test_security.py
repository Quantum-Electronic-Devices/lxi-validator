import asyncio
import sys

import pytest
from conftest import FakeDevice, Reply

from lxi_validator import security
from lxi_validator.checks import Result, Status, run
from lxi_validator.device import WEAK_CIPHERS, Device

DOCUMENT = "GET /lxi/identification"
PAGE = "GET /lxi"
COMMON = "GET /lxi/common-configuration"
LIST = "GET /lxi/api/certificates"
XML = "application/xml"
SCHEMAS = "http://lxistandard.org/schemas"


def _literals(value: str) -> Reply:
    return Reply(200, XML, f'<LXILiterals xmlns="{SCHEMAS}/LXILiterals/1.0" value="{value}"/>')


@pytest.fixture
def secure(fake: FakeDevice) -> FakeDevice:
    fake.replace(
        DOCUMENT,
        "</LXIExtendedFunctions>",
        '<Function FunctionName="LXI Security" Version="1.1"><CryptoSuites>P-256</CryptoSuites>'
        "</Function></LXIExtendedFunctions>",
    )
    fake.replace(
        COMMON,
        'LXIConformant="1.6"',
        'LXIConformant="1.6" unsecureMode="false" otherUnsecureProtocolsEnabled="false"',
    )
    fake.context.set_ciphers("ECDHE+AESGCM")
    if sys.version_info >= (3, 15):
        fake.context.set_ciphersuites("TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384")
    fake.replies |= {
        LIST: Reply(
            200,
            XML,
            f'<LXICertificateList xmlns="{SCHEMAS}/LXICertificateList/1.0">'
            '<CertificateInfo GUID="a-1" Type="IDevID" Enabled="true"/>'
            '<CertificateInfo GUID="b-2" Type="CSR" Enabled="true"/></LXICertificateList>',
        ),
        f"{LIST}/a-1": Reply(200, "application/cms", b"0"),
        f"{LIST}/b-2": Reply(200, "application/pkcs10", b"0"),
        f"{LIST}/a-1/enabled": _literals("true"),
    }
    return fake


def _check(
    fake: FakeDevice, password: str = "secret", ciphers: str = WEAK_CIPHERS, required: str = ""
) -> dict[str, Result]:
    device = Device(
        "127.0.0.1",
        https_port=fake.https.server_port,
        http_port=fake.http.server_port,
        timeout=5,
        password=password,
        ciphers=ciphers,
        required_ciphers=required,
    )
    results = asyncio.run(run(security.registry.checks, device))
    return {result.check.id: result for result in results}


def _others(fake: FakeDevice) -> dict[str, Status]:
    """Return the checks that did not pass."""
    results = _check(fake)
    # The other checks do not depend on the options of this one
    del results["22.11.6-required"]
    return {id: result.status for id, result in results.items() if result.status != Status.PASSED}


def _add_to_interface(fake: FakeDevice, element: str) -> None:
    fake.replace(COMMON, "<HTTPS/>", f"<HTTPS/>{element}")


def test_good_device(secure: FakeDevice) -> None:
    assert _others(secure) == {}


def test_device_without_security(fake: FakeDevice) -> None:
    assert {result.status for result in _check(fake).values()} == {Status.SKIPPED}


def test_without_a_password(secure: FakeDevice) -> None:
    results = _check(secure, "")
    skipped = {id for id, result in results.items() if result.status is Status.SKIPPED}
    assert skipped == {"22.11.6-required", "23.10.12", "23.10.3", "23.10.14", "23.10.18.2"}


@pytest.mark.parametrize(
    ("request_", "old", "new", "check"),
    [
        (DOCUMENT, "<CryptoSuites>P-256</CryptoSuites>", "", "22.9"),
        (COMMON, 'unsecureMode="false"', "", "22.10.1"),
        (COMMON, 'otherUnsecureProtocolsEnabled="false"', "", "22.10.1"),
        (COMMON, 'unsecureMode="false"', 'unsecureMode="true"', "22.8.1"),
        (LIST, "CertificateInfo", "Other", "23.10.12"),
        (LIST, "b-2", "b_2", "23.10.3"),
        (LIST, "b-2", "a-1", "23.10.3"),
        (LIST, "b-2", "b-3", "23.10.14"),
        (f"{LIST}/a-1/enabled", '"true"', '"yes"', "23.10.18.2"),
        (f"{LIST}/a-1/enabled", '"true"', '"false"', "23.10.18.2"),
    ],
)
def test_broken_rule(secure: FakeDevice, request_: str, old: str, new: str, check: str) -> None:
    secure.replace(request_, old, new)
    assert _others(secure)[check] is Status.FAILED


@pytest.mark.parametrize(
    ("element", "is_unsecure"),
    [
        ("<SCPIRaw/>", True),
        ('<SCPIRaw enabled="false"/>', False),
        ("<Telnet/>", True),
        ('<Telnet TLSRequired="true"/>', False),
        ("<HiSLIP/>", True),
        ('<HiSLIP mustStartEncrypted="true"/>', True),
        ('<HiSLIP mustStartEncrypted="true" encryptionMandatory="true"/>', False),
        ("<VXI11/>", True),
    ],
)
def test_unsecure_protocols(secure: FakeDevice, element: str, is_unsecure: bool) -> None:
    _add_to_interface(secure, element)
    assert _others(secure) == ({"22.10.1": Status.FAILED} if is_unsecure else {})


def test_unsecure_mode_on_the_page(secure: FakeDevice) -> None:
    secure.replace(PAGE, "</table>", "</table><p>Unsecure mode</p>")
    assert _others(secure) == {"22.8.1": Status.BY_HAND}
    secure.replace(COMMON, 'unsecureMode="false"', 'unsecureMode="true"')
    assert _others(secure) == {}


def test_weak_cipher(secure: FakeDevice) -> None:
    secure.context.set_ciphers("ECDHE+CHACHA20")
    assert _others(secure) == {"22.11.6": Status.BY_HAND}


def test_chosen_ciphers(secure: FakeDevice) -> None:
    secure.context.set_ciphers("ECDHE+AESGCM")
    names = [f"ECDHE-ECDSA-AES{bits}-GCM-SHA{hash}" for bits, hash in ((128, 256), (256, 384))]
    # All of them are named, not only the first one
    result = _check(secure, ciphers=":".join(names))["22.11.6"]
    assert result.status is Status.BY_HAND
    assert all(name in result.message for name in names)
    assert _check(secure, ciphers="AES128-SHA")["22.11.6"].status is Status.PASSED


def test_required_ciphers(fake: FakeDevice) -> None:
    # The device does not declare LXI Security
    fake.context.set_ciphers("ECDHE+AESGCM")
    good, bad = "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES128-SHA"
    assert _check(fake, required=good)["22.11.6-required"].status is Status.PASSED
    result = _check(fake, required=f"{good}:{bad}")["22.11.6-required"]
    assert result.status is Status.FAILED
    assert bad in result.message and good not in result.message


@pytest.mark.skipif(sys.version_info < (3, 15), reason="Python can't choose these ciphers")
def test_ciphers_of_tls_1_3(secure: FakeDevice) -> None:
    good, weak = "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"
    assert _check(secure, required=good)["22.11.6-required"].status is Status.PASSED
    assert _check(secure, required=weak)["22.11.6-required"].status is Status.FAILED
    # Both versions of TLS are tested
    result = _check(secure, ciphers=f"{good}:ECDHE+AESGCM:TLS_AES_256_GCM_SHA384")["22.11.6"]
    names = [good, "TLS_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES128-GCM-SHA256"]
    assert all(name in result.message for name in names)
    if sys.version_info >= (3, 15):
        secure.context.set_ciphersuites(f"{good}:{weak}")
    assert _others(secure) == {"22.11.6": Status.BY_HAND}


def test_control_without_encryption(secure: FakeDevice) -> None:
    secure.hislip.faults.add("no encryption")
    assert _others(secure) == {"22.13.1": Status.BY_HAND}
    _add_to_interface(secure, '<SCPITLS port="5026"/>')
    assert _others(secure) == {}


def test_wrong_content_type(secure: FakeDevice) -> None:
    secure.replies[f"{LIST}/b-2"] = Reply(200, "application/cms", b"0")
    assert _others(secure) == {"23.10.14": Status.FAILED}


def test_open_certificates(secure: FakeDevice) -> None:
    secure.logins.clear()
    assert _others(secure) == {"23.10.1.3-certificates": Status.FAILED}
