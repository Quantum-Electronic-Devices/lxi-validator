"""Checks that add, turn off and delete certificates (LXI API Extended Function 1.1, chapter 23.10).

They only run on request. They only change what they have added, and delete it in the end.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.types import CertificatePublicKeyTypes
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509.oid import NameOID

from .api import get_login, parse_document, send
from .api_changes import finish, require_permission
from .checks import Failed, Registry
from .device import Answer, Device
from .identification import check_problem
from .security import CERTIFICATES, load_certificates

_REQUEST_PATH = "/lxi/api/get-csr"
_CREATE_PATH = "/lxi/api/create-certificate"
_NAME = "LXI validator test"
_DNS_NAME = "lxi-validator.test"
_WANTED = f"""<?xml version="1.0" encoding="UTF-8"?>
<LXICertificateRequest xmlns="http://lxistandard.org/schemas/LXICertificateRequest/1.0">
<SubjectName><CommonName>{_NAME}</CommonName></SubjectName><AltDnsName>{_DNS_NAME}</AltDnsName>
</LXICertificateRequest>""".encode()
_LITERAL = """<LXILiterals xmlns="http://lxistandard.org/schemas/LXILiterals/1.0"
 value="{}"/>"""
_XML = "application/xml"
_CMS = "application/cms"

registry: Registry = Registry()


@registry.rule("23.10.16", "The device creates requests for certificates")
async def _create_request(device: Device) -> None:
    async with _cleanup(device):
        request = await _get_request(device)
        if not request.is_signature_valid:
            raise Failed("The signature of the request is wrong")
        _check_content(request)


@registry.rule("23.10.16.1", "The device keeps its newest request")
async def _keep_request(device: Device) -> None:
    async with _cleanup(device) as before:
        await _get_request(device)
        await _find_new(device, before, "CSR")


@registry.rule("23.10.17", "The device creates certificates itself")
async def _create_certificate(device: Device) -> None:
    async with _cleanup(device):
        guid = await _create(device)
        certificate = (await _read(device, guid))[0]
        _check_content(certificate)
        if certificate.issuer != certificate.subject:
            raise Failed("The device has not signed the certificate itself")
        if (await _list(device)).get(guid) != "LDevID":
            raise Failed("The list does not contain the new certificate as an LDevID")


@registry.rule("23.10.17-malformed", "The device refuses a request that is not XML")
async def _malformed(device: Device) -> None:
    async with _cleanup(device):
        await _expect_refusal(await _send(device, "PUT", _CREATE_PATH, b"<"))


@registry.rule("23.10.13", "The device accepts a certificate for its request, and only once")
async def _add(device: Device) -> None:
    async with _cleanup(device) as before:
        request = await _get_request(device)
        request_guid = await _find_new(device, before, "CSR")
        certificate = _issue(request.public_key(), request.subject)
        guid = _get_reference(await finish(device, await _post(device, certificate)))
        if certificate not in await _read(device, guid):
            raise Failed("The device returns another certificate than the one that was added")
        if request_guid in await _list(device):
            raise Failed("The request is still there after its certificate was added")
        await _expect_refusal(await _post(device, certificate))


@registry.rule("23.10.13-foreign", "The device refuses a certificate without a request")
async def _add_foreign(device: Device) -> None:
    async with _cleanup(device):
        key = ec.generate_private_key(ec.SECP256R1()).public_key()
        await _expect_refusal(await _post(device, _issue(key, _get_name(_NAME))))


@registry.rule("23.10.15", "Certificates can be deleted")
async def _delete_certificate(device: Device) -> None:
    async with _cleanup(device):
        guid = await _create(device)
        await _delete(device, guid)
        if guid in await _list(device):
            raise Failed("The certificate is still in the list after it was deleted")
        # Both must fail, because there is no such certificate any more
        for method in ("GET", "DELETE"):
            await _expect_refusal(await _send(device, method, _get_path(guid)))


@registry.rule("23.10.18", "Certificates can be turned off and on")
async def _enable(device: Device) -> None:
    async with _cleanup(device):
        # A device may refuse to turn off the only certificate, so there is a second one
        await _create(device)
        path = f"{_get_path(await _create(device))}/enabled"
        for value in ("false", "true"):
            content = _LITERAL.format(value).encode()
            await finish(device, await _send(device, "PUT", path, content))
            answer = await finish(device, await _send(device, "GET", path))
            is_enabled = parse_document(answer, "LXILiterals").get("value", "").strip()
            if (is_enabled in ("true", "1")) != (value == "true"):
                raise Failed(f"{answer.url} is {is_enabled!r} after {value!r} was written")


@asynccontextmanager
async def _cleanup(device: Device) -> AsyncIterator[set[str]]:
    """Delete what was added in the meantime. The value is what was there before."""
    # Also skips the check on a device without LXI Security
    before = set(await _list(device))
    require_permission(device)
    try:
        yield before
    finally:
        for guid in set(await _list(device)) - before:
            await _delete(device, guid)


async def _list(device: Device) -> dict[str, str]:
    """Return the types of the certificates and requests on the device."""
    entries = await load_certificates(device)
    return {entry.get("GUID", ""): entry.get("Type", "") for entry in entries}


async def _find_new(device: Device, before: set[str], type: str) -> str:
    for guid, found in (await _list(device)).items():
        if guid not in before and found == type:
            return guid
    raise Failed(f"The list of certificates does not contain the new {type}")


async def _get_request(device: Device) -> x509.CertificateSigningRequest:
    # LXI wants a GET with a document, although this is unusual
    answer = await finish(device, await _send(device, "GET", _REQUEST_PATH, _WANTED))
    if answer.content_type != "application/pkcs10":
        raise Failed(f"{answer.url} has the content type {answer.content_type or 'missing'}")
    if answer.transfer_encoding != "base64":
        raise Failed("The header Content-Transfer-Encoding is not base64")
    try:
        return x509.load_pem_x509_csr(answer.body)
    except ValueError as error:
        raise Failed(f"This is not a request in the PEM format: {error}") from error


async def _create(device: Device) -> str:
    """Let the device create a certificate. Return its GUID."""
    return _get_reference(await finish(device, await _send(device, "PUT", _CREATE_PATH, _WANTED)))


async def _read(device: Device, guid: str) -> list[x509.Certificate]:
    answer = await finish(device, await _send(device, "GET", _get_path(guid)))
    try:
        certificates = pkcs7.load_der_pkcs7_certificates(answer.body)
    except ValueError as error:
        raise Failed(f"{answer.url} is not in the CMS format: {error}") from error
    if not certificates:
        raise Failed(f"{answer.url} contains no certificate")
    return certificates


async def _delete(device: Device, guid: str) -> None:
    try:
        await finish(device, await _send(device, "DELETE", _get_path(guid)))
    except Failed as error:
        raise Failed(f"{guid} could not be deleted, so do it by hand: {error}") from error


async def _post(device: Device, certificate: x509.Certificate) -> Answer:
    content = pkcs7.serialize_certificates([certificate], Encoding.DER)
    return await _send(device, "POST", CERTIFICATES, content, _CMS)


async def _send(
    device: Device, method: str, path: str, content: bytes | None = None, type: str = _XML
) -> Answer:
    headers = {"Content-Type": type} if content is not None else None
    url = device.url(path)
    return await send(
        device, method, url, login=get_login(device), headers=headers, content=content
    )


async def _expect_refusal(answer: Answer) -> None:
    if not 400 <= answer.status < 500:
        raise Failed(f"{answer.url} answers with the status {answer.status} instead of an error")
    check_problem(answer)


def _get_path(guid: str) -> str:
    return f"{CERTIFICATES}/{quote(guid, safe='')}"


def _get_reference(answer: Answer) -> str:
    return parse_document(answer, "LXICertificateRef").get("GUID", "")


def _check_content(item: x509.Certificate | x509.CertificateSigningRequest) -> None:
    """Raise Failed if the device has ignored a part of the request."""
    names = [name.value for name in item.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if names != [_NAME]:
        raise Failed(f"The common name is {names} instead of {_NAME!r}")
    try:
        extension = item.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        dns_names = extension.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        dns_names = []
    if _DNS_NAME not in dns_names:
        raise Failed(f"The DNS name {_DNS_NAME} is missing")


def _get_name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _issue(key: CertificatePublicKeyTypes, subject: x509.Name) -> x509.Certificate:
    """Create a certificate that is only valid for a day, in case that it can't be deleted."""
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(_get_name(f"{_NAME} authority"))
        .public_key(key)
        .serial_number(x509.random_serial_number())
        # The clock of the device can be a bit wrong
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(_DNS_NAME)]), critical=False)
        .sign(ec.generate_private_key(ec.SECP256R1()), SHA256())
    )
