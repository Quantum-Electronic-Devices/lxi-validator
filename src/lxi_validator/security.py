"""Checks of devices that declare LXI Security (LXI Security Extended Function 1.1, chapter 22, and
the certificates in the LXI API Extended Function 1.1, chapter 23.10).

They change neither the certificates nor the settings. The checks that do are in
certificate_changes.py.
"""

import re
import ssl
from urllib.parse import quote

from lxml import etree

from .api import get_with_login, load_common, parse_document, send, step
from .checks import ByHand, Failed, Feature, Outcome, Registry, Skipped
from .device import Device, cipher_context, is_for_tls_1_3
from .features import require_function
from .hislip_checks import connect_encrypted
from .identification import NAMESPACE, SECURITY, load_document
from .web import find_accepted_tls, load_page, report_missing

CERTIFICATES = "/lxi/api/certificates"
_LIST = "LXICertificateList"
_LITERALS = "LXILiterals"
_UNSECURE = re.compile(r"\b(unsecured?|insecure|not\s+secure)\b", re.IGNORECASE)
_GUID = re.compile(r"[A-Za-z0-9-]+")

registry: Registry = Registry()


async def _require_security(device: Device) -> None:
    await require_function(device, Feature.SECURITY, SECURITY)


@registry.rule("22.9", "The identification document names the cryptographic suites")
async def _crypto_suites(device: Device) -> None:
    await _require_security(device)
    function = (await load_document(device)).functions[SECURITY]
    if not function.findtext(f"{{{NAMESPACE}}}CryptoSuites", "").strip():
        raise Failed(f"The element CryptoSuites of {SECURITY} is missing or empty")


@registry.rule("22.10.1", "The device knows whether it is in the unsecure mode")
async def _unsecure_mode(device: Device) -> None:
    await _require_security(device)
    for interface in (await load_common(device)).iterfind(step("Interface")):
        name = interface.get("name", "LXI")
        if not _get_boolean(interface, "enabled", default=True):
            continue
        # An interface that does not follow LXI does not need the attribute
        if interface.get("unsecureMode") is None and interface.get("LXIConformant"):
            raise Failed(f"The interface {name} has no attribute unsecureMode")
        unsecure = _find_unsecure_protocols(interface)
        if unsecure and not _get_boolean(interface, "unsecureMode", default=True):
            raise Failed(
                f"The interface {name} is not in the unsecure mode, although these are turned on: "
                f"{', '.join(unsecure)}"
            )


@registry.rule("22.8.1", "The welcome page shows if the device is in the unsecure mode")
async def _unsecure_mode_on_page(device: Device) -> None:
    await _require_security(device)
    page = await load_page(device)
    is_unsecure = any(
        _get_boolean(interface, "unsecureMode", default=False)
        for interface in (await load_common(device)).iterfind(step("Interface"))
    )
    is_shown = _UNSECURE.search(page.text) is not None
    if is_unsecure and not is_shown:
        report_missing(page, ["that the device is in the unsecure mode"])
    if is_shown and not is_unsecure:
        raise ByHand("Check that the page does not say that the device is in the unsecure mode")


@registry.rule("22.11.6", "The web server can refuse the ciphers that NIST does not allow")
async def _weak_ciphers(device: Device) -> None:
    await _require_security(device)
    await load_page(device)
    if accepted := await _find_accepted_ciphers(device):
        raise ByHand(
            f"The web server accepts {', '.join(accepted)}. Check that this can be turned off."
        )


@registry.rule("22.11.6-required", "The web server accepts the ciphers that the user requires")
async def _required_ciphers(device: Device) -> None:
    # The user asks for this, so it does not matter whether the device declares LXI Security
    if not device.required_ciphers:
        raise Skipped("This needs --required-ciphers")
    await load_page(device)
    refused = [
        name
        for name in device.required_ciphers.split(":")
        if await find_accepted_tls(device, cipher_context([name])) is None
    ]
    if refused:
        raise Failed(f"The web server refuses {', '.join(refused)}")


@registry.rule("22.13.1", "The device can be controlled with encryption")
async def _secure_control(device: Device) -> None:
    await _require_security(device)
    try:
        async with connect_encrypted(device):
            return
    except Outcome:
        # HiSLIP is not the only way
        pass
    if (await load_common(device)).find(f"{step('Interface')}/{step('SCPITLS')}") is None:
        raise ByHand("Check that there is a way to control the device with encryption")


@registry.rule("23.10.1.3-certificates", "The certificates need a login")
async def _needs_login(device: Device) -> None:
    await _require_security(device)
    url = device.url(CERTIFICATES)
    answer = await send(device, "GET", url)
    if answer.status not in (401, 403):
        raise Failed(f"{url} answers with the status {answer.status}")


@registry.rule("23.10.12", "The list of certificates is available and valid")
async def _list(device: Device) -> None:
    await load_certificates(device)


@registry.rule("23.10.3", "The names of the certificates have only letters, digits and hyphens")
async def _names(device: Device) -> None:
    names = [entry.get("GUID", "") for entry in await load_certificates(device)]
    if wrong := [name for name in names if not _GUID.fullmatch(name)]:
        raise Failed(f"{wrong[0]!r} is not a correct GUID")
    if len(set(names)) < len(names):
        raise Failed("Two certificates have the same GUID")


@registry.rule("23.10.14", "Every certificate and request can be read")
async def _read(device: Device) -> None:
    for entry in await load_certificates(device):
        url = device.url(f"{CERTIFICATES}/{_get_guid(entry)}")
        answer = await get_with_login(device, url)
        kind = "pkcs10" if entry.get("Type") == "CSR" else "cms"
        if answer.content_type != f"application/{kind}":
            raise Failed(f"{url} has the content type {answer.content_type or 'missing'}")
        if not answer.body:
            raise Failed(f"{url} is empty")


@registry.rule("23.10.18.2", "The device tells which certificates are enabled")
async def _enabled(device: Device) -> None:
    for entry in await load_certificates(device):
        if entry.get("Type") == "CSR":
            continue
        url = device.url(f"{CERTIFICATES}/{_get_guid(entry)}/enabled")
        value = parse_document(await get_with_login(device, url), _LITERALS).get("value", "")
        if value.strip() not in ("true", "false", "1", "0"):
            raise Failed(f"{url} has the value {value!r}")
        if _get_boolean(entry, "Enabled", default=False) != (value.strip() in ("true", "1")):
            raise Failed(f"{url} says {value}, but the list of certificates does not")


async def _find_accepted_ciphers(device: Device) -> list[str]:
    """Return the names of all tested ciphers that the web server accepts."""
    names = device.ciphers.split(":")
    old = [name for name in names if not is_for_tls_1_3(name)]
    new = [name for name in names if is_for_tls_1_3(name)]
    accepted: list[str] = []
    while old and (name := await _find_accepted_cipher(device, old)):
        accepted.append(name)
        old.append(f"!{name}")
    while new and (name := await _find_accepted_cipher(device, new)):
        accepted.append(name)
        new.remove(name)
    return accepted


async def _find_accepted_cipher(device: Device, ciphers: list[str]) -> str | None:
    try:
        context = cipher_context(ciphers)
    except ssl.SSLError:
        # None is left that this computer can use
        return None
    tls = await find_accepted_tls(device, context)
    cipher = tls and tls.cipher()
    return cipher[0] if cipher else None


async def load_certificates(device: Device) -> list[etree._Element]:
    """Return the entries of the list, or skip the check if the device has no LXI Security."""
    await _require_security(device)
    return list(parse_document(await get_with_login(device, device.url(CERTIFICATES)), _LIST))


def _get_guid(entry: etree._Element) -> str:
    return quote(entry.get("GUID", ""), safe="")


def _get_boolean(element: etree._Element, name: str, *, default: bool) -> bool:
    text = element.get(name)
    return default if text is None else text.strip() in ("true", "1")


def _find_unsecure_protocols(interface: etree._Element) -> list[str]:
    """Return what LXI calls unsecure. What HTTP allows depends on the device."""

    def is_on(name: str, *needed: str) -> bool:
        return any(
            _get_boolean(element, "enabled", default=True)
            and not (needed and all(_get_boolean(element, n, default=False) for n in needed))
            for element in interface.iterfind(step(name))
        )

    protocols = {
        "raw SCPI": is_on("SCPIRaw"),
        "Telnet without TLS": is_on("Telnet", "TLSRequired"),
        "HiSLIP without encryption": is_on("HiSLIP", "mustStartEncrypted", "encryptionMandatory"),
        "VXI-11": is_on("VXI11"),
        "other unsecure protocols": _get_boolean(
            interface, "otherUnsecureProtocolsEnabled", default=True
        ),
    }
    return [name for name, is_enabled in protocols.items() if is_enabled]
