"""Checks of the LXI API for the configuration (LXI API Extended Function 1.1, chapter 23.10).

They only read the configuration. The one attempt to change it has no login and no content, so a
device can't do anything with it. The checks that write are in api_changes.py.
"""

import secrets
from typing import NamedTuple

import httpx
from lxml import etree

from .checks import ByHand, Failed, Feature, Registry, Skipped, Unsupported
from .device import Answer, Device, NoAnswer
from .features import find_document
from .identification import (
    SECURITY,
    check_problem,
    check_schema,
    get_url,
    parse_xml,
    validate_xml,
)

_REALM = "LXI-API"


class Kind(NamedTuple):
    """One of the two documents with the configuration."""

    path: str
    schema: str

    @property
    def namespace(self) -> str:
        return _namespace(self.schema)

    @property
    def public_path(self) -> str:
        return f"/lxi/{self.path}"

    @property
    def protected_path(self) -> str:
        return f"/lxi/api/{self.path}"

    @property
    def schema_path(self) -> str:
        return f"/lxi/schemas/{self.schema}/1.0"


COMMON = Kind("common-configuration", "LXICommonConfiguration")
DEVICE_SPECIFIC = Kind("device-specific-configuration", "LXIDeviceSpecificConfiguration")
KINDS = (COMMON, DEVICE_SPECIFIC)

registry: Registry = Registry()


def parse_document(answer: Answer, schema: str) -> etree._Element:
    """Return the document in an answer. Raises Failed if it breaks the schema."""
    if answer.content_type != "application/xml":
        raise Failed(f"{answer.url} has the content type {answer.content_type or 'missing'}")
    root = parse_xml(answer.body)
    if root.tag != f"{{{_namespace(schema)}}}{schema}":
        raise Failed(f"{answer.url} contains the element {root.tag}")
    validate_xml(root, f"{schema}-1.0.xsd")
    return root


def get_login(device: Device) -> tuple[str, str]:
    """Return the user and the password. Without a password, the check is skipped."""
    if not device.password:
        raise Skipped("This needs the password, in the variable LXI_VALIDATOR_PASSWORD")
    return device.user, device.password


async def get_with_login(device: Device, url: str) -> Answer:
    """Return an answer that needs a login. Without a password, the check is skipped."""
    answer = await send(device, "GET", url, login=get_login(device))
    if answer.status in (401, 403):
        raise ByHand(
            f"The device refuses the user {device.user!r}. Use one who has access to the LXI API."
        )
    if answer.status != 200:
        raise Failed(f"{url} answers with the status {answer.status}")
    return answer


async def require_api(device: Device) -> None:
    """Skip the check if nothing on the device looks like the LXI API."""
    document = await find_document(device)
    # LXI Security is the function that needs the API
    if document is not None and SECURITY in document.functions:
        return
    for kind in KINDS:
        try:
            if kind.schema.encode() in (await device.get(device.url(kind.public_path))).body:
                return
            if (await device.get(device.url(kind.protected_path))).realm == _REALM:
                return
        except NoAnswer:
            pass
    raise Unsupported(Feature.LXI_API, "The device does not claim to have the LXI API")


async def _read(device: Device, kind: Kind) -> etree._Element:
    return parse_document(await get_url(device, device.url(kind.public_path)), kind.schema)


async def _load(device: Device, kind: Kind) -> etree._Element:
    """Return a document for a check that builds on it, or skip that check."""
    await require_api(device)
    try:
        return await _read(device, kind)
    except Failed as error:
        raise Skipped(f"There is no correct document at {kind.public_path}") from error


async def load_common(device: Device) -> etree._Element:
    """Return the common configuration for a check that builds on it, or skip that check."""
    return await _load(device, COMMON)


@registry.rule("23.10.8", "The common configuration is available and valid")
async def _common(device: Device) -> None:
    await require_api(device)
    await _read(device, COMMON)


@registry.rule("23.10.10", "The device-specific configuration is available and valid")
async def _device_specific(device: Device) -> None:
    await require_api(device)
    await _read(device, DEVICE_SPECIFIC)


@registry.rule("23.10.6.3-api", "The schemas of the configuration are available on the device")
async def _schemas(device: Device) -> None:
    await require_api(device)
    for kind in KINDS:
        check_schema(await get_url(device, device.url(kind.schema_path)), kind.namespace)


@registry.rule("23.10.1-http", "A device with HTTP offers the configuration there as well")
async def _without_encryption(device: Device) -> None:
    await require_api(device)
    for kind in KINDS:
        url = device.url(kind.public_path, encrypted=False)
        try:
            answer = await device.get(url)
        except NoAnswer as error:
            raise Skipped(f"The device does not use HTTP: {error}") from error
        if answer.status != 200:
            raise ByHand(
                f"{url} answers with the status {answer.status}. This is only allowed if a user "
                "has turned off the LXI API without encryption."
            )
        parse_document(answer, kind.schema)


@registry.rule("23.10.8.1", "The public configuration does not contain the users")
async def _no_users(device: Device) -> None:
    root = await load_common(device)
    if root.find(f".//{{{COMMON.namespace}}}ClientCredential") is not None:
        raise Failed(f"{COMMON.public_path} contains ClientCredential elements")


@registry.rule("23.12.2.2", "The configuration describes the network and HTTPS")
async def _interface(device: Device) -> None:
    root = await load_common(device)
    for interface in root.iterfind(step("Interface")):
        if interface.find(f"{step('Network')}/{step('IPv4')}") is not None:
            if interface.find(step("HTTPS")) is not None:
                return
    raise Failed("No Interface element has the elements Network/IPv4 and HTTPS")


@registry.rule("23.13.1.1-1", "Both documents have the same name for the interface")
async def _interface_name(device: Device) -> None:
    root = await load_common(device)
    # LXI is the name if there is none
    names = {interface.get("name", "LXI") for interface in root.iterfind(step("Interface"))}
    name = (await _load(device, DEVICE_SPECIFIC)).get("name")
    if name is None:
        raise Failed(f"The attribute name is missing at {DEVICE_SPECIFIC.public_path}")
    if name not in names:
        raise Failed(f"{DEVICE_SPECIFIC.public_path} is about {name!r}, which is not an interface")


@registry.rule("23.10.1-encryption", "The addresses below /lxi/api need encryption")
async def _needs_encryption(device: Device) -> None:
    await require_api(device)
    for kind in KINDS:
        try:
            answer = await device.get(device.url(kind.protected_path, encrypted=False))
        except NoAnswer:
            # The device does not have to offer HTTP
            continue
        # A redirection to HTTPS is fine, but asking for a password here is not
        if httpx.URL(answer.url).scheme == "http" and answer.status in (200, 401):
            raise Failed(f"{answer.url} answers with the status {answer.status}")


@registry.rule("23.10.1.3", "The addresses below /lxi/api need a login")
async def _needs_login(device: Device) -> None:
    await require_api(device)
    wrong = secrets.token_urlsafe()
    for kind in KINDS:
        url = device.url(kind.protected_path)
        answers = {
            "Reading without a login": await send(device, "GET", url),
            "Writing without a login": await send(device, "PUT", url),
            "A wrong password": await send(device, "GET", url, login=(device.user, wrong)),
            "A wrong key": await send(device, "GET", url, headers={"X-API-Key": wrong}),
        }
        for attempt, answer in answers.items():
            if answer.status not in (401, 403):
                raise Failed(f"{attempt} gets the status {answer.status} from {url}")


@registry.rule("23.10.1.2", "The LXI API offers the Basic login, with the realm LXI-API")
async def _realm(device: Device) -> None:
    await require_api(device)
    for kind in KINDS:
        answer = await send(device, "GET", device.url(kind.protected_path))
        if not answer.has_basic_login:
            raise Failed(f"{answer.url} does not ask for a Basic login")
        if answer.realm != _REALM:
            raise Failed(f"{answer.url} has the realm {answer.realm!r}")


@registry.rule("23.10.4.4-api", "A missing login gets an LXIProblemDetails document")
async def _problem(device: Device) -> None:
    await require_api(device)
    answer = await send(device, "GET", device.url(COMMON.protected_path))
    if not 400 <= answer.status < 500:
        raise Skipped("The device does not ask for a login")
    check_problem(answer)


@registry.rule("23.10.8-login", "With a login, the configuration is available without passwords")
async def _with_login(device: Device) -> None:
    await require_api(device)
    for kind in KINDS:
        url = device.url(kind.protected_path)
        root = parse_document(await get_with_login(device, url), kind.schema)
        for credential in root.iterfind(f".//{{{COMMON.namespace}}}ClientCredential"):
            if "password" in credential.attrib or credential.find(step("Password")) is not None:
                raise Failed(f"{url} contains a password")


def _namespace(schema: str) -> str:
    return f"http://lxistandard.org/schemas/{schema}/1.0"


def step(name: str) -> str:
    """The name of an element of the common configuration."""
    return f"{{{COMMON.namespace}}}{name}"


async def send(
    device: Device,
    method: str,
    url: str,
    *,
    login: tuple[str, str] | None = None,
    headers: dict[str, str] | None = None,
    content: bytes | None = None,
) -> Answer:
    try:
        return await device.request(method, url, login=login, headers=headers, content=content)
    except NoAnswer as error:
        raise Failed(str(error)) from error
