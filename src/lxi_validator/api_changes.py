"""Checks that write the configuration through the LXI API (LXI API Extended Function 1.1,
chapter 23.10).

They only run on request. They send back what they have read, so the settings should stay the same.
"""

import asyncio

import httpx
from lxml import etree

from .api import (
    COMMON,
    DEVICE_SPECIFIC,
    KINDS,
    Kind,
    get_login,
    get_with_login,
    parse_document,
    require_api,
    send,
)
from .checks import ByHand, Failed, Registry, Skipped
from .device import Answer, Device
from .identification import check_problem

_POLL_SECONDS = 1.0
_PENDING = "LXIPendingDetails"
_HSM = "HSMPresent"

registry: Registry = Registry()


@registry.rule("23.10.9", "The common configuration can be written")
async def _write_common(device: Device) -> None:
    await _send_back(device, COMMON)


@registry.rule("23.10.9.1", "The device ignores read-only attributes that are written")
async def _read_only(device: Device) -> None:
    before = await _read(device, COMMON)
    changed = parse_document(before, COMMON.schema)
    is_present = changed.get(_HSM, "").strip() in ("true", "1")
    changed.set(_HSM, "false" if is_present else "true")
    await _write(device, COMMON, etree.tostring(changed, encoding="UTF-8", xml_declaration=True))
    after = parse_document(await _read(device, COMMON), COMMON.schema)
    if (after.get(_HSM, "").strip() in ("true", "1")) != is_present:
        raise Failed(f"The read-only attribute {_HSM} has changed")


@registry.rule("23.10.11", "The device-specific configuration can be written")
async def _write_device_specific(device: Device) -> None:
    await _send_back(device, DEVICE_SPECIFIC)


@registry.rule("23.10.9-path", "The configuration can only be written below /lxi/api")
async def _public_path(device: Device) -> None:
    for kind in KINDS:
        content = (await _read(device, kind)).body
        answer = await _put(device, device.url(kind.public_path), content)
        if answer.status < 400:
            raise Failed(f"Writing to {answer.url} gets the status {answer.status}")


@registry.rule("23.10.4.3-api", "The device refuses a configuration that is not XML")
async def _malformed(device: Device) -> None:
    for kind in KINDS:
        await _read(device, kind)
        answer = await _put(device, device.url(kind.protected_path), b"<")
        if answer.status != 400:
            raise Failed(f"{answer.url} answers with the status {answer.status} instead of 400")
        check_problem(answer)


def require_permission(device: Device) -> None:
    """Skip the check if the user has not allowed changes."""
    if not device.allow_changes:
        raise Skipped("This writes to the device, so it needs --allow-changes")


async def _read(device: Device, kind: Kind) -> Answer:
    """Return the configuration that a user with a login gets, or skip the check."""
    await require_api(device)
    require_permission(device)
    answer = await get_with_login(device, device.url(kind.protected_path))
    # Never send something back that is not correct
    parse_document(answer, kind.schema)
    return answer


async def _send_back(device: Device, kind: Kind) -> None:
    before = await _read(device, kind)
    await _write(device, kind, before.body)
    after = await _read(device, kind)
    if _normalize(before) != _normalize(after):
        raise Failed(
            f"{after.url} differs after the same configuration was written. Check the settings of "
            "the device."
        )


async def _write(device: Device, kind: Kind, content: bytes) -> None:
    await finish(device, await _put(device, device.url(kind.protected_path), content))


async def finish(device: Device, answer: Answer) -> Answer:
    """Wait until the device has done what it was asked for. Return its last answer."""
    try:
        async with asyncio.timeout(device.timeout):
            while answer.status == 202:
                details = parse_document(answer, _PENDING)
                if _find_text(details, "UserActionRequired") in ("true", "1"):
                    raise ByHand("The device waits for a user. Confirm the change there.")
                await asyncio.sleep(_POLL_SECONDS)
                url = _get_pending_url(device, answer.url, _find_text(details, "URL"))
                answer = await send(device, "GET", url, login=get_login(device))
    except TimeoutError as error:
        raise ByHand(
            "The device has not finished the change yet. It may need a restart."
        ) from error
    if answer.status != 200:
        raise Failed(f"{answer.url} answers with the status {answer.status}")
    return answer


async def _put(device: Device, url: str, content: bytes) -> Answer:
    headers = {"Content-Type": "application/xml"}
    return await send(device, "PUT", url, login=get_login(device), headers=headers, content=content)


def _get_pending_url(device: Device, base: str, reference: str) -> str:
    """Return where the device tells whether it is done.

    The address contains a name that this computer may not know. Replacing it also makes sure that
    the password only goes to the device.
    """
    try:
        path = httpx.URL(base).join(reference).raw_path
    except httpx.InvalidURL as error:
        raise Failed(f"{reference!r} is not a correct URL") from error
    return str(httpx.URL(device.url("/")).copy_with(raw_path=path))


def _find_text(details: etree._Element, name: str) -> str:
    return details.findtext(f"{{*}}{name}", "").strip()


def _normalize(answer: Answer) -> bytes:
    """Return the content in a form that does not depend on how it was written."""
    parser = etree.XMLParser(resolve_entities=False, no_network=True, remove_blank_text=True)
    root = etree.fromstring(answer.body, parser)
    return etree.tostring(root, method="c14n", with_comments=False)
