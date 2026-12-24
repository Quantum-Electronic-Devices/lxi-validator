"""Checks what the device does if its names are taken (LXI Device Specification 1.6.2, chapter 10).

They only run on request, because the device then has other names, and stores them.
"""

import asyncio
import re
import sys

from .checks import Failed, Registry, Skipped
from .device import Device
from .mdns import Service, occupy

# A device may need this time to notice the conflict, to choose a name and to announce it
_POLL_SECONDS = 2.0
# DNS allows 63 bytes for a name. A device may have to shorten a long one to append the number.
_LONG_NAME_BYTES = 50
_NUMBER = re.compile(r"\W*\d+\W*$")

registry: Registry = Registry()


@registry.rule("10.3.1.1", "If the hostname is taken, the device appends a number to it")
async def _hostname(device: Device) -> None:
    before, after = await _take_names(device)
    _expect_number(before.hostname, after.hostname)


@registry.rule("10.4.2.3", "If the service name is taken, the device appends a number to it")
async def _service_name(device: Device) -> None:
    before, after = await _take_names(device)
    _expect_number(before.name, after.name)


async def _take_names(device: Device) -> tuple[Service, Service]:
    """Take the names once for all checks. Return a service of the device before and after that."""
    if device.names_after_conflict is None:
        if device.conflict_seconds is None:
            raise Skipped("This gives the device other names, so it needs --name-conflicts")
        services = [service for service in await device.services() if service.hostname]
        if not services:
            raise Skipped("The device does not announce a service with a hostname")
        device.names_after_conflict = (
            services[0],
            await _wait_for_names(device, services, device.conflict_seconds),
        )
    return device.names_after_conflict


async def _wait_for_names(device: Device, services: list[Service], seconds: float) -> Service:
    """Return the first service again, as soon as both names are new or the time is over."""
    old = services[0]
    address = await device.find_address()
    async with occupy(address, services):
        print(
            f"The names of the device are taken for up to {seconds:g} seconds. If it only looks "
            "for conflicts when it starts, restart it now.",
            file=sys.stderr,
        )
        end = asyncio.get_running_loop().time() + seconds
        found = old
        while asyncio.get_running_loop().time() < end:
            await asyncio.sleep(_POLL_SECONDS)
            for service in await device.browse(old.type):
                found = service
                if service.name != old.name and service.hostname not in (None, old.hostname):
                    return service
        return found


def _expect_number(before: str | None, after: str | None) -> None:
    old, new = ((name or "").removesuffix(".local.") for name in (before, after))
    if new == old:
        raise Failed(f"The device keeps the name {old!r}")
    # The device may count on from a number that it has got before
    stems = {old.casefold(), _NUMBER.sub("", old).casefold()}
    stem = _NUMBER.sub("", new).casefold()
    is_shortened = len(old.encode()) > _LONG_NAME_BYTES and old.casefold().startswith(stem)
    if stem not in stems and not is_shortened:
        raise Failed(f"The name {old!r} becomes {new!r}")
