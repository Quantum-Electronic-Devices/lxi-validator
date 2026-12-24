"""Checks of devices that declare LXI IPv6 (LXI IPv6 Extended Function 2.1, chapter 21).

What a device does with other settings or with a router can only be checked by hand.
"""

import asyncio
import errno
import ipaddress
import re
import socket

from .api import COMMON, require_api
from .checks import ByHand, Failed, Feature, Registry, Skipped
from .device import Device, insecure_context
from .features import find_hislip, find_scpi_raw, require_function
from .identification import HISLIP, IPV6, PATH, load_document
from .mdns import find_ipv6_addresses, find_over_ipv6
from .settings import check_fields
from .web import Page, load_page, report_missing

_FIELDS = {
    "the IPv6 address": r"ipv6",
    "the prefix length": r"prefix",
    "the default gateway": r"gateway|router",
    "the DNS servers": r"\bdns\b|name\s*servers?",
}
_IPV6_LINK = re.compile(r"ipv6", re.IGNORECASE)
_ADDRESS = re.compile(r"[0-9a-f:]*:[0-9a-f:.]*", re.IGNORECASE)
# This computer has no IPv6, or no way to the network of the device
_NO_IPV6 = {errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, errno.ENETUNREACH}

registry: Registry = Registry()


def _parse(text: str) -> ipaddress.IPv6Address | None:
    try:
        return ipaddress.IPv6Address(text)
    except ValueError:
        return None


async def _find_addresses(device: Device) -> list[ipaddress.IPv6Address]:
    """Return the addresses in the identification document, those with a wide reach first."""
    await require_function(device, Feature.IPV6, IPV6)
    texts = (await load_document(device)).texts("Interface/IPAddress")
    addresses = [address for text in texts if (address := _parse(text)) is not None]
    return sorted(addresses, key=lambda address: address.is_link_local)


@registry.rule("21.14", "The identification document contains the IPv6 addresses")
async def _document(device: Device) -> None:
    if not await _find_addresses(device):
        raise Failed("No Interface element has an IPAddress of IPv6")


def _find_shown(page: Page) -> set[ipaddress.IPv6Address]:
    texts = _ADDRESS.findall(page.text)
    return {address for text in texts if (address := _parse(text)) is not None}


@registry.rule("21.11.3", "The welcome page shows the IPv6 addresses")
async def _welcome_page(device: Device) -> None:
    addresses = await _find_addresses(device)
    page = await load_page(device)
    shown = _find_shown(page)
    missing = []
    if not any(address.is_link_local for address in shown):
        missing.append("the link-local address")
    stable = {address for address in addresses if not address.is_link_local}
    if stable and not stable & shown:
        missing.append(f"one of {', '.join(map(str, stable))}")
    report_missing(page, missing)


@registry.recommendation("21.4.3", "The device also announces its IPv6 addresses over IPv4")
async def _mdns(device: Device) -> None:
    await require_function(device, Feature.IPV6, IPV6)
    hostnames = {service.hostname for service in await device.services()} - {None}
    address = await device.find_address()
    for hostname in hostnames:
        if hostname and await find_ipv6_addresses(address, hostname):
            return
    raise Failed("mDNS has no AAAA record for the hostname")


@registry.rule("21.11.6", "The LAN configuration has the settings for IPv6")
async def _settings(device: Device) -> None:
    await require_function(device, Feature.IPV6, IPV6)
    await check_fields(device, _FIELDS, _IPV6_LINK)


@registry.rule("21.2.10", "The privacy mode of IPv6 can be turned on and off")
async def _privacy(device: Device) -> None:
    await require_function(device, Feature.IPV6, IPV6)
    await check_fields(device, {"the privacy mode": r"privacy|temporary\s+address"}, _IPV6_LINK)


@registry.rule("21.11.7", "IPv4 and IPv6 can be turned off")
async def _switch(device: Device) -> None:
    await require_function(device, Feature.IPV6, IPV6)
    fields = {"a way to turn IPv4 or IPv6 off": r"\b(dis|en)abled?\b|\boff\b"}
    await check_fields(device, fields, _IPV6_LINK)


@registry.rule("21.4.2", "mDNS also works over IPv6")
async def _mdns_over_ipv6(device: Device) -> None:
    addresses = await _find_addresses(device)
    hostnames = {service.hostname for service in await device.services()} - {None}
    for hostname in hostnames:
        if hostname and await find_over_ipv6(set(map(str, addresses)), hostname):
            return
    # A device that also has IPv4 may send everything over it
    raise ByHand("There is no answer over IPv6. Check that there is one in a network without IPv4.")


@registry.rule("21.11.1", "The welcome page is available over IPv6")
async def _welcome_page_over_ipv6(device: Device) -> None:
    await _get(device, "/lxi")


@registry.rule("21.1.6", "The identification document is available over IPv6")
async def _document_over_ipv6(device: Device) -> None:
    await _get(device, PATH)


@registry.rule("21.1.6-api", "The LXI API is available over IPv6")
async def _api_over_ipv6(device: Device) -> None:
    await _find_addresses(device)
    await require_api(device)
    await _get(device, COMMON.public_path)


async def _get(device: Device, path: str) -> None:
    reader, writer = await _connect(device, device.https_port, encrypted=True)
    try:
        async with asyncio.timeout(device.timeout):
            writer.write(
                f"GET {path} HTTP/1.1\r\nHost: {device.host}\r\nConnection: close\r\n\r\n".encode()
            )
            status = await reader.readline()
    except (OSError, ValueError) as error:
        raise Failed(f"The web server does not answer: {str(error) or 'timeout'}") from error
    finally:
        writer.close()
    if not re.match(rb"HTTP/1\.1 200\b", status):
        raise Failed(f"The web server answers {status.decode('latin-1').strip()!r}")


@registry.rule("21.1.3", "The device can be controlled over IPv6")
async def _control(device: Device) -> None:
    await require_function(device, Feature.IPV6, IPV6)
    ports = []
    try:
        ports.append((await find_hislip(device))[1])
    except Skipped:
        pass
    try:
        ports.append(await find_scpi_raw(device))
    except Skipped:
        pass
    if not ports:
        raise ByHand("Check that the device can be controlled over IPv6 with its own protocol")
    faults = []
    for port in ports:
        try:
            _, writer = await _connect(device, port)
        except Failed as error:
            faults.append(error)
        else:
            writer.close()
            return
    raise faults[-1]


@registry.rule("21.1.7", "HiSLIP is available over IPv6")
async def _hislip(device: Device) -> None:
    await require_function(device, Feature.IPV6, IPV6)
    await require_function(device, Feature.HISLIP, HISLIP)
    _, port = await find_hislip(device)
    _, writer = await _connect(device, port)
    writer.close()


async def find_hosts(device: Device) -> list[str]:
    """Return an IPv6 address of the device, with each network interface if it needs one."""
    addresses = await _find_addresses(device)
    if not addresses:
        raise Failed("The identification document has no IPv6 address")
    address = addresses[0]
    if address.is_link_local:
        # Such an address exists in every network, so it needs the name of the right one
        return [f"{address}%{name}" for _, name in socket.if_nameindex()]
    return [str(address)]


async def _connect(
    device: Device, port: int, *, encrypted: bool = False
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    hosts = await find_hosts(device)
    address = hosts[0].partition("%")[0]
    errors = []
    for host in hosts:
        try:
            async with asyncio.timeout(device.timeout):
                context = insecure_context() if encrypted else None
                return await asyncio.open_connection(host, port, ssl=context)
        except OSError as error:
            errors.append(error)
    if all(error.errno in _NO_IPV6 or isinstance(error, socket.gaierror) for error in errors):
        raise ByHand(f"This computer can't reach {address}, so check port {port} from another one")
    reasons = {str(error) or "timeout" for error in errors if error.errno not in _NO_IPV6}
    raise Failed(f"There is no connection to {address}, port {port}: {'; '.join(sorted(reasons))}")
