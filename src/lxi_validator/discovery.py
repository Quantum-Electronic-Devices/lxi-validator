"""Checks of the discovery with mDNS and DNS-SD.

The rules are in the LXI Device Specification 1.6.2, chapter 10, and in the LXI HiSLIP Extended
Function 1.4, chapter 20.7.
"""

import asyncio
import re

from .checks import ByHand, Failed, Registry, Skipped
from .device import Device, NoAnswer
from .features import find_hislip, find_scpi_raw, find_vxi_11
from .identification import find_hislip_ports, load_document
from .mdns import Service
from .web import find_mdns_hostnames, load_page

_HTTP = "_http._tcp"
_LXI = "_lxi._tcp"
_HISLIP = "_hislip._tcp"
_SCPI_RAW = "_scpi-raw._tcp"
_VXI_11 = "_vxi-11._tcp"
# The keys of the TXT record, and where the identification document has the same value
_IDENTITY = {
    "manufacturer": "Manufacturer",
    "model": "Model",
    "serialnumber": "SerialNumber",
    "firmwareversion": "FirmwareRevision",
}
# The addresses are deprecated, but still defined
_OTHER_KEYS = {"txtvers", "address", "visaaddress"}
# Such as "colour.example.com"
_VENDOR_KEY = re.compile(r"[^.]+(\.[a-z0-9-]+)+\.[a-z0-9-]+", re.IGNORECASE)
_MAX_TXT_BYTES = 512

registry: Registry = Registry()


async def _load_services(device: Device, *types: str) -> list[Service]:
    """Return the services of these types, or all, for a check that builds on them."""
    services = [
        service for service in await device.services() if not types or service.type in types
    ]
    if not services:
        raise Skipped(f"The device does not announce {' or '.join(types) or 'any service'}")
    return services


@registry.rule("10.4.1", "The device announces itself with mDNS as _lxi._tcp")
async def _announced(device: Device) -> None:
    if not any(service.type == _LXI for service in await device.services()):
        raise Failed(
            "There is no answer. Is the device in the same network? "
            "A Docker container needs the option --network host for this."
        )


@registry.rule("10.3.1", "The device has an mDNS hostname that leads to it")
async def _hostname(device: Device) -> None:
    for service in await _load_services(device):
        if service.hostname is None:
            raise Failed(f"{service.type} has no SRV record")
        if not re.fullmatch(r"[^.]+\.local\.", service.hostname, re.IGNORECASE):
            raise Failed(f"{service.type} has the hostname {service.hostname}")
        if not service.addresses:
            raise Failed(f"The device does not answer to its hostname {service.hostname}")
        address = await device.find_address()
        if address not in service.addresses:
            addresses = ", ".join(sorted(service.addresses))
            raise Failed(f"{service.hostname} stands for {addresses}, but not for {address}")


@registry.rule("10.4.2", "All services have the same name")
async def _single_name(device: Device) -> None:
    names = {service.name for service in await _load_services(device)}
    if len(names) > 1:
        raise Failed(f"The names are {', '.join(map(repr, sorted(names)))}")


@registry.rule("10.4.3", "_http._tcp and _lxi._tcp are announced, with the identity of the device")
async def _required(device: Device) -> None:
    services = await _load_services(device)
    missing = {_HTTP, _LXI} - {service.type for service in services}
    if missing:
        raise Failed(f"The device does not announce {' and '.join(sorted(missing))}")
    await _check_identity(device, [service for service in services if service.type == _LXI])


async def _check_identity(device: Device, services: list[Service]) -> None:
    try:
        document = await load_document(device)
    except Skipped:
        document = None
    for service in services:
        for key, name in _IDENTITY.items():
            value = service.entries.get(key)
            if value is None:
                raise Failed(f"The TXT record of {service.type} has no {key}")
            wanted = document.texts(name) if document else []
            if wanted and value.strip() != wanted[0]:
                raise Failed(
                    f"{service.type} has the {key} {value!r}, "
                    f"but the identification document has {wanted[0]!r}"
                )


@registry.recommendation("10.4.3-port", "The announced port is that of HTTP, or else of HTTPS")
async def _web_port(device: Device) -> None:
    services = await _load_services(device, _HTTP, _LXI)
    try:
        await device.get(device.url("/lxi/identification", encrypted=False))
        port = device.http_port
    except NoAnswer:
        port = device.https_port
    for service in services:
        if service.port != port:
            raise Failed(f"{service.type} has the port {service.port} instead of {port}")


@registry.rule("10.4.3.1", "Every service has a TXT record")
async def _txt_record(device: Device) -> None:
    for service in await _load_services(device):
        if service.txt is None:
            raise Failed(f"{service.type} has no TXT record")


@registry.rule("10.4.3.2", "The TXT records consist of entries such as name=value")
async def _txt_entries(device: Device) -> None:
    for service in await _load_services(device):
        for entry in service.txt or ():
            # A single empty entry is the way to write an empty record
            if entry.find(b"=") < 1 and (entry or len(service.txt or ()) > 1):
                raise Failed(f"{service.type} has the entry {entry!r}")


@registry.rule("10.4.3.3", "The names in the TXT records are ASCII, and none is there twice")
async def _txt_keys(device: Device) -> None:
    for service in await _load_services(device):
        keys = [entry.partition(b"=")[0].lower() for entry in service.txt or () if entry]
        for key in keys:
            if not all(0x20 <= byte <= 0x7E for byte in key):
                raise Failed(f"{service.type} has the name {key!r}")
            if keys.count(key) > 1:
                raise Failed(f"{service.type} has the name {key!r} several times")


@registry.rule("10.4.3.6", "If a TXT record contains txtvers, it is the first entry")
async def _txtvers(device: Device) -> None:
    for service in await _load_services(device):
        if "txtvers" in list(service.entries)[1:]:
            raise Failed(f"In {service.type} it is not the first entry")


@registry.rule("10.4.3.7", "No name in the TXT records begins with LXI")
async def _reserved_keys(device: Device) -> None:
    for service in await _load_services(device):
        for key in service.entries:
            if key.startswith("lxi"):
                raise Failed(f"{service.type} has the reserved name {key}")


@registry.rule("10.4.3.8", "Other names in the TXT records end with the domain of the maker")
async def _vendor_keys(device: Device) -> None:
    for service in await _load_services(device):
        defined = {"txtvers", "path"} if service.type == _HTTP else _IDENTITY.keys() | _OTHER_KEYS
        for key in service.entries.keys() - defined:
            # Another check looks at the names that begin with LXI
            if not key.startswith("lxi") and not _VENDOR_KEY.fullmatch(key):
                raise Failed(f"{service.type} has the name {key}")


@registry.recommendation("10.4.3.9", "The TXT records are not longer than 512 bytes")
async def _txt_length(device: Device) -> None:
    for service in await _load_services(device):
        length = sum(len(entry) + 1 for entry in service.txt or ())
        if length > _MAX_TXT_BYTES:
            raise Failed(f"The one of {service.type} has {length} bytes")


@registry.recommendation("10.4.3.10", "A device with a raw SCPI port announces _scpi-raw._tcp")
async def _scpi_raw(device: Device) -> None:
    services = await _load_services(device)
    await find_scpi_raw(device)
    if not any(service.type == _SCPI_RAW for service in services):
        raise Failed("The device does not announce it")


# A device that only has the parts of VXI-11 for the discovery should not announce it
@registry.recommendation("10.1.5.1-vxi11", "A device with VXI-11 announces _vxi-11._tcp")
async def _vxi_11(device: Device) -> None:
    services = await _load_services(device)
    await find_vxi_11(device)
    if not any(service.type == _VXI_11 for service in services):
        raise Failed("The device does not announce it")


@registry.rule("10.1.5.1-vxi11-identity", "The VXI-11 service has the identity of the device")
async def _vxi_11_identity(device: Device) -> None:
    await _check_identity(device, await _load_services(device, _VXI_11))


@registry.rule("9.2.3", "The welcome page shows the hostname that the device really has")
async def _shown_hostname(device: Device) -> None:
    services = await _load_services(device)
    shown = find_mdns_hostnames(await load_page(device))
    if not shown:
        raise ByHand("The page shows no mDNS hostname. Check whether it shows one from DNS.")
    real = {(service.hostname or "").lower().rstrip(".") for service in services}
    for hostname in shown:
        if hostname.lower().rstrip(".") not in real:
            raise Failed(f"The page shows {hostname}, but mDNS has {', '.join(sorted(real))}")


@registry.rule("9.2.3.5", "The welcome page shows the name of the services as the description")
async def _shown_service_name(device: Device) -> None:
    services = await _load_services(device, _LXI)
    page = await load_page(device)
    if not any(page.shows(service.name) for service in services):
        raise Failed(f"The page does not show {services[0].name!r}")


@registry.rule("20.7.1", "A device with HiSLIP announces _hislip._tcp")
async def _hislip(device: Device) -> None:
    services = await _load_services(device)
    await find_hislip(device)
    if not any(service.type == _HISLIP for service in services):
        raise Failed("The device does not announce it")


@registry.rule("20.7.4", "The HiSLIP service has the identity of the device")
async def _hislip_identity(device: Device) -> None:
    await _check_identity(device, await _load_services(device, _HISLIP))


@registry.rule("20.7.6", "The HiSLIP service has the port that HiSLIP uses")
async def _hislip_port(device: Device) -> None:
    services = await _load_services(device, _HISLIP)
    document = await load_document(device)
    ports = find_hislip_ports(document.addresses)
    for service in services:
        if ports and service.port not in ports:
            raise Failed(f"The port is {service.port}, but the identification has {min(ports)}")
        try:
            async with asyncio.timeout(device.timeout):
                _, writer = await asyncio.open_connection(device.host, service.port)
        except OSError as error:
            raise Failed(f"Port {service.port} does not answer: {error}") from error
        writer.close()
