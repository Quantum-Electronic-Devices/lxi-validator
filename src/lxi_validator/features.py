"""The optional features, and how a device claims to have one of them.

A check of an optional feature is skipped if the device does not claim to have it. If it does, the
feature has to work.
"""

from .checks import Feature, Skipped, Unsupported
from .device import Device
from .identification import HISLIP, Document, find_hislip_addresses, find_raw_ports, load_document

_DEFAULT_HISLIP_ADDRESS = ("hislip0", 4880)


async def find_hislip(device: Device) -> tuple[str, int]:
    """Return the sub-address and the port of HiSLIP, if the device claims to have it."""
    document = await _find_document(device)
    addresses = find_hislip_addresses(document.addresses) if document else []
    if addresses:
        return addresses[0]
    sub_address, port = _DEFAULT_HISLIP_ADDRESS
    for service in await device.services():
        if service.type == "_hislip._tcp":
            return sub_address, service.port or port
    if document is None or HISLIP not in document.functions:
        raise Unsupported(Feature.HISLIP, "The device does not claim to have HiSLIP")
    return sub_address, port


async def find_scpi_raw(device: Device) -> int:
    """Return the raw SCPI port, if the device claims to have one."""
    document = await _find_document(device)
    if document and (ports := find_raw_ports(document.addresses)):
        return ports[0]
    for service in await device.services():
        if service.type == "_scpi-raw._tcp" and service.port:
            return service.port
    raise Unsupported(Feature.SCPI_RAW, "The device does not claim to have a raw SCPI port")


async def require_function(device: Device, feature: Feature, name: str) -> None:
    """Skip the check if the device does not declare this extended function."""
    if name not in (await load_document(device)).functions:
        raise Unsupported(feature, f"The device does not declare {name}")


async def _find_document(device: Device) -> Document | None:
    try:
        return await load_document(device)
    except Skipped:
        return None
