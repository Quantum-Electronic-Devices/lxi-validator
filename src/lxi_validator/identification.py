"""Checks of the identification document.

The rules are in the LXI API Extended Function 1.1, chapter 23, and in the LXI Device
Specification 1.6.2, chapter 10.
"""

import re
from functools import cache
from importlib import resources

from lxml import etree

from .checks import ByHand, Failed, Feature, Registry, Skipped, Unsupported
from .device import Answer, Device, NoAnswer

NAMESPACE = "http://lxistandard.org/schemas/InstrumentIdentification/2.0"
_PROBLEM_NAMESPACE = "http://lxistandard.org/schemas/LXIProblemDetails/1.0"
_XSI = "http://www.w3.org/2001/XMLSchema-instance"
_XS = "http://www.w3.org/2001/XMLSchema"

PATH = "/lxi/identification"
_SCHEMA_PATH = "/lxi/schemas/InstrumentIdentification/2.0"
_OLD_SCHEMA_PATH = "/InstrumentIdentification/2.0"

CLOCK_SYNCHRONIZATION = "LXI Clock Synchronization"
EVENT_MESSAGING = "LXI Event Messaging"
HISLIP = "LXI HiSLIP"
IPV6 = "LXI IPv6"
SECURITY = "LXI Security"
TIMESTAMPED_DATA = "LXI Timestamped Data"
TRIGGER_BUS = "LXI Wired Trigger Bus"
VXI_11 = "LXI VXI-11 Discovery and Identification"
_HISLIP_PORT = 4880
_EXTENDED_FUNCTIONS = {
    CLOCK_SYNCHRONIZATION,
    "LXI Event Log",
    EVENT_MESSAGING,
    HISLIP,
    IPV6,
    SECURITY,
    TIMESTAMPED_DATA,
    VXI_11,
    TRIGGER_BUS,
}
_HISLIP_ADDRESS = re.compile(
    r"TCPIP::(?:[^:@\s]*@)?(?:\[[^]\s]+\]|[^:\s]+)::(?P<sub_address>hislip[^:,\s]*)(?:,(?P<port>\d+))?(?:::INSTR)?",
    re.IGNORECASE,
)
_VXI_11_ADDRESS = re.compile(
    r"TCPIP::(?:\[[^]\s]+\]|[^:\s]+)::(inst\d+)(?:::INSTR)?(?![\w:,])", re.IGNORECASE
)
_RAW_ADDRESS = re.compile(r"TCPIP::(?:\[[^]\s]+\]|[^:\s]+)::(\d+)::SOCKET", re.IGNORECASE)
# The validator has checks of them
# Programs only reach the event log with the driver
_CHECKED_FUNCTIONS = _EXTENDED_FUNCTIONS - {"LXI Event Log"}

registry: Registry = Registry()


class Document:
    """The identification document of the device."""

    def __init__(self, root: etree._Element) -> None:
        self.root = root

    def texts(self, path: str) -> list[str]:
        """Return the texts of all elements at a path, such as Interface/IPAddress."""
        steps = "/".join(f"{{{NAMESPACE}}}{step}" for step in path.split("/"))
        texts = [(element.text or "").strip() for element in self.root.iterfind(steps)]
        return [text for text in texts if text]

    @property
    def addresses(self) -> str:
        """The VISA addresses, one per line."""
        return "\n".join(self.texts("Interface/InstrumentAddressString"))

    @property
    def functions(self) -> dict[str, etree._Element]:
        """The extended functions that the device declares, by their names."""
        path = f"{{{NAMESPACE}}}LXIExtendedFunctions/{{{NAMESPACE}}}Function"
        return {
            element.get("FunctionName", "").strip(): element for element in self.root.iterfind(path)
        }

    @property
    def own_names(self) -> list[str]:
        """The names and addresses of the device itself."""
        return self.texts("Interface/Hostname") + self.texts("Interface/IPAddress")


async def load_document(device: Device) -> Document:
    """Return the document for a check that builds on it, or skip that check."""
    try:
        return Document(parse_xml((await _get(device, PATH)).body))
    except Failed as error:
        raise Skipped("There is no readable identification document") from error


@registry.rule("23.10.7", "The identification document is available and valid")
async def _document(device: Device) -> None:
    root = parse_xml((await _get(device, PATH)).body)
    validate_xml(root, "InstrumentIdentification-2.0.xsd")


@registry.rule("23.10.7.1", "The identification document has the content type text/xml")
async def _content_type(device: Device) -> None:
    await load_document(device)
    content_type = (await _get(device, PATH)).content_type
    if content_type != "text/xml":
        raise Failed(f"The content type is {content_type or 'missing'}")


@registry.rule("23.10.7.2", "The identification document links to its schema on the device")
async def _schema_location(device: Device) -> None:
    document = await load_document(device)
    entries = document.root.get(f"{{{_XSI}}}schemaLocation", "").split()
    location = dict(zip(entries[::2], entries[1::2], strict=False)).get(NAMESPACE)
    if location is None:
        raise Failed(f"xsi:schemaLocation has no entry for {NAMESPACE}")
    url = device.localize(location, document.own_names)
    if url is None:
        raise Failed(f"{location} is not an absolute address of this device")
    check_schema(await get_url(device, url))


@registry.rule("23.10.7-old-path", "The schema is also available where older clients look for it")
async def _old_schema_path(device: Device) -> None:
    check_schema(await _get(device, _OLD_SCHEMA_PATH))


@registry.rule("23.10.6.3", "The schema is available below /lxi/schemas")
async def _schema_path(device: Device) -> None:
    check_schema(await _get(device, _SCHEMA_PATH))


@registry.rule("23.10.1", "A device with HTTP offers the identification document there as well")
async def _without_encryption(device: Device) -> None:
    await load_document(device)
    url = device.url(PATH, encrypted=False)
    try:
        answer = await device.get(url)
    except NoAnswer as error:
        raise Skipped(f"The device does not use HTTP: {error}") from error
    if answer.status != 200:
        raise Failed(f"{url} answers with the status {answer.status}")
    parse_xml(answer.body)


@registry.rule("23.10.4.3", "A method that is not allowed gets the status 405")
async def _method_not_allowed(device: Device) -> None:
    await load_document(device)
    answer = await _post(device)
    if answer.status != 405:
        raise Failed(f"POST {PATH} answers with the status {answer.status}")


@registry.rule("23.10.4.4", "An error comes with an LXIProblemDetails document")
async def _problem_details(device: Device) -> None:
    await load_document(device)
    answer = await _post(device)
    if not 400 <= answer.status < 500:
        raise Skipped(f"POST {PATH} is not an error for this device")
    check_problem(answer)


def check_problem(answer: Answer) -> None:
    """Raise Failed if an error does not come with an LXIProblemDetails document."""
    if answer.content_type != "application/xml":
        raise Failed(
            f"The error {answer.status} has the content type {answer.content_type or 'missing'} "
            "instead of application/xml"
        )
    root = parse_xml(answer.body)
    if root.tag != f"{{{_PROBLEM_NAMESPACE}}}LXIProblemDetails":
        raise Failed(f"The error {answer.status} contains the element {root.tag}")
    validate_xml(root, "LXIProblemDetails-1.0.xsd")


@registry.rule("23.11.1.1-1", "The document describes at least one LXI network interface")
async def _interface(device: Device) -> None:
    document = await load_document(device)
    interfaces = document.root.iterfind(f"{{{NAMESPACE}}}Interface")
    if not any(interface.get("InterfaceType") == "LXI" for interface in interfaces):
        raise Failed("There is no Interface element with the InterfaceType LXI")


@registry.rule("23.11.1.1-3", "The document contains the LXI version")
async def _lxi_version(device: Device) -> None:
    document = await load_document(device)
    versions = document.texts("LXIVersion")
    if not versions:
        raise Failed("The element LXIVersion is missing or empty")
    if not re.fullmatch(r"\d+(\.\d+)+", versions[0]):
        raise Failed(f"{versions[0]} is not a version number")


@registry.rule("10.2.5", "The extended functions have their official names and a version")
async def _extended_functions(device: Device) -> None:
    document = await load_document(device)
    # Another check looks at LXI API
    for name, element in document.functions.items():
        if name not in _EXTENDED_FUNCTIONS | {"LXI API"}:
            raise Failed(f"LXI does not define the extended function {name!r}")
        version = element.get("Version", "")
        if not re.fullmatch(r"\d+(\.\d+)+", version):
            raise Failed(f"{name} has the version {version!r}")


@registry.rule("10.2.5-other", "The extended functions that the validator does not know also work")
async def _other_functions(device: Device) -> None:
    others = sorted((await load_document(device)).functions.keys() - _CHECKED_FUNCTIONS)
    if others:
        raise ByHand(f"The validator has no checks of {', '.join(others)}")


@registry.rule("23.7", "The document does not list LXI API as an extended function")
async def _no_lxi_api(device: Device) -> None:
    if "LXI API" in (await load_document(device)).functions:
        raise Failed("LXI API is listed, but it is only a part of the other functions")


@registry.rule("20.9.1", "The document contains a HiSLIP address")
async def _hislip_address(device: Device) -> None:
    document = await _load_document_with_hislip(device)
    if not find_hislip_ports(document.addresses):
        raise Failed("No InstrumentAddressString has the form TCPIP::<host>::hislip0::INSTR")


@registry.rule("20.9.2", "The document contains the HiSLIP port if it is not the usual one")
async def _hislip_port(device: Device) -> None:
    document = await _load_document_with_hislip(device)
    unusual = find_hislip_ports(document.addresses) - {_HISLIP_PORT}
    element = document.functions[HISLIP].findtext(f"{{{NAMESPACE}}}Port", "").strip()
    if unusual and element not in map(str, unusual):
        raise Failed(f"{HISLIP} uses port {unusual.pop()}, but its Port element is {element!r}")


async def _load_document_with_hislip(device: Device) -> Document:
    document = await load_document(device)
    if HISLIP not in document.functions:
        raise Unsupported(Feature.HISLIP, f"The device does not declare {HISLIP}")
    return document


def find_hislip_addresses(text: str) -> list[tuple[str, int]]:
    """Return the sub-addresses and ports of all HiSLIP addresses in a text."""
    return [
        (match["sub_address"], int(match["port"] or _HISLIP_PORT))
        for match in _HISLIP_ADDRESS.finditer(text)
    ]


def find_hislip_ports(text: str) -> set[int]:
    """Return the ports of all HiSLIP addresses in a text."""
    return {port for _, port in find_hislip_addresses(text)}


def find_vxi_11_names(text: str) -> list[str]:
    """Return the names behind the hosts of all VXI-11 addresses in a text, such as inst0."""
    return _VXI_11_ADDRESS.findall(text)


def find_raw_ports(text: str) -> list[int]:
    """Return the ports of all raw SCPI addresses in a text."""
    return [int(port) for port in _RAW_ADDRESS.findall(text)]


async def _get(device: Device, path: str) -> Answer:
    return await get_url(device, device.url(path))


async def get_url(device: Device, url: str) -> Answer:
    try:
        answer = await device.get(url)
    except NoAnswer as error:
        raise Failed(str(error)) from error
    if answer.status != 200:
        raise Failed(f"{url} answers with the status {answer.status}")
    return answer


async def _post(device: Device) -> Answer:
    try:
        return await device.request("POST", device.url(PATH))
    except NoAnswer as error:
        raise Failed(str(error)) from error


def parse_xml(body: bytes) -> etree._Element:
    # The document comes from outside, so it must not make the parser load anything else
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    try:
        return etree.fromstring(body, parser)
    except etree.XMLSyntaxError as error:
        raise Failed(f"This is not XML: {error}") from error


def check_schema(answer: Answer, namespace: str = NAMESPACE) -> None:
    root = parse_xml(answer.body)
    if root.tag != f"{{{_XS}}}schema" or root.get("targetNamespace") != namespace:
        raise Failed(f"{answer.url} is not the schema for {namespace}")


def validate_xml(root: etree._Element, schema_name: str) -> None:
    schema = _load_schema(schema_name)
    if not schema.validate(root):
        raise Failed("\n".join(f"Line {error.line}: {error.message}" for error in schema.error_log))  # type: ignore[attr-defined]


@cache
def _load_schema(name: str) -> etree.XMLSchema:
    path = resources.files("lxi_validator") / "schemas" / name
    return etree.XMLSchema(etree.fromstring(path.read_bytes()))
