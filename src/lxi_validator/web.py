"""Checks of the web server and the welcome page (LXI Device Specification 1.6.2, chapter 9)."""

import asyncio
import re
import ssl
import warnings
from collections.abc import Iterator
from xml.etree.ElementTree import Element

import html5lib
from html5lib.constants import E as HTML_ERRORS

from .checks import ByHand, Failed, Registry, Skipped
from .device import HTTPS_PORT, Answer, Device, NoAnswer, insecure_context
from .features import find_hislip
from .identification import find_hislip_ports, load_document

_PATH = "/lxi"
_MAX_SHOWN_ERRORS = 5
_MAC_ADDRESS = re.compile(r"\b[0-9A-F]{2}([-:])(?:[0-9A-F]{2}\1){4}[0-9A-F]{2}\b", re.IGNORECASE)
_IPV4_ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
SETTINGS = re.compile(r"\b(lan|network|ip|config\w*|settings?)\b", re.IGNORECASE)

registry: Registry = Registry()


class Page:
    """A web page, as a browser would show it."""

    def __init__(self, answer: Answer) -> None:
        self.url: str = answer.url
        parser = html5lib.HTMLParser(namespaceHTMLElements=False)
        self.root: Element = parser.parse(answer.body, transport_encoding=answer.charset)
        self.errors: list[str] = [
            f"Line {position[0]}: {HTML_ERRORS[code] % values}"
            for position, code, values in parser.errors
        ]
        self.title: str = " ".join(self.root.findtext("head/title", "").split())
        body = self.root.find("body")
        # One line for each piece of text, so that neighbouring table cells stay apart
        self.text: str = "" if body is None else "\n".join(_texts(body))

    def has(self, *tags: str) -> bool:
        return any(self.root.find(f".//{tag}") is not None for tag in tags)

    def shows(self, value: str) -> bool:
        """Return whether the value is visible, and not only as a part of something longer."""
        words = r"\s+".join(map(re.escape, value.split()))
        return re.search(rf"(?<!\w){words}(?!\w)", self.text) is not None

    @property
    def has_pictures(self) -> bool:
        """Whether there is a picture, or something that could load one."""
        if self.has("img", "svg", "object", "embed", "script", "link[@rel='stylesheet']", "frame"):
            return True
        styles = [element.text or "" for element in self.root.iter("style")]
        styles += [element.get("style", "") for element in self.root.iter()]
        return any("url(" in style for style in styles)

    @property
    def asks_for_password(self) -> bool:
        return self.has("input[@type='password']")

    @property
    def links(self) -> list[tuple[str, str]]:
        """What the links say, and where they go."""
        return [
            (" ".join(_texts(element)), href)
            for element in self.root.iter("a")
            if (href := element.get("href"))
        ]

    @property
    def controls(self) -> list[str]:
        """What the links and buttons say, and where the links go."""
        controls = []
        for element in self.root.iter():
            if element.tag in ("a", "button") or (
                element.tag == "input" and element.get("type") in ("button", "submit")
            ):
                words = (*_texts(element), element.get("href", ""), element.get("value", ""))
                controls.append(" ".join(words))
        return controls


def _texts(element: Element) -> Iterator[str]:
    if element.tag in ("script", "style", "template"):
        return
    # In a comment, this is a function
    tag: object = element.tag
    if isinstance(tag, str) and element.text and element.text.strip():
        yield " ".join(element.text.split())
    for child in element:
        yield from _texts(child)
        if child.tail and child.tail.strip():
            yield " ".join(child.tail.split())


async def _get_page(device: Device) -> Page:
    url = device.url(_PATH)
    try:
        answer = await device.get(url)
    except NoAnswer as error:
        raise Failed(str(error)) from error
    if answer.status != 200:
        raise Failed(f"{url} answers with the status {answer.status}")
    if answer.content_type not in ("text/html", "application/xhtml+xml"):
        raise Failed(f"{url} has the content type {answer.content_type or 'missing'}")
    return Page(answer)


async def load_page(device: Device) -> Page:
    """Return the welcome page for a check that builds on it, or skip that check."""
    try:
        return await _get_page(device)
    except Failed as error:
        raise Skipped("There is no welcome page") from error


def report_missing(page: Page, missing: list[str]) -> None:
    if not missing:
        return
    message = f"The page does not show: {', '.join(missing)}"
    if page.has("script", "frame", "iframe"):
        raise ByHand(f"{message}. A script or a frame may add it in a browser.")
    raise Failed(message)


async def find_accepted_tls(device: Device, context: ssl.SSLContext) -> ssl.SSLObject | None:
    """Return what the web server agrees to with this context, or None if it refuses."""
    try:
        async with asyncio.timeout(device.timeout):
            _, writer = await asyncio.open_connection(device.host, device.https_port, ssl=context)
    except ssl.SSLError as error:
        if error.reason in ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE"):
            raise Skipped("This computer can't use what the check needs itself") from error
        return None
    except TimeoutError as error:
        raise Failed("The web server does not react to a client with old encryption") from error
    except OSError:
        # The device ended the connection
        return None
    tls: ssl.SSLObject = writer.get_extra_info("ssl_object")
    writer.close()
    return tls


@registry.rule("9.1-http", "The web server uses HTTP/1.1")
async def _http_version(device: Device) -> None:
    try:
        answer = await device.get(device.url(_PATH))
    except NoAnswer as error:
        raise Failed(str(error)) from error
    if answer.http_version != "HTTP/1.1":
        raise Failed(f"The web server answers with {answer.http_version}")


@registry.rule("9.1-tls", "The web server refuses versions of TLS before 1.2")
async def _old_tls(device: Device) -> None:
    await load_page(device)
    context = insecure_context()
    # OpenSSL offers the old versions only at its lowest security level
    context.set_ciphers("ALL:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = ssl.TLSVersion.TLSv1_1
    tls = await find_accepted_tls(device, context)
    if tls is not None:
        raise Failed(f"The web server accepts {tls.version()}")


@registry.rule("9.1-html", "The welcome page is correct HTML")
async def _html(device: Device) -> None:
    errors = (await load_page(device)).errors
    if errors:
        shown = errors[:_MAX_SHOWN_ERRORS]
        if len(errors) > len(shown):
            shown.append(f"and {len(errors) - len(shown)} more")
        raise Failed("\n".join(shown))


@registry.recommendation("9.1.3", "The web server offers HTTP/2")
async def _http2(device: Device) -> None:
    await load_page(device)
    try:
        answer = await device.request("GET", device.url(_PATH), http2=True)
    except NoAnswer as error:
        raise Failed(str(error)) from error
    if answer.http_version != "HTTP/2":
        raise Failed(f"The web server answers with {answer.http_version}")


@registry.rule("9.1.4", "The web server uses HTTPS on port 443")
async def _port(device: Device) -> None:
    if device.https_port != HTTPS_PORT:
        raise Skipped(f"The validator was told to use port {device.https_port}")
    try:
        await device.get(device.url(_PATH))
    except NoAnswer as error:
        raise Failed(str(error)) from error


@registry.rule("9.1.7", "The welcome page is available at /lxi")
async def _alias(device: Device) -> None:
    await _get_page(device)


@registry.rule("9.2", "The welcome page shows what the device is")
async def _items(device: Device) -> None:
    page = await load_page(device)
    document = await load_document(device)
    missing = [
        f"{name} {value}"
        for name in ("Manufacturer", "Model", "SerialNumber", "FirmwareRevision")
        for value in document.texts(name)
        if not page.shows(value)
    ]
    missing += [
        label for label in ("Description", "Hostname") if label.lower() not in _squeeze(page.text)
    ]
    if not _MAC_ADDRESS.search(page.text):
        missing.append("MAC address")
    addresses = document.texts("Interface/IPAddress")
    if not (any(map(page.shows, addresses)) if addresses else _IPV4_ADDRESS.search(page.text)):
        missing.append("IP address")
    report_missing(page, missing)


def _squeeze(text: str) -> str:
    """Make "Host Name" and "hostname" the same."""
    return re.sub(r"[\s_-]", "", text).lower()


@registry.rule("1.4.6", "The welcome page shows the LXI version and the extended functions")
async def _functions(device: Device) -> None:
    page = await load_page(device)
    document = await load_document(device)
    missing = [f"LXI version {version}" for version in document.texts("LXIVersion")]
    missing = [text for text in missing if not page.shows(text.rpartition(" ")[2])]
    missing += [name for name in document.functions if name != "LXI API" and not page.shows(name)]
    report_missing(page, missing)


@registry.rule("9.2.1", "The welcome page shows a VISA address without a board number")
async def _visa_address(device: Device) -> None:
    page = await load_page(device)
    boards = re.findall(r"\bTCPIP(\d*)::\S+", page.text, re.IGNORECASE)
    if not boards:
        report_missing(page, ["an address such as TCPIP::<host>::INSTR"])
    if any(boards):
        raise Failed("The number after TCPIP must be missing, because only the client knows it")


@registry.recommendation("9.2.2", "The title of the page has the form LXI – Manufacturer-Model")
async def _title(device: Device) -> None:
    page = await load_page(device)
    document = await load_document(device)
    name = "-".join(document.texts("Manufacturer")[:1] + document.texts("Model")[:1])
    if not re.match(rf"LXI\s*[-–—]\s*{re.escape(name)}", page.title):
        raise Failed(f"The title is {page.title!r}")


def find_mdns_hostnames(page: Page) -> list[str]:
    """Return the hostnames, but not those inside of VISA addresses, URLs and email addresses."""
    return re.findall(r"(?<![\w:/@.-])[\w-]+\.local\b(?!::|[:/]\S|\.\w)\.?", page.text)


@registry.rule("9.2.3.3", "The welcome page shows an mDNS hostname with .local. at its end")
async def _mdns_hostname(device: Device) -> None:
    page = await load_page(device)
    hostnames = find_mdns_hostnames(page)
    if not hostnames:
        raise Skipped("The page shows no mDNS hostname")
    for hostname in hostnames:
        if not hostname.endswith("."):
            raise Failed(f"The page shows {hostname} instead of {hostname}.")


@registry.rule("9.3", "The web page can make the device identify itself")
async def _identify(device: Device) -> None:
    page = await load_page(device)
    if not page.controls and not page.has("script", "frame", "iframe"):
        raise Failed("The welcome page has no links or buttons, so there is no way to do this")
    raise ByHand("Turn on the identification on the web page and look at the LAN status indicator")


@registry.rule("9.4", "The welcome page links to the LAN configuration")
async def _settings_link(device: Device) -> None:
    page = await load_page(device)
    if any(map(SETTINGS.search, page.controls)):
        return
    if page.controls or page.has("script", "frame", "iframe"):
        raise ByHand("No link names the LAN configuration. Check whether it is easy to find.")
    raise Failed("The welcome page has no links or buttons")


@registry.rule("9.9", "The welcome page shows the LXI logo")
async def _logo(device: Device) -> None:
    page = await load_page(device)
    if not page.has_pictures:
        raise Failed("The welcome page has no pictures")
    raise ByHand("Check that the page shows the LXI logo")


@registry.rule("23.6", "The welcome page does not list LXI API as an extended function")
async def _no_lxi_api(device: Device) -> None:
    page = await load_page(device)
    if page.shows("LXI API"):
        raise Failed("The page mentions LXI API")


@registry.rule("20.8.2", "The welcome page shows a HiSLIP address")
async def _hislip_address(device: Device) -> None:
    page = await load_page(device)
    await find_hislip(device)
    if not find_hislip_ports(page.text):
        report_missing(page, ["an address such as TCPIP::<host>::hislip0::INSTR"])
