"""Checks of the page for the LAN configuration (LXI Device Specification 1.6.2, chapters 9.5 and
9.8).

They only read the page, and change nothing.
"""

import re
from urllib.parse import urljoin

import httpx

from .checks import ByHand, Failed, Registry, Skipped
from .device import Answer, Device, NoAnswer
from .identification import load_document
from .web import SETTINGS, Page, load_page, report_missing

# How a page can name the settings that LXI requires
_FIELDS = {
    "the hostname": r"host\s*-?name",
    "the description": r"description",
    "the TCP/IP configuration mode": r"dhcp|automatic|configuration\s+mode",
    "the static IP address": r"\bip(v4)?\s*-?address",
    "the subnet mask": r"subnet|netmask|network\s+mask",
    "the default gateway": r"gateway",
    "the DNS servers": r"\bdns\b|name\s*servers?",
}
# Names that fit the LAN configuration better than just "Settings"
_LAN = re.compile(r"\b(lan|network|ip)\b", re.IGNORECASE)

registry: Registry = Registry()


async def _find_page(
    device: Device,
    preferred_link: re.Pattern[str] = _LAN,
    possible_link: re.Pattern[str] = SETTINGS,
) -> str:
    """Return the address of the page that the welcome page names as this configuration."""
    page = await load_page(device)
    links = [link for link in page.links if possible_link.search(" ".join(link))]
    # The sort is stable, so the first one of the same kind stays the first
    for pattern in (_LAN, preferred_link):
        links.sort(key=lambda link: pattern.search(" ".join(link)) is None)
    try:
        own_names = (await load_document(device)).own_names
    except Skipped:
        own_names = []
    for _, target in links:
        url = device.localize(urljoin(page.url, target), own_names)
        if url is not None and url.partition("#")[0] != page.url.partition("#")[0]:
            return url
    raise Skipped("No link on the welcome page names this configuration")


async def _get(device: Device, url: str) -> Answer:
    try:
        answer = await device.get(url)
    except NoAnswer as error:
        raise Failed(str(error)) from error
    if answer.status not in (200, 401, 403):
        raise Failed(f"{url} answers with the status {answer.status}")
    return answer


@registry.rule("9.8", "The LAN configuration is protected with a password")
async def _password(device: Device) -> None:
    url = await _find_page(device)
    answers = [await _get(device, url)]
    path = httpx.URL(url).raw_path.decode("ascii")
    try:
        answers.append(await device.get(device.url(path, encrypted=False)))
    except NoAnswer:
        # The device does not have to offer HTTP
        pass
    for answer in answers:
        if answer.status == 200 and not Page(answer).asks_for_password:
            raise ByHand(
                f"{answer.url} is visible without a password. Check that nobody can change "
                "settings without one."
            )


@registry.rule("9.8.1", "The device does not accept a blank password")
async def _blank_password(device: Device) -> None:
    url = await _find_page(device)
    answer = await _get(device, url)
    if not answer.has_basic_login:
        raise ByHand("Try to log in to the LAN configuration without a password")
    for user in dict.fromkeys((device.user, "")):
        try:
            answer = await device.request("GET", url, login=(user, ""))
        except NoAnswer as error:
            raise Failed(str(error)) from error
        if answer.status == 200:
            raise Failed(f"The user {user!r} can log in with a blank password")


@registry.rule("9.5", "The LAN configuration has the settings that LXI requires")
async def _settings(device: Device) -> None:
    await check_fields(device, _FIELDS)


async def check_fields(
    device: Device,
    fields: dict[str, str],
    preferred_link: re.Pattern[str] = _LAN,
    possible_link: re.Pattern[str] = SETTINGS,
) -> None:
    """Look for settings on the page with such a link, and log in if this is needed.

    The keys of the fields say what the settings are, and the values are regular expressions for how
    a page can name them.
    """
    url = await _find_page(device, preferred_link, possible_link)
    answer = await _get(device, url)
    if answer.has_basic_login:
        if not device.password:
            raise Skipped("This needs the password, in the variable LXI_VALIDATOR_PASSWORD")
        if httpx.URL(url).scheme != "https":
            raise Failed(f"{url} asks for the password without encryption")
        try:
            answer = await device.request("GET", url, login=(device.user, device.password))
        except NoAnswer as error:
            raise Failed(str(error)) from error
    page = Page(answer)
    if answer.status != 200 or page.asks_for_password:
        if answer.has_basic_login:
            raise Failed(f"The device refuses the user {device.user!r} with the given password")
        raise ByHand(f"Log in, and check that the page has {', '.join(fields)}")
    report_missing(
        page,
        [
            name
            for name, pattern in fields.items()
            if not re.search(pattern, page.text, re.IGNORECASE)
        ],
    )
