"""Checks of the functions that synchronize devices: LXI Clock Synchronization 1.1, LXI Event
Messaging 1.1, LXI Wired Trigger Bus 1.1 and LXI Timestamped Data 1.0.

They only look at what the network shows. The signals and the driver need other tests.
"""

import asyncio
import re

from .checks import Failed, Feature, Registry, Skipped
from .device import Device
from .features import require_function
from .identification import (
    CLOCK_SYNCHRONIZATION,
    EVENT_MESSAGING,
    TIMESTAMPED_DATA,
    TRIGGER_BUS,
    load_document,
)
from .settings import check_fields
from .web import load_page, report_missing

_EVENT_PORT = 5044
_CONNECTIONS = 8
"""LXI requires as many at the same time."""
_SETTLING_SECONDS = 0.5

_LINK = re.compile(r"sync|1588|\bptp\b|\bevents?\b|trigger", re.IGNORECASE)
_CLOCK_LINK = re.compile(r"1588|\bptp\b|clock", re.IGNORECASE)
_EVENT_LINK = re.compile(r"event", re.IGNORECASE)
_TRIGGER_LINK = re.compile(r"trigger|\bwtb\b", re.IGNORECASE)
_CLOCK_FIELDS = {
    "the grandmaster clock": r"grand\s*master\s+clock",
    "the parent clock": r"parent\s+clock",
    "the state": r"\bstate\b",
    "the PTP time": r"\bptp\s+time",
    "the traceability to UTC": r"traceability",
    "the observed variance of the parent clock": r"variance",
    "the source of the time": r"source\s+of\s+time|time\s+source",
    "the IEEE 1588 domain": r"\bdomain\b",
    "the IEEE 1588 version": r"\bversion\b",
}

registry: Registry = Registry()


@registry.rule("9.4-sync", "The welcome page links to the sync configuration")
async def _link(device: Device) -> None:
    functions = (await load_document(device)).functions
    if not functions.keys() & {CLOCK_SYNCHRONIZATION, EVENT_MESSAGING, TRIGGER_BUS}:
        raise Skipped("The device declares no function that needs this page")
    page = await load_page(device)
    if not any(map(_LINK.search, page.controls)):
        report_missing(page, ["a link to the sync configuration"])


@registry.rule("3.2.13.1", "The welcome page shows the PTP time")
async def _time(device: Device) -> None:
    await require_function(device, Feature.CLOCK_SYNCHRONIZATION, CLOCK_SYNCHRONIZATION)
    page = await load_page(device)
    if not re.search(r"\b(ptp|1588)\b.*\btime\b", page.text, re.IGNORECASE):
        report_missing(page, ["the PTP time"])


@registry.rule("3.2.13.2", "The sync configuration shows the state of the clock")
async def _clock(device: Device) -> None:
    await require_function(device, Feature.CLOCK_SYNCHRONIZATION, CLOCK_SYNCHRONIZATION)
    await check_fields(device, _CLOCK_FIELDS, _CLOCK_LINK, _LINK)


@registry.rule("4.5.1", "The sync configuration has the domain of the event messages")
async def _domain(device: Device) -> None:
    await require_function(device, Feature.EVENT_MESSAGING, EVENT_MESSAGING)
    await check_fields(device, {"the LXI domain": r"\blxi\s+domain\b"}, _EVENT_LINK, _LINK)


@registry.rule("23.11.1.1-2", "The identification document has the domain of the event messages")
async def _domain_in_document(device: Device) -> None:
    await require_function(device, Feature.EVENT_MESSAGING, EVENT_MESSAGING)
    # Another check looks at its content
    if not (await load_document(device)).texts("Domain"):
        raise Failed("The element Domain is missing or empty")


@registry.rule("5.5.1", "The sync configuration shows the Wired-OR bias of the trigger bus")
async def _bias(device: Device) -> None:
    await require_function(device, Feature.TRIGGER_BUS, TRIGGER_BUS)
    await check_fields(device, {"the Wired-OR bias": r"wired[\s-]*or\s+bias"}, _TRIGGER_LINK, _LINK)


@registry.rule("3.3.1.1", "Eight clients can send event messages over TCP at the same time")
async def _event_connections(device: Device) -> None:
    await require_function(device, Feature.EVENT_MESSAGING, EVENT_MESSAGING)
    writers = []
    try:
        for number in range(_CONNECTIONS):
            try:
                async with asyncio.timeout(device.timeout):
                    reader, writer = await asyncio.open_connection(device.host, _EVENT_PORT)
            except OSError as error:
                raise Failed(
                    f"Connection {number + 1} to port {_EVENT_PORT} fails: "
                    f"{str(error) or 'timeout'}"
                ) from error
            writers.append((reader, writer))
        # A device can also accept a connection and end it at once
        await asyncio.sleep(_SETTLING_SECONDS)
        if ended := sum(reader.at_eof() for reader, _ in writers):
            raise Failed(f"The device ends {ended} of {_CONNECTIONS} connections")
    finally:
        for _, writer in writers:
            writer.close()


@registry.rule("1.4.4.2.6", "A device with timestamped data also synchronizes its clock")
async def _timestamps(device: Device) -> None:
    await require_function(device, Feature.TIMESTAMPED_DATA, TIMESTAMPED_DATA)
    if CLOCK_SYNCHRONIZATION not in (await load_document(device)).functions:
        raise Failed(f"The device does not declare {CLOCK_SYNCHRONIZATION}")
