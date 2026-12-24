"""A check of the raw SCPI port, which is optional."""

import asyncio

from .checks import Failed, Registry
from .device import Device
from .features import find_scpi_raw

registry: Registry = Registry()


@registry.rule("10.4.3.10-idn", "The raw SCPI port answers to *IDN?")
async def _identity(device: Device) -> None:
    port = await find_scpi_raw(device)
    try:
        async with asyncio.timeout(device.timeout):
            reader, writer = await asyncio.open_connection(device.host, port)
            try:
                writer.write(b"*IDN?\n")
                answer = await reader.readline()
            finally:
                writer.close()
    except (OSError, ValueError) as error:
        raise Failed(f"Port {port} does not answer: {str(error) or 'timeout'}") from error
    if answer.count(b",") != 3:
        raise Failed(f"The answer is {answer.decode('latin-1').strip()!r}")
