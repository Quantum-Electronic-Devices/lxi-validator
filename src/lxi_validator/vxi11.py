"""Checks of VXI-11, which is optional (LXI VXI-11 Discovery and Identification Extended Function
1.1, chapter 10).

Its rules have the same numbers as those of the LXI Device Specification, so the checks have a
suffix.
"""

import asyncio
import struct

from .checks import Failed, Registry
from .device import Device
from .features import find_vxi_11
from .rpc import Client, Reader, RpcError, discover, find_port, pack_bytes

_CORE = (0x0607AF, 1)
_CREATE_LINK = 10
_WRITE = 11
_READ = 12
_DESTROY_LINK = 23
_IS_END = 8
"""The flag for the end of a message."""
_REASON_END = 4
"""Why a read ended: there is no more."""
_MAX_READS = 100
_DISCOVERY_SECONDS = 1

registry: Registry = Registry()


@registry.rule("10.1-vxi11", "The device answers to the discovery with VXI-11 within a second")
async def _discovery(device: Device) -> None:
    await find_vxi_11(device)
    address = await device.find_address()
    try:
        # It waits longer, to tell a slow device from one that does not answer
        seconds = await discover(address, _CORE, device.timeout)
    except (OSError, RpcError) as error:
        raise Failed(f"There is no answer to a broadcast: {error}") from error
    if seconds > _DISCOVERY_SECONDS:
        raise Failed(f"The answer takes {seconds:.1f} seconds")


@registry.rule("10.1.2-vxi11", "The device answers to *IDN? with VXI-11")
async def _identity(device: Device) -> None:
    name = await find_vxi_11(device)
    try:
        answer = await _query_identity(device, name)
    except (OSError, EOFError, RpcError) as error:
        raise Failed(f"VXI-11 does not work: {str(error) or 'timeout'}") from error
    if answer.count(b",") != 3:
        raise Failed(f"The answer is {answer.decode('latin-1').strip()!r}")


async def _query_identity(device: Device, name: str) -> bytes:
    port = await find_port(await device.find_address(), _CORE, device.timeout)
    if not port:
        raise RpcError("The port mapper does not know it")
    async with asyncio.timeout(device.timeout):
        reader, writer = await asyncio.open_connection(device.host, port)
        try:
            client = Client(reader, writer, _CORE)
            milliseconds = int(device.timeout * 1000)
            # The number of the client, and no lock
            arguments = struct.pack("!3I", 1, 0, 0) + pack_bytes(name.encode())
            link = (await _call(client, _CREATE_LINK, arguments)).read_number()
            timeouts = (milliseconds, 0)
            arguments = struct.pack("!4I", link, *timeouts, _IS_END) + pack_bytes(b"*IDN?\n")
            await _call(client, _WRITE, arguments)
            answer = b""
            for _ in range(_MAX_READS):
                # Without a character that ends the answer
                arguments = struct.pack("!6I", link, 1024, *timeouts, 0, 0)
                result = await _call(client, _READ, arguments)
                reason = result.read_number()
                answer += result.read_bytes()
                if reason & _REASON_END:
                    break
            else:
                raise RpcError("The answer to *IDN? does not end")
            await _call(client, _DESTROY_LINK, struct.pack("!I", link))
            return answer
        finally:
            writer.close()


async def _call(client: Client, procedure: int, arguments: bytes) -> Reader:
    result = await client.call(procedure, arguments)
    if error := result.read_number():
        raise RpcError(f"The procedure {procedure} has the error {error}")
    return result
