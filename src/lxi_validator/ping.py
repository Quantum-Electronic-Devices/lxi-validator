"""Checks whether the device answers to a ping (LXI Device Specification 1.6.2, chapter 8, and LXI
IPv6 Extended Function 2.1, chapter 21.5).
"""

import asyncio
import secrets
import socket
import struct

from .checks import ByHand, Failed, Registry
from .device import Device
from .ipv6 import find_hosts

# Packets get lost
_ATTEMPTS = 3
_WAIT = 1.0
_HEADER = struct.Struct("!BBHHH")
_REQUEST = {socket.AF_INET: 8, socket.AF_INET6: 128}
_REPLY = {socket.AF_INET: 0, socket.AF_INET6: 129}
_PROTOCOL = {socket.AF_INET: socket.IPPROTO_ICMP, socket.AF_INET6: socket.IPPROTO_ICMPV6}

registry: Registry = Registry()


@registry.rule("8.2", "The device answers to a ping")
async def _ping_over_ipv4(device: Device) -> None:
    await _ping([await device.find_address()], socket.AF_INET)


@registry.rule("21.5.1", "The device answers to a ping over IPv6")
async def _ping_over_ipv6(device: Device) -> None:
    await _ping(await find_hosts(device), socket.AF_INET6)


async def _ping(hosts: list[str], family: socket.AddressFamily) -> None:
    results = await asyncio.gather(*(_is_answering(host, family) for host in hosts))
    if True in results:
        return
    if False not in results:
        raise ByHand(f"This computer can't send a ping, so try it from another one: {hosts[0]}")
    raise Failed(f"{hosts[0].partition('%')[0]} does not answer")


async def _is_answering(host: str, family: socket.AddressFamily) -> bool | None:
    """Return None if this computer can't ask, because of its rights or its network."""
    loop = asyncio.get_running_loop()
    try:
        # Such a socket needs no special rights on most computers, unlike a raw one
        sock = socket.socket(family, socket.SOCK_DGRAM, _PROTOCOL[family])
    except OSError:
        return None
    with sock:
        sock.setblocking(False)
        try:
            addresses = await loop.getaddrinfo(host, 0, family=family, type=socket.SOCK_DGRAM)
            sock.connect(addresses[0][4])
        except OSError:
            return None
        content = secrets.token_bytes(16)
        for number in range(_ATTEMPTS):
            try:
                await loop.sock_sendall(sock, _pack(_REQUEST[family], number, content))
                async with asyncio.timeout(_WAIT):
                    while True:
                        packet = await loop.sock_recv(sock, 1024)
                        if packet[:1] == bytes([_REPLY[family]]) and packet.endswith(content):
                            return True
            # Also a TimeoutError, or the message of a router that nobody has the address
            except OSError:
                pass
    return False


def _pack(type: int, number: int, content: bytes) -> bytes:
    """The operating system fills in the identifier."""
    packet = _HEADER.pack(type, 0, 0, 0, number) + content
    total = sum(struct.unpack(f"!{len(packet) // 2}H", packet))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return _HEADER.pack(type, 0, ~total & 0xFFFF, 0, number) + content
