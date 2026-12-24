"""Finds out what the device announces with mDNS and DNS-SD (RFC 6762 and RFC 6763).

It asks from a port other than 5353. A device has to answer such a client directly (RFC 6762,
chapter 6.7), so this works next to an mDNS service of the operating system.
"""

import asyncio
import ipaddress
import secrets
import socket
import struct
from collections.abc import AsyncIterator, Collection, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from enum import IntEnum

MDNS_ADDRESS = ("224.0.0.251", 5353)
MDNS_IPV6_ADDRESS = "ff02::fb"

_HEADER = struct.Struct("!6H")
_RECORD = struct.Struct("!HHIH")
_IS_RESPONSE = 0x8000
_IS_AUTHORITATIVE = 0x0400
_CLASS_IN = 1
# The highest bit tells other caches to drop what they know. It is not a part of the class.
_CLASS_MASK = 0x7FFF
_DROP_OTHERS = 0x8000
_ANY = 255
_LIFETIME_SECONDS = 120
# An address for examples (RFC 5737). No device has it, so it differs from that of the device.
_OTHER_ADDRESS = "192.0.2.1"
_OTHER_HOSTNAME = (b"lxi-validator", b"local")
_POINTER = 0xC0
# Packets get lost, so every question is asked again after a while
_ATTEMPTS = 3
_WAIT = 0.7


class RecordType(IntEnum):
    A = 1
    PTR = 12
    TXT = 16
    AAAA = 28
    SRV = 33


type Name = tuple[bytes, ...]
"""The labels of a name. A label can contain dots, so they can't be joined to one text."""


@dataclass(frozen=True)
class Service:
    type: str
    """Such as _lxi._tcp."""
    name: str
    """The first part of the full name, which people see."""
    hostname: str | None
    """With .local. at its end."""
    port: int | None
    addresses: frozenset[str]
    """What the hostname stands for."""
    txt: tuple[bytes, ...] | None
    """The entries of the TXT record, or None if there is no such record."""

    @property
    def entries(self) -> dict[str, str]:
        """The entries with their keys in lower case, because LXI ignores the case."""
        pairs = (entry.partition(b"=") for entry in self.txt or () if entry)
        return {
            key.decode("latin-1").lower(): value.decode("utf-8", "replace")
            for key, _, value in pairs
        }


async def browse(address: str, types: Iterable[str]) -> list[Service]:
    """Return the services of these types that the device with this IPv4 address announces."""
    client = _Client(address)
    services = await asyncio.gather(*(client.browse(type) for type in types))
    return [service for group in services for service in group]


async def find_ipv6_addresses(address: str, hostname: str) -> set[str]:
    """Return the IPv6 addresses that the device with this IPv4 address announces for a hostname."""
    name = tuple(hostname.encode().rstrip(b".").split(b"."))
    return {
        str(ipaddress.IPv6Address(packet[offset : offset + 16]))
        for packet, offset, length in await _Client(address).ask(name, RecordType.AAAA)
        if length == 16
    }


async def find_over_ipv6(addresses: Collection[str], hostname: str) -> bool:
    """Ask over IPv6 for a hostname. Returns whether the device with these addresses answers."""
    found = await asyncio.gather(
        *(_ask_over_ipv6(index, addresses, hostname) for index, _ in socket.if_nameindex())
    )
    return any(found)


async def _ask_over_ipv6(interface: int, addresses: Collection[str], hostname: str) -> bool:
    loop = asyncio.get_running_loop()
    name = tuple(hostname.encode().rstrip(b".").split(b"."))
    question = _pack_question(name, RecordType.AAAA)
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            for _ in range(_ATTEMPTS):
                target = (MDNS_IPV6_ADDRESS, MDNS_ADDRESS[1], 0, interface)
                await loop.sock_sendto(sock, question, target)
                try:
                    async with asyncio.timeout(_WAIT):
                        while True:
                            packet, sender = await loop.sock_recvfrom(sock, 65535)
                            is_device = sender[0].partition("%")[0] in addresses
                            if is_device and _find_records(packet, name, RecordType.AAAA):
                                return True
                except TimeoutError:
                    pass
    except OSError:
        # This interface has no IPv6
        pass
    return False


def _pack_question(name: Name, type: RecordType) -> bytes:
    header = _HEADER.pack(secrets.randbits(16), 0, 1, 0, 0, 0)
    return header + _write_name(name) + struct.pack("!HH", type, _CLASS_IN)


@asynccontextmanager
async def occupy(address: str, services: Iterable[Service]) -> AsyncIterator[None]:
    """Claim the names of these services, as if they belonged to another device.

    The device with this IPv4 address has to notice this at once (RFC 6762, chapter 9), or when it
    looks for free names the next time.
    """
    loop = asyncio.get_running_loop()
    interface = socket.inet_aton(find_own_address(address))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        # The operating system may have an mDNS service at this port
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind(("", MDNS_ADDRESS[1]))
        group = socket.inet_aton(MDNS_ADDRESS[0])
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group + interface)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, interface)
        occupant = _Occupant(services)
        await loop.sock_sendto(sock, occupant.announce(_LIFETIME_SECONDS), MDNS_ADDRESS)
        task = asyncio.create_task(occupant.serve(sock))
        try:
            yield
        finally:
            task.cancel()
            await asyncio.wait([task])
            # Nobody has the names any more
            await loop.sock_sendto(sock, occupant.announce(0), MDNS_ADDRESS)


class _Occupant:
    """Answers questions about names that belong to a device."""

    def __init__(self, services: Iterable[Service]) -> None:
        self._records: dict[tuple[Name, int], bytes] = {}
        for service in services:
            type = (*service.type.encode().split(b"."), b"local")
            name = (service.name.encode(), *type)
            # The port 9 discards everything
            location = struct.pack("!3H", 0, 0, 9) + _write_name(_OTHER_HOSTNAME)
            self._records[type, RecordType.PTR] = _write_name(name)
            self._records[name, RecordType.SRV] = location
            self._records[name, RecordType.TXT] = b"\0"
            if service.hostname is not None:
                hostname = tuple(service.hostname.encode().rstrip(b".").split(b"."))
                self._records[hostname, RecordType.A] = socket.inet_aton(_OTHER_ADDRESS)

    def announce(self, lifetime: int) -> bytes:
        return self._pack(list(self._records), lifetime)

    async def serve(self, sock: socket.socket) -> None:
        loop = asyncio.get_running_loop()
        while True:
            packet = await loop.sock_recv(sock, 65535)
            wanted = {
                key
                for name, type in _find_questions(packet)
                for key in self._records
                if _fold(name) == _fold(key[0]) and type in (key[1], _ANY)
            }
            if wanted:
                answer = self._pack(sorted(wanted), _LIFETIME_SECONDS)
                await loop.sock_sendto(sock, answer, MDNS_ADDRESS)

    def _pack(self, keys: list[tuple[Name, int]], lifetime: int) -> bytes:
        packet = _HEADER.pack(0, _IS_RESPONSE | _IS_AUTHORITATIVE, 0, len(keys), 0, 0)
        for name, type in keys:
            data = self._records[name, type]
            # Many devices can have a service of the same type, so its pointers are kept
            record_class = _CLASS_IN | (0 if type == RecordType.PTR else _DROP_OTHERS)
            packet += _write_name(name) + _RECORD.pack(type, record_class, lifetime, len(data))
            packet += data
        return packet


class _Client:
    def __init__(self, device: str) -> None:
        self._device = device

    async def browse(self, type: str) -> list[Service]:
        type_name = (*type.encode().split(b"."), b"local")
        pointers = await self.ask(type_name, RecordType.PTR)
        names = {_read_name(packet, offset)[0] for packet, offset, _ in pointers}
        return await asyncio.gather(*(self._resolve(type, name) for name in sorted(names)))

    async def _resolve(self, type: str, name: Name) -> Service:
        locations, texts = await asyncio.gather(
            self.ask(name, RecordType.SRV), self.ask(name, RecordType.TXT)
        )
        hostname = port = None
        addresses: frozenset[str] = frozenset()
        if locations:
            packet, offset, _ = locations[0]
            (port,) = struct.unpack_from("!H", packet, offset + 4)
            labels = _read_name(packet, offset + 6)[0]
            hostname = "".join(f"{label.decode('utf-8', 'replace')}." for label in labels)
            answers = await self.ask(labels, RecordType.A)
            addresses = frozenset(
                str(ipaddress.IPv4Address(packet[offset : offset + 4]))
                for packet, offset, length in answers
                if length == 4
            )
        txt = _read_strings(*texts[0]) if texts else None
        text = name[0].decode("utf-8", "replace") if name else ""
        return Service(type, text, hostname, port, addresses, txt)

    async def ask(self, name: Name, type: RecordType) -> list[tuple[bytes, int, int]]:
        """Return the matching records of the device: the packet, and where in it the data is."""
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            # Ask in the network of the device, if this computer has several
            sock.setsockopt(
                socket.IPPROTO_IP,
                socket.IP_MULTICAST_IF,
                socket.inet_aton(find_own_address(self._device)),
            )
            question = _pack_question(name, type)
            for _ in range(_ATTEMPTS):
                await loop.sock_sendto(sock, question, MDNS_ADDRESS)
                try:
                    async with asyncio.timeout(_WAIT):
                        while True:
                            packet, sender = await loop.sock_recvfrom(sock, 65535)
                            if sender[0] != self._device:
                                continue
                            records = _find_records(packet, name, type)
                            if records:
                                return records
                except TimeoutError:
                    pass
        return []


def find_own_address(device: str) -> str:
    """Return the address of this computer that the device sees."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        # This sends nothing. It only selects the network interface.
        sock.connect((device, MDNS_ADDRESS[1]))
        address: str = sock.getsockname()[0]
        return address


def _find_records(packet: bytes, name: Name, type: RecordType) -> list[tuple[bytes, int, int]]:
    try:
        _, flags, questions, *counts = _HEADER.unpack_from(packet)
        if not flags & _IS_RESPONSE:
            return []
        offset = _HEADER.size
        for _ in range(questions):
            offset = _read_name(packet, offset)[1] + 4
        records = []
        for _ in range(sum(counts)):
            owner, offset = _read_name(packet, offset)
            record_type, record_class, _, length = _RECORD.unpack_from(packet, offset)
            offset += _RECORD.size
            if offset + length > len(packet):
                return []
            is_wanted = record_type == type and record_class & _CLASS_MASK == _CLASS_IN
            if is_wanted and _fold(owner) == _fold(name):
                if type is RecordType.PTR:
                    _read_name(packet, offset)
                elif type is RecordType.SRV:
                    _read_name(packet, offset + 6)
                records.append((packet, offset, length))
            offset += length
        return records
    except (struct.error, IndexError, ValueError):
        # This packet is damaged. Without another one the record counts as missing.
        return []


def _find_questions(packet: bytes) -> list[tuple[Name, int]]:
    try:
        _, flags, count, *_ = _HEADER.unpack_from(packet)
        questions = []
        offset = _HEADER.size
        for _ in range(0 if flags & _IS_RESPONSE else count):
            name, offset = _read_name(packet, offset)
            questions.append((name, struct.unpack_from("!H", packet, offset)[0]))
            offset += 4
        return questions
    except (struct.error, IndexError, ValueError):
        return []


def _fold(name: Name) -> Name:
    """DNS does not distinguish between lower and upper case, but only for ASCII letters."""
    return tuple(label.lower() for label in name)


def _write_name(name: Name) -> bytes:
    return b"".join(bytes([len(label)]) + label for label in name) + b"\0"


def _read_name(packet: bytes, offset: int) -> tuple[Name, int]:
    """Return a name and the position after it. The rest of a name can be elsewhere."""
    labels = []
    end = None
    limit = offset
    while length := packet[offset]:
        if length & _POINTER == _POINTER:
            target = (length & ~_POINTER) << 8 | packet[offset + 1]
            end = offset + 2 if end is None else end
            if target >= limit:
                raise ValueError("The name points to itself or to something after it")
            offset = limit = target
        elif length & _POINTER:
            raise ValueError("The length of the label is not valid")
        else:
            labels.append(packet[offset + 1 : offset + 1 + length])
            offset += 1 + length
    return tuple(labels), offset + 1 if end is None else end


def _read_strings(packet: bytes, offset: int, length: int) -> tuple[bytes, ...]:
    strings = []
    end = offset + length
    while offset < end:
        size = packet[offset]
        strings.append(packet[offset + 1 : min(offset + 1 + size, end)])
        offset += 1 + size
    return tuple(strings)
