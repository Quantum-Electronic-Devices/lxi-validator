"""A client for ONC RPC, which VXI-11 uses (RFC 5531, with the port mapper of RFC 1833)."""

import asyncio
import secrets
import socket
import struct
import time

from .mdns import find_own_address

PORT_MAPPER_PORT = 111
_BROADCAST = "255.255.255.255"
_PORT_MAPPER = (100000, 2)
_GET_PORT = 3
_CALL_IT = 5
_TCP = 6
_IS_LAST = 1 << 31
_MAX_ANSWER_BYTES = 1 << 20


class RpcError(Exception):
    """The answer is missing, or it is an error."""


class Reader:
    """Reads the values of an answer (RFC 4506)."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def read_number(self) -> int:
        return int.from_bytes(self._take(4))

    def read_bytes(self) -> bytes:
        length = self.read_number()
        data = self._take(length)
        self._take(-length % 4)
        return data

    def _take(self, size: int) -> bytes:
        if size > len(self._data):
            raise RpcError("The answer is too short")
        data, self._data = self._data[:size], self._data[size:]
        return data


def pack_bytes(data: bytes) -> bytes:
    return struct.pack("!I", len(data)) + data + bytes(-len(data) % 4)


def _pack_call(program: tuple[int, int], procedure: int, arguments: bytes) -> tuple[bytes, bytes]:
    """Return the identifier of a call, and the call."""
    identifier = secrets.token_bytes(4)
    # The version of RPC is 2. The zeros at the end mean that there is no login.
    header = struct.pack("!9I", 0, 2, *program, procedure, 0, 0, 0, 0)
    return identifier, identifier + header + arguments


def _open_answer(packet: bytes) -> Reader:
    """Return what the procedure answers. Raises RpcError if the server could not run it."""
    reader = Reader(packet[4:])
    if reader.read_number() != 1 or reader.read_number() != 0:
        raise RpcError("The device refuses the call")
    reader.read_number()
    reader.read_bytes()
    if status := reader.read_number():
        raise RpcError(f"The call has the error {status}")
    return reader


class Client:
    """A connection to one program of the device."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        program: tuple[int, int],
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._program = program

    async def call(self, procedure: int, arguments: bytes) -> Reader:
        identifier, call = _pack_call(self._program, procedure, arguments)
        self._writer.write(struct.pack("!I", _IS_LAST | len(call)) + call)
        packet = b""
        is_last = False
        while not is_last:
            header = int.from_bytes(await self._reader.readexactly(4))
            is_last = bool(header & _IS_LAST)
            length = header & ~_IS_LAST
            if len(packet) + length > _MAX_ANSWER_BYTES:
                raise RpcError("The answer is too long")
            packet += await self._reader.readexactly(length)
        if packet[:4] != identifier:
            raise RpcError("The answer belongs to another call")
        return _open_answer(packet)


async def find_port(address: str, program: tuple[int, int], max_seconds: float) -> int:
    """Ask the port mapper of the device for the TCP port of a program, or 0 if it has none."""
    arguments = struct.pack("!4I", *program, _TCP, 0)
    reader, _ = await _ask(address, address, _GET_PORT, arguments, max_seconds)
    return reader.read_number()


async def discover(address: str, program: tuple[int, int], max_seconds: float) -> float:
    """Look for a program in the whole network. Return how long this device takes to answer.

    A client can ask the port mappers for the port, or let them call the procedure 0, which does
    nothing. Raises RpcError if the device has no answer to either.
    """
    arguments = struct.pack("!4I", *program, _TCP, 0)
    try:
        reader, seconds = await _ask(address, _BROADCAST, _GET_PORT, arguments, max_seconds)
        if reader.read_number():
            return seconds
    except RpcError:
        # The other way is left
        pass
    arguments = struct.pack("!3I", *program, 0) + pack_bytes(b"")
    _, seconds = await _ask(address, _BROADCAST, _CALL_IT, arguments, max_seconds)
    return seconds


async def _ask(
    device: str, target: str, procedure: int, arguments: bytes, max_seconds: float
) -> tuple[Reader, float]:
    """Send a call to the port mapper. Return the answer of the device, and how long it took."""
    loop = asyncio.get_running_loop()
    identifier, call = _pack_call(_PORT_MAPPER, procedure, arguments)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        # This also selects the network for the broadcast
        sock.bind((find_own_address(device), 0))
        start = time.monotonic()
        await loop.sock_sendto(sock, call, (target, PORT_MAPPER_PORT))
        try:
            async with asyncio.timeout(max_seconds):
                while True:
                    packet, sender = await loop.sock_recvfrom(sock, 65535)
                    if sender[0] == device and packet[:4] == identifier:
                        return _open_answer(packet), time.monotonic() - start
        except TimeoutError as error:
            raise RpcError(f"The port mapper does not answer within {max_seconds:g} s") from error
