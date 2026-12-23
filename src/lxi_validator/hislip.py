"""A HiSLIP client for the checks (IVI-6.1, version 2.0, without encryption)."""

import asyncio
import struct
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from enum import IntEnum

from .checks import Failed, Skipped

VERSION_1_0 = 0x0100
VERSION_1_1 = 0x0101
VERSION_2_0 = 0x0200
# The control code of the messages that set up the connection or clear the device
OVERLAPPED = 1
_ENCRYPTION_IS_REQUIRED = 0b110

_HEADER = struct.Struct("!2sBBIQ")
_PROLOGUE = b"HS"
# The first two letters of a vendor ID that belongs to nobody
_VENDOR = 0x5858
_FIRST_ID = 0xFFFFFF00
_BEFORE_FIRST_ID = _FIRST_ID - 2
_UNKNOWN_ID = 0xFFFFFFFF
_MAX_PAYLOAD = 1 << 20


class MessageType(IntEnum):
    INITIALIZE = 0
    INITIALIZE_RESPONSE = 1
    FATAL_ERROR = 2
    ERROR = 3
    ASYNC_LOCK = 4
    ASYNC_LOCK_RESPONSE = 5
    DATA = 6
    DATA_END = 7
    DEVICE_CLEAR_COMPLETE = 8
    DEVICE_CLEAR_ACKNOWLEDGE = 9
    ASYNC_REMOTE_LOCAL_CONTROL = 10
    ASYNC_REMOTE_LOCAL_RESPONSE = 11
    INTERRUPTED = 13
    ASYNC_INTERRUPTED = 14
    ASYNC_MAXIMUM_MESSAGE_SIZE = 15
    ASYNC_MAXIMUM_MESSAGE_SIZE_RESPONSE = 16
    ASYNC_INITIALIZE = 17
    ASYNC_INITIALIZE_RESPONSE = 18
    ASYNC_DEVICE_CLEAR = 19
    ASYNC_SERVICE_REQUEST = 20
    ASYNC_STATUS_QUERY = 21
    ASYNC_STATUS_RESPONSE = 22
    ASYNC_DEVICE_CLEAR_ACKNOWLEDGE = 23
    ASYNC_LOCK_INFO = 24
    ASYNC_LOCK_INFO_RESPONSE = 25


@dataclass(frozen=True)
class Message:
    type: int
    control_code: int = 0
    parameter: int = 0
    payload: bytes = b""

    def __bytes__(self) -> bytes:
        size = len(self.payload)
        return _HEADER.pack(_PROLOGUE, self.type, self.control_code, self.parameter, size) + (
            self.payload
        )

    def __str__(self) -> str:
        try:
            return MessageType(self.type).name
        except ValueError:
            return f"message type {self.type}"


class Channel:
    """One of the two TCP connections of a client."""

    def __init__(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, seconds: float
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._seconds = seconds

    async def send(self, message: Message | bytes) -> None:
        self._writer.write(bytes(message))
        try:
            await self._writer.drain()
        except OSError as error:
            raise Failed(f"The device closed the connection: {error}") from error

    async def receive(self, seconds: float | None = None) -> Message | None:
        """Return the next message, or None if the device closed the connection.

        Raises TimeoutError. After that, the channel can only be used again if the device has sent
        nothing at all.
        """
        async with asyncio.timeout(self._seconds if seconds is None else seconds):
            try:
                header = await self._reader.readexactly(_HEADER.size)
                prologue, type, control_code, parameter, size = _HEADER.unpack(header)
                if prologue != _PROLOGUE:
                    raise Failed(f"A message of the device begins with {prologue!r}")
                if size > _MAX_PAYLOAD:
                    raise Failed(f"A message of the device has {size} bytes")
                payload = await self._reader.readexactly(size)
            except (OSError, asyncio.IncompleteReadError) as error:
                if isinstance(error, TimeoutError):
                    raise
                return None
        return Message(type, control_code, parameter, payload)

    async def expect(self, *types: MessageType) -> Message:
        """Return the next message, which must have one of these types."""
        wanted = " or ".join(type.name for type in types)
        try:
            message = await self.receive()
        except TimeoutError as error:
            raise Failed(f"The device does not send {wanted}") from error
        if message is None:
            raise Failed(f"The device closed the connection instead of sending {wanted}")
        if message.type not in types:
            text = f" ({message.payload.decode('latin-1')})" if message.type in (2, 3) else ""
            raise Failed(f"The device sent {message}{text} instead of {wanted}")
        return message

    def close(self) -> None:
        self._writer.close()


@dataclass
class Client:
    """A connected client. It sends only what the checks need."""

    synchronous: Channel
    asynchronous: Channel
    version: int
    """The version of the protocol that the device chose."""
    is_overlapped: bool
    service_requests: list[int] = field(default_factory=list)
    """The status bytes that the device sent without being asked."""
    _next_id: int = _FIRST_ID
    _last_id: int = _BEFORE_FIRST_ID
    _last_answer_id: int = _BEFORE_FIRST_ID
    _has_new_answer: bool = False

    async def write(self, text: str) -> None:
        message = Message(
            MessageType.DATA_END, self._take_delivered(), self._next_id, f"{text}\n".encode()
        )
        self._last_id = self._next_id
        self._next_id = (self._next_id + 2) & 0xFFFFFFFF
        await self.synchronous.send(message)

    async def read(self) -> str:
        """Return the next complete answer.

        In the synchronized mode this is the one to the last message. Older ones are dropped.
        """
        answer = b""
        while True:
            message = await self.synchronous.expect(
                MessageType.DATA, MessageType.DATA_END, MessageType.INTERRUPTED
            )
            if message.type == MessageType.INTERRUPTED:
                await self._expect_asynchronous(MessageType.ASYNC_INTERRUPTED)
                answer = b""
                continue
            is_end = message.type == MessageType.DATA_END
            is_current = message.parameter == self._last_id or (
                not is_end and message.parameter == _UNKNOWN_ID
            )
            if not self.is_overlapped and not is_current:
                answer = b""
                continue
            answer += message.payload
            if is_end:
                self._last_answer_id = message.parameter
                self._has_new_answer = True
                return answer.decode("latin-1").strip()

    async def query(self, text: str) -> str:
        await self.write(text)
        return await self.read()

    async def is_silent(self, seconds: float) -> bool:
        """Return whether the device sends nothing on the synchronous channel for some time."""
        try:
            await self.synchronous.receive(seconds)
        except TimeoutError:
            return True
        return False

    async def wait_for_service_request(self) -> int:
        """Return the status byte of the next service request."""
        if not self.service_requests:
            message = await self.asynchronous.expect(MessageType.ASYNC_SERVICE_REQUEST)
            self.service_requests.append(message.control_code)
        return self.service_requests.pop(0)

    async def read_status(self) -> int:
        message_id = self._last_answer_id if self.is_overlapped else self._last_id
        message = Message(MessageType.ASYNC_STATUS_QUERY, self._take_delivered(), message_id)
        return (await self._ask(message, MessageType.ASYNC_STATUS_RESPONSE)).control_code

    async def clear(self, *, overlapped: bool = False) -> None:
        """Clear the device, and ask for one of the modes. The device may stay in the other."""
        await self._ask(
            Message(MessageType.ASYNC_DEVICE_CLEAR), MessageType.ASYNC_DEVICE_CLEAR_ACKNOWLEDGE
        )
        await self.synchronous.send(
            Message(MessageType.DEVICE_CLEAR_COMPLETE, OVERLAPPED if overlapped else 0)
        )
        while True:
            # Answers that were on their way are dropped
            message = await self.synchronous.expect(
                MessageType.DEVICE_CLEAR_ACKNOWLEDGE,
                MessageType.DATA,
                MessageType.DATA_END,
                MessageType.INTERRUPTED,
            )
            if message.type == MessageType.DEVICE_CLEAR_ACKNOWLEDGE:
                break
        self.is_overlapped = bool(message.control_code & OVERLAPPED)
        self._next_id = _FIRST_ID
        self._last_id = self._last_answer_id = _BEFORE_FIRST_ID
        self._has_new_answer = False

    async def lock(self, key: str = "", *, milliseconds: int = 0) -> int:
        """Ask for the shared lock with this key, or for the exclusive one without a key."""
        message = Message(MessageType.ASYNC_LOCK, 1, milliseconds, key.encode())
        return (await self._ask(message, MessageType.ASYNC_LOCK_RESPONSE)).control_code

    async def unlock(self) -> int:
        message = Message(MessageType.ASYNC_LOCK, 0, self._last_id)
        return (await self._ask(message, MessageType.ASYNC_LOCK_RESPONSE)).control_code

    async def read_locks(self) -> tuple[bool, int]:
        """Return whether there is an exclusive lock, and how many clients have a lock."""
        message = Message(MessageType.ASYNC_LOCK_INFO)
        answer = await self._ask(message, MessageType.ASYNC_LOCK_INFO_RESPONSE)
        return bool(answer.control_code), answer.parameter

    async def go_to_remote(self) -> None:
        message = Message(MessageType.ASYNC_REMOTE_LOCAL_CONTROL, 3, self._last_id)
        await self._ask(message, MessageType.ASYNC_REMOTE_LOCAL_RESPONSE)

    async def negotiate_size(self, size: int) -> int:
        """Tell the device the longest message for this client. Return that of the device."""
        message = Message(MessageType.ASYNC_MAXIMUM_MESSAGE_SIZE, payload=size.to_bytes(8, "big"))
        answer = await self._ask(message, MessageType.ASYNC_MAXIMUM_MESSAGE_SIZE_RESPONSE)
        if len(answer.payload) != 8:
            raise Failed(f"The size of the device has {len(answer.payload)} bytes instead of 8")
        return int.from_bytes(answer.payload, "big")

    def close(self) -> None:
        self.synchronous.close()
        self.asynchronous.close()

    def _take_delivered(self) -> int:
        """Return 1 once after each answer. It tells the device that the answer has arrived."""
        delivered, self._has_new_answer = self._has_new_answer, False
        return int(delivered)

    async def _ask(self, message: Message, answer: MessageType) -> Message:
        await self.asynchronous.send(message)
        return await self._expect_asynchronous(answer)

    async def _expect_asynchronous(self, type: MessageType) -> Message:
        while True:
            message = await self.asynchronous.expect(type, MessageType.ASYNC_SERVICE_REQUEST)
            if message.type == type:
                return message
            self.service_requests.append(message.control_code)


async def open_channel(host: str, port: int, seconds: float) -> Channel:
    try:
        async with asyncio.timeout(seconds):
            return Channel(*await asyncio.open_connection(host, port), seconds)
    except OSError as error:
        raise Failed(f"Port {port} does not answer: {str(error) or 'timeout'}") from error


@asynccontextmanager
async def connect(
    host: str, port: int, sub_address: str, seconds: float, version: int = VERSION_2_0
) -> AsyncIterator[Client]:
    """Connect to a device, as a client that knows HiSLIP up to this version."""
    synchronous = await open_channel(host, port, seconds)
    try:
        await synchronous.send(
            Message(MessageType.INITIALIZE, 0, version << 16 | _VENDOR, sub_address.encode())
        )
        answer = await synchronous.expect(MessageType.INITIALIZE_RESPONSE)
        if answer.control_code & _ENCRYPTION_IS_REQUIRED:
            raise Skipped("The device requires encryption, which the validator does not know yet")
        asynchronous = await open_channel(host, port, seconds)
    except BaseException:
        synchronous.close()
        raise
    client = Client(
        synchronous,
        asynchronous,
        version=answer.parameter >> 16,
        is_overlapped=bool(answer.control_code & OVERLAPPED),
    )
    try:
        await asynchronous.send(Message(MessageType.ASYNC_INITIALIZE, 0, answer.parameter & 0xFFFF))
        await asynchronous.expect(MessageType.ASYNC_INITIALIZE_RESPONSE)
        yield client
    finally:
        client.close()
