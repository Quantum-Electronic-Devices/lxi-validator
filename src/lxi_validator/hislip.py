"""A HiSLIP client for the checks (IVI-6.1, version 2.0)."""

import asyncio
import ssl
import struct
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from enum import IntEnum
from functools import partial
from typing import override

from .checks import Failed, Skipped
from .device import insecure_context

VERSION_1_0 = 0x0100
VERSION_1_1 = 0x0101
VERSION_2_0 = 0x0200
# The control code of the messages that set up the connection or clear the device
OVERLAPPED = 1
_ENCRYPTION_IS_REQUIRED = 0b110
_CAN_ENCRYPT = 1
# The answer to a request to switch the encryption
_SWITCH_IS_POSSIBLE = 1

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
    START_TLS = 28
    ASYNC_START_TLS = 29
    ASYNC_START_TLS_RESPONSE = 30
    END_TLS = 31
    ASYNC_END_TLS = 32
    ASYNC_END_TLS_RESPONSE = 33
    GET_SASL_MECHANISM_LIST = 34
    GET_SASL_MECHANISM_LIST_RESPONSE = 35
    AUTHENTICATION_START = 36
    AUTHENTICATION_EXCHANGE = 37
    AUTHENTICATION_RESULT = 38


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

    @override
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
        # asyncio can't end TLS without closing the connection, so the channel runs it by itself
        self._tls: ssl.SSLObject | None = None
        self._encrypted_input = ssl.MemoryBIO()
        self._encrypted_output = ssl.MemoryBIO()
        # What came after the end of the encryption
        self._rest = b""

    async def start_tls(self) -> None:
        """Encrypt everything from now on."""
        self._encrypted_input = ssl.MemoryBIO()
        self._encrypted_output = ssl.MemoryBIO()
        tls = insecure_context().wrap_bio(self._encrypted_input, self._encrypted_output)
        try:
            async with asyncio.timeout(self._seconds):
                await self._run_tls(tls.do_handshake)
        except OSError as error:
            raise Failed(f"The encryption does not start: {str(error) or 'timeout'}") from error
        self._tls = tls

    async def end_tls(self) -> None:
        """Continue without encryption, once the device has ended it too."""
        assert self._tls is not None
        try:
            async with asyncio.timeout(self._seconds):
                await self._run_tls(self._tls.unwrap)
        except OSError as error:
            raise Failed(f"The encryption does not end: {str(error) or 'timeout'}") from error
        self._tls = None
        self._rest = self._encrypted_input.read()

    async def send(self, message: Message | bytes) -> None:
        data = bytes(message)
        try:
            if self._tls is None:
                self._writer.write(data)
                await self._writer.drain()
            else:
                tls = self._tls
                await self._run_tls(lambda: tls.write(data))
        except OSError as error:
            raise Failed(f"The device closed the connection: {error}") from error

    async def receive(self, seconds: float | None = None) -> Message | None:
        """Return the next message, or None if the device closed the connection.

        Raises TimeoutError. After that, the channel can only be used again if the device has sent
        nothing at all.
        """
        async with asyncio.timeout(self._seconds if seconds is None else seconds):
            try:
                header = await self._read(_HEADER.size)
                prologue, type, control_code, parameter, size = _HEADER.unpack(header)
                if prologue != _PROLOGUE:
                    raise Failed(f"A message of the device begins with {prologue!r}")
                if size > _MAX_PAYLOAD:
                    raise Failed(f"A message of the device has {size} bytes")
                payload = await self._read(size)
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

    async def _read(self, size: int) -> bytes:
        if self._tls is None:
            data, self._rest = self._rest[:size], self._rest[size:]
            return data + await self._reader.readexactly(size - len(data))
        tls = self._tls
        data = b""
        while len(data) < size:
            received = await self._run_tls(partial(tls.read, size - len(data)))
            if not received:
                raise asyncio.IncompleteReadError(data, size)
            data += received
        return data

    async def _run_tls[T](self, operation: Callable[[], T]) -> T:
        """Repeat an operation until it has got all it needs from the device."""
        while True:
            try:
                result = operation()
            except ssl.SSLWantReadError:
                await self._send_encrypted()
                if received := await self._reader.read(1 << 16):
                    self._encrypted_input.write(received)
                else:
                    self._encrypted_input.write_eof()
            else:
                await self._send_encrypted()
                return result

    async def _send_encrypted(self) -> None:
        self._writer.write(self._encrypted_output.read())
        await self._writer.drain()


@dataclass
class Client:
    """A connected client. It sends only what the checks need."""

    synchronous: Channel
    asynchronous: Channel
    version: int
    """The version of the protocol that the device chose."""
    is_overlapped: bool
    requires_encryption: bool
    can_encrypt: bool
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

    async def encrypt(self) -> None:
        await self._switch_encryption(
            MessageType.ASYNC_START_TLS, MessageType.ASYNC_START_TLS_RESPONSE
        )
        await self.asynchronous.start_tls()
        await self.synchronous.send(Message(MessageType.START_TLS))
        await self.synchronous.start_tls()

    async def end_encryption(self) -> None:
        await self._switch_encryption(MessageType.ASYNC_END_TLS, MessageType.ASYNC_END_TLS_RESPONSE)
        await self.asynchronous.end_tls()
        await self.synchronous.send(Message(MessageType.END_TLS))
        await self.synchronous.end_tls()

    async def _switch_encryption(self, request: MessageType, response: MessageType) -> None:
        payload = self._last_answer_id.to_bytes(4, "big")
        message = Message(request, self._take_delivered(), self._last_id, payload)
        code = (await self._ask(message, response)).control_code
        if code != _SWITCH_IS_POSSIBLE:
            raise Failed(f"The device answers {request.name} with code {code}")

    async def read_mechanisms(self) -> list[str]:
        """Return the ways to log in. The connection must be encrypted."""
        await self.synchronous.send(Message(MessageType.GET_SASL_MECHANISM_LIST))
        answer = await self.synchronous.expect(MessageType.GET_SASL_MECHANISM_LIST_RESPONSE)
        return answer.payload.decode("latin-1").split()

    async def log_in(self, mechanism: str, data: bytes) -> bool:
        """Return whether the device accepts the login."""
        await self.synchronous.send(
            Message(MessageType.AUTHENTICATION_START, payload=mechanism.encode())
        )
        await self.synchronous.send(Message(MessageType.AUTHENTICATION_EXCHANGE, payload=data))
        result = await self.synchronous.expect(MessageType.AUTHENTICATION_RESULT)
        return bool(result.control_code & 1)

    async def log_in_anonymously(self) -> None:
        if "ANONYMOUS" not in await self.read_mechanisms() or not await self.log_in(
            "ANONYMOUS", b"lxi-validator"
        ):
            raise Skipped("The device wants a user and a password, which the validator can't send")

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
    host: str,
    port: int,
    sub_address: str,
    seconds: float,
    *,
    version: int = VERSION_2_0,
    encrypt_if_required: bool = True,
) -> AsyncIterator[Client]:
    """Connect to a device, as a client that knows HiSLIP up to this version."""
    synchronous = await open_channel(host, port, seconds)
    try:
        await synchronous.send(
            Message(MessageType.INITIALIZE, 0, version << 16 | _VENDOR, sub_address.encode())
        )
        answer = await synchronous.expect(MessageType.INITIALIZE_RESPONSE)
        asynchronous = await open_channel(host, port, seconds)
    except BaseException:
        synchronous.close()
        raise
    client = Client(
        synchronous,
        asynchronous,
        version=answer.parameter >> 16,
        is_overlapped=bool(answer.control_code & OVERLAPPED),
        requires_encryption=bool(answer.control_code & _ENCRYPTION_IS_REQUIRED),
        can_encrypt=False,
    )
    try:
        await asynchronous.send(Message(MessageType.ASYNC_INITIALIZE, 0, answer.parameter & 0xFFFF))
        answer = await asynchronous.expect(MessageType.ASYNC_INITIALIZE_RESPONSE)
        client.can_encrypt = bool(answer.control_code & _CAN_ENCRYPT)
        if client.requires_encryption and encrypt_if_required:
            await client.encrypt()
            await client.log_in_anonymously()
        yield client
    finally:
        client.close()
