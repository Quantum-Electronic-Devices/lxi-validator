"""Checks of the HiSLIP protocol (LXI HiSLIP Extended Function 1.4, chapter 20.6, and IVI-6.1).

They follow the LXI Test Procedures. The commands *IDN?, *OPC? and *SRE are the only ones they send,
and they lock the device for a short time.
"""

import secrets
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager

from .checks import Failed, Registry, Skipped
from .device import Device
from .hislip import (
    VERSION_1_0,
    VERSION_1_1,
    VERSION_2_0,
    Client,
    Message,
    MessageType,
    connect,
)
from .identification import HISLIP, SECURITY, find_hislip_addresses, load_document

_DEFAULT_ADDRESS = ("hislip0", 4880)
_MESSAGE_AVAILABLE = 0x10
_REQUEST_SERVICE = 0x40
# How long a client without the lock must not get an answer
_SILENCE_SECONDS = 0.5
# Numbers without a meaning in HiSLIP: one that is reserved, and one for makers
_UNKNOWN_TYPES = {100: 1, 200: 3}
_KEY = "lxi-validator"
# The code of Error for a refused login, and of FatalError for a missing encryption
_SECURITY_ERROR = 5

registry = Registry()


async def _find_address(device: Device) -> tuple[str, int]:
    document = await load_document(device)
    if HISLIP not in document.functions:
        raise Skipped(f"The device does not declare {HISLIP}")
    addresses = "\n".join(document.texts("Interface/InstrumentAddressString"))
    return next(iter(find_hislip_addresses(addresses)), _DEFAULT_ADDRESS)


async def _connect(
    device: Device, *, version: int = VERSION_2_0, encrypt_if_required: bool = True
) -> AbstractAsyncContextManager[Client]:
    sub_address, port = await _find_address(device)
    return connect(
        device.host,
        port,
        sub_address,
        device.timeout,
        version=version,
        encrypt_if_required=encrypt_if_required,
    )


def _expect(what: str, actual: object, wanted: object) -> None:
    if actual != wanted:
        raise Failed(f"{what}: {actual!r} instead of {wanted!r}")


async def _expect_identity(client: Client) -> str:
    identity = await client.query("*IDN?")
    if identity.count(",") != 3:
        raise Failed(f"The answer to *IDN? is {identity!r}")
    return identity


async def _use_synchronized_mode(client: Client) -> None:
    if client.is_overlapped:
        await client.clear(overlapped=False)
    if client.is_overlapped:
        raise Skipped("The device does not have the synchronized mode")


@registry.rule("20.6.2", "A HiSLIP client can connect and identify the device")
async def _connection(device: Device) -> None:
    async with await _connect(device) as client:
        await _expect_identity(client)


@registry.rule("20.6.1-version", "The device uses HiSLIP 2.0")
async def _version(device: Device) -> None:
    async with await _connect(device) as client:
        if client.version < VERSION_2_0:
            raise Failed(f"The device chose {_format_version(client.version)}")
        if client.version > VERSION_2_0:
            raise Failed(f"The device chose {_format_version(client.version)}, not known to all")


@registry.rule("20.6.1-old-clients", "Clients with HiSLIP 1.0 and 1.1 can still connect")
async def _old_clients(device: Device) -> None:
    async with await _connect(device, encrypt_if_required=False) as client:
        if client.requires_encryption:
            raise Skipped("The device requires encryption, which these clients don't have")
    for version in (VERSION_1_0, VERSION_1_1):
        async with await _connect(device, version=version) as client:
            if client.version > version:
                raise Failed(
                    f"A client with {_format_version(version)} gets "
                    f"{_format_version(client.version)}"
                )
            await _expect_identity(client)


def _format_version(version: int) -> str:
    return f"HiSLIP {version >> 8}.{version & 0xFF}"


@registry.rule("20.6.1-size", "The device tells how long a message can be")
async def _size(device: Device) -> None:
    async with await _connect(device) as client:
        if await client.negotiate_size(1 << 20) == 0:
            raise Failed("The size is 0")
        await _expect_identity(client)


@registry.rule("20.6.1-status", "The status byte and the service request show a waiting answer")
async def _status(device: Device) -> None:
    async with await _connect(device) as client:
        await _use_synchronized_mode(client)
        before = await client.query("*SRE?")
        if not before.lstrip("+").isdigit():
            raise Failed(f"The answer to *SRE? is {before!r}")
        await client.write(f"*SRE {_MESSAGE_AVAILABLE}")
        try:
            await client.write("*IDN?")
            if not await client.wait_for_service_request() & _REQUEST_SERVICE:
                raise Failed("The service request does not have bit 6 of the status byte")
            if not await client.read_status() & _MESSAGE_AVAILABLE:
                raise Failed("Bit 4 of the status byte is not set while an answer waits")
            await client.read()
            if await client.read_status() & _MESSAGE_AVAILABLE:
                raise Failed("Bit 4 of the status byte is still set after the answer was read")
        finally:
            # On some devices, the setting is the same for all clients
            await client.write(f"*SRE {before}")


@registry.rule("20.6.1-clear", "A device clear drops the waiting answer")
async def _clear(device: Device) -> None:
    async with await _connect(device) as client:
        await client.write("*IDN?")
        await client.clear()
        _expect("The answer to *OPC? after it", await client.query("*OPC?"), "1")


@registry.rule("20.6.1-synchronized", "In the synchronized mode, a new message replaces the answer")
async def _synchronized(device: Device) -> None:
    async with await _connect(device) as client:
        await _use_synchronized_mode(client)
        await client.write("*IDN?")
        await client.write("*OPC?")
        _expect("The answer to *OPC?", await client.read(), "1")


@registry.rule("20.6.1-overlapped", "In the overlapped mode, the device keeps all answers")
async def _overlapped(device: Device) -> None:
    async with await _connect(device) as client:
        identity = await _expect_identity(client)
        await client.clear(overlapped=True)
        if not client.is_overlapped:
            raise Skipped("The device does not have the overlapped mode")
        await client.write("*IDN?")
        await client.write("*OPC?")
        _expect("The first answer", await client.read(), identity)
        _expect("The second answer", await client.read(), "1")


@registry.rule("20.6.1-exclusive-lock", "An exclusive lock keeps other clients waiting")
async def _exclusive_lock(device: Device) -> None:
    async with await _connect(device) as owner, await _connect(device) as other:
        _expect("The lock request", await owner.lock(milliseconds=1000), 1)
        _expect("The second request of the same client", await owner.lock(), 3)
        _expect("The request of another client", await other.lock(milliseconds=100), 0)
        _expect("The release by another client", await other.unlock(), 3)
        await _expect_identity(owner)
        await other.write("*IDN?")
        if not await other.is_silent(_SILENCE_SECONDS):
            raise Failed("Another client gets an answer in spite of the lock")
        # These must work without the lock
        await other.read_status()
        await other.go_to_remote()
        _expect("The release", await owner.unlock(), 1)
        await other.read()


@registry.rule("20.6.1-shared-lock", "Clients with the same key can share a lock")
async def _shared_lock(device: Device) -> None:
    async with (
        await _connect(device) as first,
        await _connect(device) as second,
        await _connect(device) as other,
    ):
        _expect("The lock request", await first.lock(_KEY, milliseconds=1000), 1)
        _expect("The request with the same key", await second.lock(_KEY), 1)
        _expect("The request with another key", await other.lock(f"not-{_KEY}"), 0)
        await _expect_identity(first)
        await _expect_identity(second)
        await other.write("*IDN?")
        if not await other.is_silent(_SILENCE_SECONDS):
            raise Failed("A client without the key gets an answer in spite of the lock")
        _expect("The first release", await first.unlock(), 2)
        _expect("The second release", await second.unlock(), 2)
        await other.read()


@registry.rule("20.6.1-lock-end", "The locks of a client end with its connection")
async def _lock_end(device: Device) -> None:
    async with await _connect(device) as other:
        async with await _connect(device) as owner:
            _expect("The shared lock request", await owner.lock(_KEY, milliseconds=1000), 1)
            _expect("The exclusive lock request", await owner.lock(milliseconds=1000), 1)
        # The device may need a moment to notice the end
        _expect("The request of the next client", await other.lock(milliseconds=2000), 1)
        await other.unlock()


@registry.rule("20.6.1-lock-info", "The device tells which locks there are")
async def _lock_info(device: Device) -> None:
    async with await _connect(device) as owner, await _connect(device) as other:
        _expect("The shared lock request", await owner.lock(_KEY, milliseconds=1000), 1)
        _expect("With a shared lock", await other.read_locks(), (False, 1))
        _expect("The exclusive lock request", await owner.lock(), 1)
        _expect("With both locks", await other.read_locks(), (True, 1))
        _expect("The first release", await owner.unlock(), 1)
        _expect("After the first release", await other.read_locks(), (False, 1))
        _expect("The second release", await owner.unlock(), 2)
        _expect("Without locks", await other.read_locks(), (False, 0))


@registry.rule("20.6.1-unknown-messages", "Unknown messages get an error and change nothing else")
async def _unknown_messages(device: Device) -> None:
    async with await _connect(device) as client:
        for number, code in _UNKNOWN_TYPES.items():
            for channel in (client.synchronous, client.asynchronous):
                await channel.send(Message(number, payload=b"unknown"))
                error = await channel.expect(MessageType.ERROR)
                _expect(f"The error for message type {number}", error.control_code, code)
        await _expect_identity(client)


@registry.rule(
    "20.6.1-damaged-header", "A damaged header gets a fatal error and ends the connection"
)
async def _damaged_header(device: Device) -> None:
    async with await _connect(device) as client:
        await client.synchronous.send(b"XX" + bytes(14))
        for channel in (client.synchronous, client.asynchronous):
            error = await channel.expect(MessageType.FATAL_ERROR)
            _expect("The code of the error", error.control_code, 1)
        try:
            if await client.synchronous.receive() is None:
                return
        except TimeoutError:
            pass
        raise Failed("The device keeps the connection open")


@registry.rule("20.6.1-encryption", "A client can encrypt the connection")
async def _encryption(device: Device) -> None:
    async with _connect_encrypted(device) as client:
        await client.log_in_anonymously()
        await _expect_identity(client)
        await client.read_status()


@registry.rule("20.6.1-encryption-end", "A client can end the encryption")
async def _encryption_end(device: Device) -> None:
    async with _connect_encrypted(device) as client:
        if client.requires_encryption:
            raise Skipped("The device requires encryption")
        await client.end_encryption()
        await _expect_identity(client)
        await client.read_status()


@registry.rule("20.6.1-encryption-required", "A required encryption can't be left out")
async def _encryption_required(device: Device) -> None:
    async with await _connect(device, encrypt_if_required=False) as client:
        if not client.requires_encryption:
            raise Skipped("The device does not require encryption")
        await client.write("*IDN?")
        error = await client.synchronous.expect(MessageType.FATAL_ERROR)
        _expect("The code of the error", error.control_code, _SECURITY_ERROR)


@registry.rule("20.6.1-login", "The device refuses a wrong login")
async def _login(device: Device) -> None:
    async with _connect_encrypted(device) as client:
        await client.synchronous.send(
            Message(MessageType.AUTHENTICATION_START, payload=b"NOT-A-MECHANISM")
        )
        error = await client.synchronous.expect(MessageType.ERROR)
        _expect("The error for an unknown mechanism", error.control_code, _SECURITY_ERROR)
        if "PLAIN" in await client.read_mechanisms():
            # Nobody has this password, because it is new each time
            login = f"\0lxi-validator\0{secrets.token_urlsafe()}"
            if await client.log_in("PLAIN", login.encode()):
                raise Failed("The device accepts a user that does not exist")


@registry.rule("22.13.4", "HiSLIP clients can log in with ANONYMOUS, PLAIN and SCRAM")
async def _mechanisms(device: Device) -> None:
    if SECURITY not in (await load_document(device)).functions:
        raise Skipped(f"The device does not declare {SECURITY}")
    async with await _connect(device, encrypt_if_required=False) as client:
        if not client.can_encrypt:
            raise Failed("The device can't encrypt HiSLIP, and so has no login")
        await client.encrypt()
        offered = await client.read_mechanisms()
    # The names of SCRAM also contain the hash function
    families = {name.partition("-")[0] for name in offered}
    if missing := [name for name in ("ANONYMOUS", "PLAIN", "SCRAM") if name not in families]:
        raise Failed(f"The device offers {', '.join(offered)}, but not {', '.join(missing)}")


@asynccontextmanager
async def _connect_encrypted(device: Device) -> AsyncIterator[Client]:
    async with await _connect(device, encrypt_if_required=False) as client:
        if not client.can_encrypt:
            raise Skipped("The device does not have encryption, which is optional")
        await client.encrypt()
        yield client
