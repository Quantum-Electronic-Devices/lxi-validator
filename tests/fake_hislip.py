"""A small HiSLIP server that follows the rules, except for the faults that a test turns on."""

import asyncio
import ssl
import struct
import threading
from collections.abc import Callable
from contextlib import suppress
from functools import partial

_HEADER = struct.Struct("!2sBBIQ")
_FIRST_ID = 0xFFFFFF00


class FakeHislip:
    def __init__(self, context: ssl.SSLContext) -> None:
        self.context = context
        self.mechanisms = "ANONYMOUS PLAIN SCRAM-SHA-256"
        self.faults: set[str] = set()
        self.first_control_code = 0
        self.sub_addresses: set[bytes] = set()
        self._sessions: dict[int, _Session] = {}
        self.exclusive: _Session | None = None
        self.shared: dict[_Session, bytes] = {}
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        start = asyncio.start_server(self._serve, "127.0.0.1", 0)
        self._server = asyncio.run_coroutine_threadsafe(start, self._loop).result()
        self.port: int = self._server.sockets[0].getsockname()[1]

    def close(self) -> None:
        if self._loop.is_closed():
            return

        async def stop() -> None:
            self._server.close()
            tasks = asyncio.all_tasks() - {asyncio.current_task()}
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        asyncio.run_coroutine_threadsafe(stop(), self._loop).result()
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join()
        self._loop.close()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        session = None
        connection = _Connection(reader, writer)
        try:
            type, _, parameter, payload = await connection.receive()
            if type == 0:
                self.sub_addresses.add(payload)
                session = _Session(self, connection)
                number = len(self._sessions) + 1
                self._sessions[number] = session
                version = 0x0101 if "old version" in self.faults else 0x0200
                if "ignores version" not in self.faults:
                    version = min(version, parameter >> 16)
                connection.write(_pack(1, self.first_control_code, version << 16 | number))
                receive = session.receive
            else:
                owner = self._sessions[parameter & 0xFFFF]
                owner.asynchronous = connection
                connection.write(_pack(18, int("no encryption" not in self.faults)))
                receive = owner.receive_asynchronous
            while True:
                await self._handle(receive, connection)
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            if session is not None and "locks stay" not in self.faults:
                session.release_all()
            connection.close()

    async def _handle(
        self,
        receive: Callable[[int, int, int, bytes], bool],
        connection: "_Connection",
    ) -> None:
        try:
            type, code, parameter, payload = await connection.receive()
        except ValueError:
            if "accepts any header" in self.faults:
                return
            for session in self._sessions.values():
                if connection is session.synchronous and session.asynchronous is not None:
                    session.asynchronous.write(_pack(2, 1))
            connection.write(_pack(2, 1))
            raise ConnectionAbortedError from None
        if type in (28, 29, 31, 32):
            await self._switch_encryption(type, connection)
            return
        if (
            self.first_control_code & 0b110
            and not connection.is_encrypted
            and type != 15
            and "encryption is optional" not in self.faults
        ):
            connection.write(_pack(2, 5))
            raise ConnectionAbortedError
        if not receive(type, code, parameter, payload) and "ignores messages" not in self.faults:
            connection.write(_pack(3, 3 if type >= 128 else 1))

    async def _switch_encryption(self, type: int, connection: "_Connection") -> None:
        fault = "refuses encryption" if type == 29 else "keeps encryption"
        if type in (29, 32):
            is_possible = fault not in self.faults
            connection.write(_pack(type + 1, 1 if is_possible else 3))
            if not is_possible:
                return
        if type in (28, 29):
            await connection.start_tls(self.context)
        else:
            await connection.end_tls()

    def is_blocked(self, session: "_Session") -> bool:
        if "ignores locks" in self.faults:
            return False
        if self.exclusive is not None:
            return self.exclusive is not session
        return bool(self.shared) and session not in self.shared


class _Session:
    def __init__(self, server: FakeHislip, synchronous: "_Connection") -> None:
        self._server = server
        self.synchronous = synchronous
        self.asynchronous: _Connection | None = None
        self._waiting: list[tuple[int, bytes]] = []
        self._last_id = 0
        self._has_answer = False
        self._sre = 0
        self._mechanism = ""
        self._is_overlapped = False
        self._is_clearing = False
        self._next_answer_id = _FIRST_ID

    def receive(self, type: int, code: int, parameter: int, payload: bytes) -> bool:
        if type == 7:
            if not self._is_clearing:
                self._last_id = parameter
                self._waiting.append((parameter, payload))
                self.run_waiting()
        elif type == 8:
            self._is_clearing = False
            self._is_overlapped = bool(code & 1) and "one mode" not in self._server.faults
            self._next_answer_id = _FIRST_ID
            self.synchronous.write(_pack(9, int(self._is_overlapped)))
            if "keeps answer" in self._server.faults:
                self._answer(_FIRST_ID, "Example Maker,Model 1,42,1.0")
        elif type == 34:
            self.synchronous.write(_pack(35, payload=self._server.mechanisms.encode()))
        elif type == 36:
            self._mechanism = payload.decode()
            if self._mechanism not in self._server.mechanisms.split():
                is_wrong = "wrong login error" in self._server.faults
                self.synchronous.write(_pack(3, 0 if is_wrong else 5))
        elif type == 37:
            is_accepted = self._mechanism == "ANONYMOUS" or "any login" in self._server.faults
            self.synchronous.write(_pack(38, int(is_accepted)))
        else:
            return False
        return True

    def run_waiting(self) -> None:
        while self._waiting and not self._server.is_blocked(self):
            message_id, payload = self._waiting.pop(0)
            text = payload.decode().strip()
            if text == "*IDN?":
                identity = "Unknown" if "short identity" in self._server.faults else None
                self._answer(message_id, identity or "Example Maker,Model 1,42,1.0")
            elif text == "*OPC?":
                self._answer(message_id, "1")
            elif text == "*SRE?":
                self._answer(message_id, str(self._sre))
            else:
                self._sre = int(text.removeprefix("*SRE "))

    def _answer(self, message_id: int, text: str) -> None:
        faults = self._server.faults
        if self._is_overlapped:
            message_id = self._next_answer_id
            self._next_answer_id += 2
            if "loses answers" in faults and text == "1":
                return
        elif "keeps old answers" in faults and text == "1":
            text = "Example Maker,Model 1,42,1.0"
        self._has_answer = True
        self.synchronous.write(_pack(7, 0, message_id, f"{text}\n".encode()))
        if self._sre and self.asynchronous is not None and "no request" not in faults:
            self.asynchronous.write(_pack(20, 0x50))

    def receive_asynchronous(self, type: int, code: int, parameter: int, payload: bytes) -> bool:
        assert self.asynchronous is not None
        answer: bytes
        match type:
            case 4 if code:
                self._lock_task = asyncio.create_task(self._wait_for_lock(payload, parameter))
                return True
            case 4:
                answer = _pack(5, self._unlock())
            case 10:
                answer = _pack(11)
            case 15:
                size = 0 if "no size" in self._server.faults else 1 << 20
                answer = _pack(16, payload=size.to_bytes(8, "big"))
            case 19:
                self._is_clearing = True
                self._waiting.clear()
                self._has_answer = False
                answer = _pack(23)
            case 21:
                if code and "answer stays" not in self._server.faults:
                    self._has_answer = False
                is_available = self._has_answer and parameter == self._last_id
                if "no answer bit" in self._server.faults:
                    is_available = False
                answer = _pack(22, 0x10 if is_available else 0)
            case 24:
                holders = {*self._server.shared, self._server.exclusive} - {None}
                count = 0 if "no lock info" in self._server.faults else len(holders)
                answer = _pack(25, int(self._server.exclusive is not None), count)
            case _:
                return False
        self.asynchronous.write(answer)
        return True

    async def _wait_for_lock(self, key: bytes, milliseconds: int) -> None:
        assert self.asynchronous is not None
        result = self._lock(key)
        for _ in range(milliseconds // 10):
            if result:
                break
            await asyncio.sleep(0.01)
            result = self._lock(key)
        self.asynchronous.write(_pack(5, result))

    def _lock(self, key: bytes) -> int:
        server = self._server
        if server.exclusive is self or (key and self in server.shared):
            return 3
        if server.exclusive is not None:
            return 0
        if key:
            if server.shared and key not in server.shared.values():
                return 0
            server.shared[self] = key
        elif server.shared.keys() - {self}:
            return 0
        else:
            server.exclusive = self
        return 1

    def _unlock(self) -> int:
        server = self._server
        if server.exclusive is self:
            server.exclusive = None
            result = 1
        elif server.shared.pop(self, None) is not None:
            result = 2
        else:
            return 3
        for session in server._sessions.values():
            session.run_waiting()
        return result

    def release_all(self) -> None:
        while self._unlock() != 3:
            pass


class _Connection:
    """A TCP connection that can switch TLS on and off."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        self._tls: ssl.SSLObject | None = None
        self._input = ssl.MemoryBIO()
        self._output = ssl.MemoryBIO()

    @property
    def is_encrypted(self) -> bool:
        return self._tls is not None

    def write(self, data: bytes) -> None:
        if self._tls is not None:
            self._tls.write(data)
            data = self._output.read()
        self._writer.write(data)

    async def receive(self) -> tuple[int, int, int, bytes]:
        header = await self._read(_HEADER.size)
        prologue, type, code, parameter, size = _HEADER.unpack(header)
        if prologue != b"HS":
            raise ValueError(prologue)
        return type, code, parameter, await self._read(size)

    async def start_tls(self, context: ssl.SSLContext) -> None:
        tls = context.wrap_bio(self._input, self._output, server_side=True)
        await self._run(tls.do_handshake)
        self._tls = tls

    async def end_tls(self) -> None:
        assert self._tls is not None
        await self._run(self._tls.unwrap)
        self._tls = None

    def close(self) -> None:
        if self._tls is not None:
            # Tells the client about the end, without waiting for its answer
            with suppress(ssl.SSLError):
                self._tls.unwrap()
            self._writer.write(self._output.read())
        self._writer.close()

    async def _read(self, size: int) -> bytes:
        data = b""
        while self._tls is not None and len(data) < size:
            received = await self._run(partial(self._tls.read, size - len(data)))
            if not received:
                raise asyncio.IncompleteReadError(data, size)
            data += received
        return data if self._tls is not None else await self._reader.readexactly(size)

    async def _run[T](self, operation: Callable[[], T]) -> T:
        while True:
            try:
                return operation()
            except ssl.SSLWantReadError:
                self._writer.write(self._output.read())
                # One byte at a time, so that nothing from after the end of TLS is lost
                self._input.write(await self._reader.readexactly(1))
            finally:
                self._writer.write(self._output.read())


def _pack(type: int, code: int = 0, parameter: int = 0, payload: bytes = b"") -> bytes:
    return _HEADER.pack(b"HS", type, code, parameter, len(payload)) + payload
