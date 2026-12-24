"""The device under test, as seen from the network."""

import asyncio
import re
import socket
import ssl
import sys
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass

import httpx

from .mdns import Service, browse

HTTP_PORT = 80
HTTPS_PORT = 443
DEFAULT_USER = "admin"
# NIST SP 800-52 allows none of these. OpenSSL ignores those that it does not have.
WEAK_CIPHERS = (
    "aNULL:eNULL:RC4:3DES:DES:MD5:SEED:IDEA:CAMELLIA:ARIA:CHACHA20:TLS_CHACHA20_POLY1305_SHA256"
)

_MAX_BODY_BYTES = 8 << 20
_MAX_REDIRECTS = 5
# The services that the LXI documents define
_SERVICE_TYPES = (
    "_http._tcp",
    "_lxi._tcp",
    "_hislip._tcp",
    "_scpi-raw._tcp",
    "_scpi-telnet._tcp",
    "_vxi-11._tcp",
)


class NoAnswer(Exception):
    """The device did not answer a request, or not in a usable way."""


@dataclass(frozen=True)
class Answer:
    url: str
    """The address of the last request, after all redirections."""
    status: int
    http_version: str
    content_type: str
    """Without parameters such as charset."""
    charset: str | None
    body: bytes
    has_basic_login: bool = False
    """Whether the browser should ask for a user and a password (RFC 7617)."""
    realm: str | None = None
    """What the user and the password are for, if the device wants them."""
    transfer_encoding: str = ""
    """The header Content-Transfer-Encoding, which LXI wants for some documents."""


class Device:
    """Sends requests to the device and keeps the answers, because many checks need the same."""

    def __init__(
        self,
        host: str,
        *,
        https_port: int = HTTPS_PORT,
        http_port: int = HTTP_PORT,
        timeout: float = 10,
        conflict_seconds: float | None = None,
        allow_changes: bool = False,
        user: str = DEFAULT_USER,
        password: str = "",
        ciphers: str = WEAK_CIPHERS,
        required_ciphers: str = "",
    ) -> None:
        self.host = host
        self.https_port = https_port
        self.http_port = http_port
        self.timeout = timeout
        self.conflict_seconds = conflict_seconds
        """How long to take the names of the device, or None to leave them alone."""
        self.names_after_conflict: tuple[Service, Service] | None = None
        """A service before and after the names were taken."""
        self.allow_changes = allow_changes
        """Whether checks may write to the device."""
        self.user = user
        self.password = password
        """Empty if it is unknown."""
        self.ciphers = ciphers
        """What the web server should be able to refuse, in the format of OpenSSL."""
        self.required_ciphers = required_ciphers
        """What the web server has to accept, each one alone. Empty to leave this out."""
        self._answers: dict[str, Answer | NoAnswer] = {}
        self._services: list[Service] | None = None

    async def find_address(self) -> str:
        """Return the IPv4 address of the device."""
        found = await asyncio.get_running_loop().getaddrinfo(
            self.host, None, family=socket.AF_INET, type=socket.SOCK_DGRAM
        )
        return str(found[0][4][0])

    async def services(self) -> list[Service]:
        """Return the LXI services that the device announces with mDNS."""
        if self._services is None:
            try:
                self._services = await self.browse(*_SERVICE_TYPES)
            except OSError:
                # The name of the device is unknown, or its network can't be reached
                self._services = []
        return self._services

    async def browse(self, *types: str) -> list[Service]:
        """Ask for the services of these types again."""
        return await browse(await self.find_address(), types)

    def url(self, path: str, *, encrypted: bool = True) -> str:
        """Return the address of a path on the device."""
        scheme, port = ("https", self.https_port) if encrypted else ("http", self.http_port)
        return str(httpx.URL(scheme=scheme, host=self.host, port=port, path=path))

    async def get(self, url: str) -> Answer:
        """Return the answer to a GET request, after redirections. Raises NoAnswer."""
        if url not in self._answers:
            try:
                self._answers[url] = await self.request("GET", url)
            except NoAnswer as error:
                self._answers[url] = error
        answer = self._answers[url]
        if isinstance(answer, NoAnswer):
            raise NoAnswer(str(answer))
        return answer

    async def request(
        self,
        method: str,
        url: str,
        *,
        http2: bool = False,
        login: tuple[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        content: bytes | None = None,
    ) -> Answer:
        """Send a request, with a user and a password if they are given. Raises NoAnswer."""
        try:
            async with (
                httpx.AsyncClient(
                    verify=insecure_context(),
                    http2=http2,
                    timeout=self.timeout,
                    follow_redirects=True,
                    max_redirects=_MAX_REDIRECTS,
                    # The device is on the local network, so a proxy would not find it
                    trust_env=False,
                    auth=login,
                    headers=headers,
                ) as client,
                client.stream(method, url, content=content) as response,
            ):
                body = b""
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > _MAX_BODY_BYTES:
                        raise NoAnswer(f"The answer of {url} is too long")
        except (httpx.HTTPError, httpx.InvalidURL) as error:
            raise NoAnswer(f"{method} {url}: {str(error) or type(error).__name__}") from error
        challenge = response.headers.get("www-authenticate", "")
        # There can be several challenges, and each can have other parameters before the realm
        basic = re.search(r'\bbasic\b(?:.*?\brealm="([^"]*)")?', challenge, re.IGNORECASE)
        return Answer(
            url=str(response.url),
            status=response.status_code,
            http_version=response.http_version,
            content_type=response.headers.get("content-type", "").partition(";")[0].strip().lower(),
            charset=response.charset_encoding,
            body=body,
            has_basic_login=response.status_code == 401 and basic is not None,
            realm=basic and basic[1],
            transfer_encoding=response.headers.get("content-transfer-encoding", "").lower(),
        )

    def localize(self, url: str, own_names: Collection[str]) -> str | None:
        """Replace a name of the device in a URL by the one that this program uses for it.

        The names of the device may be unknown to the computer that runs the check. Returns None
        if the URL is not absolute or belongs to something else.
        """
        try:
            parsed = httpx.URL(url)
        except httpx.InvalidURL:
            return None
        if parsed.scheme not in ("http", "https"):
            return None
        names = {name.lower().rstrip(".") for name in (*own_names, self.host)}
        names |= {f"{name}.local" for name in names}
        if parsed.host.rstrip(".") not in names:
            return None
        return str(parsed.copy_with(host=self.host))


def insecure_context() -> ssl.SSLContext:
    """Accept any certificate: most devices sign their own, which LXI allows."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def is_for_tls_1_3(cipher: str) -> bool:
    """OpenSSL gives only the ciphers of TLS 1.3 the names of the standard."""
    return cipher.startswith("TLS_")


def cipher_context(ciphers: Sequence[str]) -> ssl.SSLContext:
    """Offer only these ciphers, which must all be for TLS 1.3, or all for older versions.

    Raises an SSLError if this computer has none of them.
    """
    context = insecure_context()
    if not is_for_tls_1_3(ciphers[0]):
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        # Without this level, OpenSSL leaves out the weak ones
        context.set_ciphers(":".join([*ciphers, "@SECLEVEL=0"]))
    elif sys.version_info >= (3, 15):
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.set_ciphersuites(":".join(ciphers))
    else:
        raise ssl.SSLError("Choosing a cipher of TLS 1.3 needs Python 3.15")
    return context
