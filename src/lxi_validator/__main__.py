"""The command line."""

import argparse
import asyncio
import os
import ssl
import sys
from collections.abc import Sequence
from pathlib import Path

from . import (
    api,
    api_changes,
    certificate_changes,
    discovery,
    hislip_checks,
    identification,
    ipv6,
    name_conflicts,
    ping,
    scpi_raw,
    security,
    settings,
    sync,
    vxi11,
    web,
)
from .checks import Feature, Status, run
from .device import (
    DEFAULT_USER,
    HTTP_PORT,
    HTTPS_PORT,
    WEAK_CIPHERS,
    Device,
    cipher_context,
    is_for_tls_1_3,
)
from .report import format_text, write_junit

_REQUIRE_VARIABLE = "LXI_VALIDATOR_REQUIRE"
# Not an option, because everyone on the computer can see those
_PASSWORD_VARIABLE = "LXI_VALIDATOR_PASSWORD"

CHECKS = [
    *discovery.registry.checks,
    *identification.registry.checks,
    *api.registry.checks,
    *web.registry.checks,
    *settings.registry.checks,
    *security.registry.checks,
    *hislip_checks.registry.checks,
    *vxi11.registry.checks,
    *ping.registry.checks,
    *sync.registry.checks,
    *ipv6.registry.checks,
    *scpi_raw.registry.checks,
    # Late, because they write to the device
    *api_changes.registry.checks,
    *certificate_changes.registry.checks,
    # The last ones, because they give the device other names
    *name_conflicts.registry.checks,
]


def main(arguments: Sequence[str] | None = None) -> int:
    """Check a device. Return 0 if it breaks no rule, and 1 if it does."""
    parser = argparse.ArgumentParser(
        prog="lxi-validator",
        description="Check whether a device follows the LXI specifications.",
        epilog=f"The environment variable {_PASSWORD_VARIABLE} can contain the password of the "
        "device. Without it, some checks are skipped.",
    )
    parser.add_argument("host", help="the address or the name of the device")
    parser.add_argument("--https-port", type=int, default=HTTPS_PORT, metavar="PORT")
    parser.add_argument("--http-port", type=int, default=HTTP_PORT, metavar="PORT")
    parser.add_argument(
        "--timeout",
        type=float,
        default=10,
        metavar="SECONDS",
        help="how long to wait for an answer (default: %(default)s)",
    )
    parser.add_argument(
        "--name-conflicts",
        type=float,
        metavar="SECONDS",
        help="also take the names of the device in mDNS, and wait this long for new ones. "
        "Some devices have to be restarted in this time. The device then keeps its new names.",
    )
    parser.add_argument(
        "--allow-changes",
        action="store_true",
        help="also write to the device: send the configuration back through the LXI API, and add "
        "and delete certificates. This needs the password. A fixed address that the device keeps "
        "for the time without DHCP is replaced by the current address.",
    )
    parser.add_argument(
        "--user",
        default=DEFAULT_USER,
        help="who logs in to the device (default: %(default)s)",
    )
    parser.add_argument(
        "--ciphers",
        type=_parse_ciphers,
        metavar="LIST",
        help="the ciphers that the web server should refuse, with the names of OpenSSL "
        f"and separated by colons (default: {WEAK_CIPHERS})",
    )
    parser.add_argument(
        "--required-ciphers",
        type=_parse_required_ciphers,
        default="",
        metavar="LIST",
        help="the ciphers that the web server has to accept, in the same format",
    )
    parser.add_argument(
        "--known-faults",
        type=Path,
        metavar="FILE",
        help="a text file with the checks that the device does not pass yet, one number per line",
    )
    parser.add_argument(
        "--skip",
        default="",
        metavar="NUMBERS",
        help="the checks to leave out, separated by commas, for example 9.9 for a device that does "
        "not have the LXI logo yet",
    )
    parser.add_argument(
        "--require",
        metavar="FEATURES",
        default=os.environ.get(_REQUIRE_VARIABLE, ""),
        help="optional features that the device must have, separated by commas: "
        f"{', '.join(Feature)} (default: the environment variable {_REQUIRE_VARIABLE})",
    )
    parser.add_argument(
        "--junit", type=Path, metavar="FILE", help="also write the results in the JUnit format"
    )
    options = parser.parse_args(arguments)
    required = {name.strip() for name in options.require.split(",")} - {""}
    if unknown := required - set(Feature):
        parser.error(f"there are no features with the names {', '.join(sorted(unknown))}")
    known_faults = set()
    if options.known_faults is not None:
        try:
            known_faults = _read_known_faults(options.known_faults)
        except (OSError, UnicodeDecodeError) as error:
            parser.error(f"can't read the known faults: {error}")
    skipped = {number.strip() for number in options.skip.split(",")} - {""}
    if unknown := (known_faults | skipped) - {check.id for check in CHECKS}:
        parser.error(f"there are no checks with the numbers {', '.join(sorted(unknown))}")
    device = Device(
        options.host,
        https_port=options.https_port,
        http_port=options.http_port,
        timeout=options.timeout,
        conflict_seconds=options.name_conflicts,
        allow_changes=options.allow_changes,
        user=options.user,
        password=os.environ.get(_PASSWORD_VARIABLE, ""),
        ciphers=options.ciphers or WEAK_CIPHERS,
        required_ciphers=options.required_ciphers,
    )
    results = asyncio.run(
        run(CHECKS, device, known_faults, {Feature(name) for name in required}, skipped)
    )
    print(format_text(results))
    if options.junit is not None:
        write_junit(results, options.junit)
    return int(any(result.status is Status.FAILED for result in results))


def _parse_ciphers(text: str) -> str:
    """Refuse names that OpenSSL would ignore, because then nothing would test them."""
    for name in text.split(":"):
        if name.startswith(("!", "-", "+", "@")):
            # This changes the list instead of adding to it
            continue
        _check_cipher(name)
    return text


def _parse_required_ciphers(text: str) -> str:
    # The server has to accept each one, so there is nothing to remove from the list
    for name in text.split(":") if text else ():
        _check_cipher(name)
    return text


def _check_cipher(name: str) -> None:
    try:
        cipher_context([name])
    except ssl.SSLError as error:
        if is_for_tls_1_3(name) and sys.version_info < (3, 15):
            raise argparse.ArgumentTypeError(
                f"{name} is for TLS 1.3, which needs Python 3.15"
            ) from error
        raise argparse.ArgumentTypeError(f"this computer has no cipher {name!r}") from error


def _read_known_faults(path: Path) -> set[str]:
    """Read the numbers of the checks. The rest of a line after # is a comment."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return {number for line in lines if (number := line.partition("#")[0].strip())}


if __name__ == "__main__":
    raise SystemExit(main())
