"""The command line."""

import argparse
import asyncio
import os
from collections.abc import Sequence
from pathlib import Path

from . import (
    api,
    api_changes,
    discovery,
    hislip_checks,
    identification,
    ipv6,
    name_conflicts,
    scpi_raw,
    security,
    settings,
    vxi11,
    web,
)
from .checks import Feature, Status, run
from .device import DEFAULT_USER, HTTP_PORT, HTTPS_PORT, Device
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
    *ipv6.registry.checks,
    *scpi_raw.registry.checks,
    # Late, because they write to the device
    *api_changes.registry.checks,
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
        help="also read the configuration through the LXI API and send it back. This needs the "
        "password. A fixed address that the device keeps for the time without DHCP is replaced by "
        "the current address.",
    )
    parser.add_argument(
        "--user",
        default=DEFAULT_USER,
        help="who logs in to the device (default: %(default)s)",
    )
    parser.add_argument(
        "--known-faults",
        type=Path,
        metavar="FILE",
        help="a text file with the checks that the device does not pass yet, one number per line",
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
        unknown = known_faults - {check.id for check in CHECKS}
        if unknown:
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
    )
    results = asyncio.run(run(CHECKS, device, known_faults, {Feature(name) for name in required}))
    print(format_text(results))
    if options.junit is not None:
        write_junit(results, options.junit)
    return int(any(result.status is Status.FAILED for result in results))


def _read_known_faults(path: Path) -> set[str]:
    """Read the numbers of the checks. The rest of a line after # is a comment."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return {number for line in lines if (number := line.partition("#")[0].strip())}


if __name__ == "__main__":
    raise SystemExit(main())
