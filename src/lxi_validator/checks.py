"""What a check is, and how the checks run."""

from collections.abc import Awaitable, Callable, Collection, Iterable
from dataclasses import dataclass
from enum import Enum, StrEnum

from .device import Device


class Status(Enum):
    PASSED = "passed"
    FAILED = "failed"
    KNOWN = "known fault"
    WARNING = "warning"
    BY_HAND = "by hand"
    SKIPPED = "skipped"


class Outcome(Exception):
    """Ends a check with a result other than passed."""

    status: Status


class Failed(Outcome):
    """The device does not do what the rule or the recommendation asks for."""

    status = Status.FAILED


class ByHand(Outcome):
    """The program can't decide this, so a person has to look."""

    status = Status.BY_HAND


class Skipped(Outcome):
    """The rule does not apply to this device, or something it builds on is missing."""

    status = Status.SKIPPED


class Feature(StrEnum):
    """What a device can have, but does not need."""

    CLOCK_SYNCHRONIZATION = "clock-synchronization"
    EVENT_MESSAGING = "event-messaging"
    HISLIP = "hislip"
    HISLIP_ENCRYPTION = "hislip-encryption"
    HISLIP_OVERLAPPED = "hislip-overlapped"
    LXI_API = "lxi-api"
    SCPI_RAW = "scpi-raw"
    SECURITY = "security"
    TIMESTAMPED_DATA = "timestamped-data"
    TRIGGER_BUS = "trigger-bus"
    VXI_11 = "vxi-11"
    IPV6 = "ipv6"


class Unsupported(Skipped):
    """The device does not have an optional feature. Only a fault if the user requires it."""

    def __init__(self, feature: Feature, message: str) -> None:
        super().__init__(message)
        self.feature = feature


type Function = Callable[[Device], Awaitable[None]]


@dataclass(frozen=True)
class Check:
    id: str
    """The number of the rule. A suffix tells apart several checks of one rule."""
    title: str
    """What the device should do."""
    function: Function
    is_recommendation: bool


@dataclass(frozen=True)
class Result:
    check: Check
    status: Status
    message: str = ""


class Registry:
    """Collects the checks of a module, in their order."""

    def __init__(self) -> None:
        self.checks: list[Check] = []

    def rule(self, id: str, title: str) -> Callable[[Function], Function]:
        """Register a check of a rule, which the device must follow."""
        return self._register(id, title, is_recommendation=False)

    def recommendation(self, id: str, title: str) -> Callable[[Function], Function]:
        """Register a check of a recommendation. Not following it is only a warning."""
        return self._register(id, title, is_recommendation=True)

    def _register(
        self, id: str, title: str, *, is_recommendation: bool
    ) -> Callable[[Function], Function]:
        def register(function: Function) -> Function:
            self.checks.append(Check(id, title, function, is_recommendation))
            return function

        return register


async def run(
    checks: Iterable[Check],
    device: Device,
    known_faults: Iterable[str] = (),
    required_features: Collection[Feature] = (),
    skipped: Collection[str] = (),
) -> list[Result]:
    """Run the checks one after the other, because some devices accept only a few connections.

    A known fault is a check that the device is not expected to pass yet. If it passes, it counts
    as failed, so that the list of known faults stays up to date.

    A check of a required feature fails if the device does not have the feature.

    The skipped checks do not run at all.
    """
    known = set(known_faults)
    return [
        Result(check, Status.SKIPPED, "The user has turned this off")
        if check.id in skipped
        else await _run_check(check, device, check.id in known, required_features)
        for check in checks
    ]


async def _run_check(
    check: Check, device: Device, is_known: bool, required_features: Collection[Feature]
) -> Result:
    try:
        await check.function(device)
    except Outcome as outcome:
        status = outcome.status
        if isinstance(outcome, Unsupported) and outcome.feature in required_features:
            status = Status.FAILED
        if status is Status.FAILED and is_known:
            status = Status.KNOWN
        elif status is Status.FAILED and check.is_recommendation:
            status = Status.WARNING
        return Result(check, status, str(outcome))
    except Exception as error:
        # A device can answer in ways that nobody thought of. The other checks still have to run.
        return Result(
            check, Status.FAILED, f"The check itself broke: {type(error).__name__}: {error}"
        )
    if is_known:
        return Result(
            check, Status.FAILED, "The device passes now. Remove this check from the known faults."
        )
    return Result(check, Status.PASSED)
