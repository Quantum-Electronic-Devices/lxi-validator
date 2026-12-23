"""Writes the results, for people and for CI."""

from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from xml.etree import ElementTree

from .checks import Result, Status


def format_text(results: Sequence[Result]) -> str:
    """Return one line for each check, the reasons below it, and a summary."""
    id_width = max((len(result.check.id) for result in results), default=0)
    status_width = max(len(status.value) for status in Status)
    lines = []
    for result in results:
        lines.append(
            f"{result.status.value:{status_width}}  {result.check.id:{id_width}}  "
            f"{result.check.title}"
        )
        indent = " " * (status_width + id_width + 4)
        lines += [indent + line for line in _printable(result.message).splitlines()]
    counts = Counter(result.status for result in results)
    summary = ", ".join(f"{counts[status]} {status.value}" for status in Status if counts[status])
    return "\n".join([*lines, "", summary])


def write_junit(results: Sequence[Result], path: Path) -> None:
    """Write the results in the format of JUnit, which most CI systems can show."""
    counts = Counter(result.status for result in results)
    failed = counts[Status.FAILED]
    suite = ElementTree.Element(
        "testsuite",
        name="lxi-validator",
        tests=str(len(results)),
        failures=str(failed),
        skipped=str(len(results) - failed - counts[Status.PASSED]),
    )
    for result in results:
        case = ElementTree.SubElement(
            suite, "testcase", classname="lxi", name=f"{result.check.id} {result.check.title}"
        )
        if result.status is Status.PASSED:
            continue
        # The format has no better place for results between passed and failed
        kind = "failure" if result.status is Status.FAILED else "skipped"
        message = f"{result.status.value}: {_printable(result.message)}"
        ElementTree.SubElement(case, kind, message=message)
    ElementTree.indent(suite)
    ElementTree.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def _printable(text: str) -> str:
    """Replace control characters, because parts of the messages come from the device."""
    return "".join(
        char if char.isprintable() or char == "\n" else "\N{REPLACEMENT CHARACTER}" for char in text
    )
