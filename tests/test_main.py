import sys
from pathlib import Path
from xml.etree import ElementTree

import pytest
from conftest import FakeDevice, Reply

from lxi_validator.__main__ import CHECKS, main


def _arguments(fake: FakeDevice) -> list[str]:
    ports = ["--https-port", str(fake.https.server_port), "--http-port", str(fake.http.server_port)]
    return ["127.0.0.1", "--timeout", "5", *ports]


def test_numbers_are_unique() -> None:
    assert len({check.id for check in CHECKS}) == len(CHECKS)


def test_exit_codes(fake: FakeDevice, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_arguments(fake)) == 0

    fake.replies["POST /lxi/identification"] = Reply(405, "text/plain", "No")
    assert main(_arguments(fake)) == 1
    assert "failed       23.10.4.4" in capsys.readouterr().out

    known_faults = tmp_path / "known-faults.txt"
    known_faults.write_text("# A comment\n\n23.10.4.4  # Another one\n")
    assert main([*_arguments(fake), "--known-faults", str(known_faults)]) == 0
    assert "known fault  23.10.4.4" in capsys.readouterr().out


def test_skipped_check(fake: FakeDevice, capsys: pytest.CaptureFixture[str]) -> None:
    fake.replace("GET /lxi", '<img src="logo.png" alt="LXI">', "")
    assert main(_arguments(fake)) == 1
    assert "failed       9.9 " in capsys.readouterr().out
    assert main([*_arguments(fake), "--skip", "9.9, 9.3"]) == 0
    output = capsys.readouterr().out
    assert "skipped      9.9 " in output
    assert "skipped      9.3 " in output


def test_unknown_number(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    known_faults = tmp_path / "known-faults.txt"
    known_faults.write_text("99.9\n")
    with pytest.raises(SystemExit) as info:
        main(["127.0.0.1", "--known-faults", str(known_faults)])
    assert info.value.code == 2
    assert "99.9" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(["127.0.0.1", "--skip", "9.9,99.8"])
    assert "99.8" in capsys.readouterr().err


def test_junit(fake: FakeDevice, tmp_path: Path) -> None:
    # A control character from the device must not make the file invalid
    fake.replace("GET /lxi/identification", "LXI HiSLIP", "&#x9b;31m")
    path = tmp_path / "results.xml"
    assert main([*_arguments(fake), "--junit", str(path)]) == 1
    suite = ElementTree.parse(path).getroot()
    failures = [case.get("name", "") for case in suite.iter("testcase") if len(case)]
    assert suite.get("tests") == str(len(CHECKS)) == str(len(suite))
    assert any(name.startswith("10.2.5 ") for name in failures)


@pytest.mark.parametrize("option", ["--ciphers", "--required-ciphers"])
def test_unknown_cipher(option: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as info:
        main(["127.0.0.1", option, "AES128-SHA:AES128-SAH"])
    assert info.value.code == 2
    assert "'AES128-SAH'" in capsys.readouterr().err


@pytest.mark.skipif(sys.version_info >= (3, 15), reason="Python can choose this cipher")
def test_cipher_of_tls_1_3_in_an_old_python(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["127.0.0.1", "--required-ciphers", "TLS_AES_128_GCM_SHA256"])
    assert "needs Python 3.15" in capsys.readouterr().err
