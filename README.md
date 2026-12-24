[![Tests](https://img.shields.io/github/actions/workflow/status/Quantum-Electronic-Devices/lxi-validator/tests.yml?branch=master&label=tests&logo=github)](../../actions/workflows/tests.yml)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![License: GPL v3](https://img.shields.io/badge/License-GPL%20v3-blue.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/docker-%230db7ed.svg?style=flat&logo=docker&logoColor=white)](../../pkgs/container/lxi-validator)

# lxi-validator

Checks over the network whether a device follows the
[LXI specifications](https://public.lxistandard.org/specifications.html), and names the rule behind
each fault. It does not replace the official conformance test.

<!-- START doctoc generated TOC please keep comment here to allow auto update -->
<!-- DON'T EDIT THIS SECTION, INSTEAD RE-RUN doctoc TO UPDATE -->

## Contents

- [Features](#features)
- [Setup](#setup)
- [Usage](#usage)
- [Development](#development)
- [Licence](#licence)

<!-- END doctoc -->

## Features

- Discovery with mDNS and DNS-SD, including name conflicts
- HTTPS server
- Welcome page
- Page for the LAN configuration
- Identification document
- LXI API: reading and writing the configuration, login
- LXI Security: unsecure mode, ciphers, certificates
- Raw SCPI port
- VXI-11: discovery and identification
- Clock synchronization, event messages, wired trigger bus, timestamps: web pages, port for events
- Ping over IPv4 and IPv6
- IPv6: addresses, mDNS, web server, LXI API, control, settings
- HiSLIP: both modes, status byte, service request, device clear, locking, encryption, login

## Setup

    docker pull ghcr.io/quantum-electronic-devices/lxi-validator

## Usage

    docker run --rm --network host ghcr.io/quantum-electronic-devices/lxi-validator 192.168.1.2

The option `--network host` lets the container receive the answers of mDNS. It needs Linux, and the
device in the same network.

The numbers in the report are those of the rules in the LXI documents. The exit code is 1 if the
device breaks a rule. A recommendation that it does not follow is only a warning.

`--name-conflicts SECONDS` also checks what the device does if another one has its names. The device
then gets new names and keeps them, so this is off by default. Restart the device during this time if
it only looks for conflicts when it starts.

`--allow-changes` also checks writing: the validator reads the configuration through the LXI API and
sends it back. This needs the password too. Don't use it on a device whose settings you can't restore.
If the device keeps a fixed address for the time without DHCP, the current address replaces it.
If it has LXI Security, the validator also adds certificates and requests, and deletes them again. For
a moment, clients see another certificate. Some devices drop an old request to make room for a new one.

Optional features are checked if the device claims to have them, and have to work then. Otherwise
they are skipped. To require some of them, name them with `--require` or in an environment variable:

    docker run --rm --network host --env LXI_VALIDATOR_REQUIRE=hislip,hislip-encryption ghcr.io/quantum-electronic-devices/lxi-validator 192.168.1.2

Some checks have to log in to the device. For them, put the password into the environment variable
`LXI_VALIDATOR_PASSWORD`, and use `--user` if the user is not `admin`. Without a password they are
skipped. They only read the settings, unless you use `--allow-changes`:

    docker run --rm --network host --env LXI_VALIDATOR_PASSWORD ghcr.io/quantum-electronic-devices/lxi-validator 192.168.1.2

`--ciphers LIST` sets which ciphers the web server should refuse, instead of those that NIST does not allow.
It takes the names of OpenSSL, such as `ECDHE-RSA-CHACHA20-POLY1305:TLS_CHACHA20_POLY1305_SHA256`. Those
with `TLS_` are for TLS 1.3, and need Python 3.15, which the container has.
`--required-ciphers LIST` sets which ones it has to accept. The type of the certificate matters:
`ECDHE-RSA-...` needs an RSA key, and `ECDHE-ECDSA-...` one with an elliptic curve.

`--skip NUMBERS` leaves out checks, for example `--skip 9.9` for a device that does not have the LXI logo
yet. Several numbers are separated by commas.

For CI, `--junit FILE` also writes the results in the JUnit format. `--known-faults FILE` names a text
file with the checks that the device does not pass yet, one number per line, with comments after `#`.
They don't count as failed until the device passes them. Then the line has to be removed.

`--help` shows all options.

## Development

Python 3.12 or newer.

    python -m pip install --require-hashes --only-binary :all: -r requirements-dev.txt
    python -m pip install --no-deps --no-build-isolation -e .
    pre-commit install
    pre-commit run --all-files
    pytest

The hooks of pre-commit check the style and the types, and update the table of contents. After
`pre-commit install`, they run before each commit. CI runs them too.

After a change of the dependencies in `pyproject.toml`, write the files with the pinned versions again
with [uv](https://docs.astral.sh/uv/):

    uv pip compile pyproject.toml --universal --python-version 3.12 --generate-hashes --upgrade -o requirements.txt
    uv pip compile pyproject.toml --group build --group lint --group test --universal --python-version 3.12 --generate-hashes --upgrade -o requirements-dev.txt

Trivy looks for known vulnerabilities in the published container, after each change and every Monday. The
workflow "SBOM" lists what the container consists of.

## Licence

GPL-3.0-or-later, see [LICENSE](LICENSE). The LXI Consortium publishes the schemas in
`src/lxi_validator/schemas`.
