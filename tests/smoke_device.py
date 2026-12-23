"""Runs the fake device of the tests for the smoke test of the container, until it is stopped.

It prints the arguments that the validator needs to find it.
"""

import threading

from conftest import FakeDevice

device = FakeDevice(multicast=True)
ports = f"--https-port {device.https.server_port} --http-port {device.http.server_port}"
print(ports, "127.0.0.1", flush=True)
threading.Event().wait()
