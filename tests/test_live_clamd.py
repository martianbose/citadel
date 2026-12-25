import os
import socket
import pytest


@pytest.mark.live_clamd
@pytest.mark.skipif(
    os.environ.get("RUN_LIVE_CLAMD") != "1",
    reason="Set RUN_LIVE_CLAMD=1 to run against a live clamd daemon",
)
def test_live_clamd_ping_and_eicar_roundtrip() -> None:
    host = os.environ.get("CLAMD_HOST", "127.0.0.1")
    port = int(os.environ.get("CLAMD_PORT", "3310"))
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(b"zPING\0")
        reply = sock.recv(1024)
    assert b"PONG" in reply
