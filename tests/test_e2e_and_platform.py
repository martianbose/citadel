import json
import socket
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

from agent.audit_log import append_event, verify_chain
from agent.monitor import create_docker_client, load_and_validate_policy
from agent.cli import handle_scan_file


def test_schema_rejects_drifted_nested_sandbox_key(tmp_path: Path):
    policy_file = tmp_path / "drifted.yaml"
    policy_file.write_text(
        "\n".join([
            'version: "1.0"',
            "sandbox:",
            '  container_name: "citadel-session"',
            '  image: "citadel-sandbox:latest"',
            "  max_runtime_seconds: 60",
            "  max_pids: 32",
            '  seccomp_profile: "sandbox/seccomp-profile.json"',
            "  rogue_flag: true",
            "network:",
            '  default_action: "DENY"',
            "security_gates: {}",
        ]) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Policy schema validation failed"):
        load_and_validate_policy(policy_file)


def test_e2e_eicar_against_local_clamd_stub(tmp_path: Path):
    import struct

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    srv.settimeout(0.25)
    port = srv.getsockname()[1]
    stop_event = threading.Event()

    def serve_loop() -> None:
        try:
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(2.0)
                    try:
                        cmd = conn.recv(16)
                        if cmd.startswith(b"PING") or cmd.startswith(b"nPING"):
                            conn.sendall(b"PONG\n")
                            continue
                        while True:
                            hdr = b""
                            while len(hdr) < 4:
                                part = conn.recv(4 - len(hdr))
                                if not part:
                                    break
                                hdr += part
                            if len(hdr) < 4:
                                break
                            (size,) = struct.unpack("!I", hdr)
                            if size == 0:
                                break
                            rem = size
                            while rem > 0:
                                part = conn.recv(min(4096, rem))
                                if not part:
                                    break
                                rem -= len(part)
                        conn.sendall(b"stream: Eicar-Test-Signature FOUND\0")
                        try:
                            conn.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        while conn.recv(4096):
                            pass
                    except OSError:
                        pass
        finally:
            try:
                srv.close()
            except OSError:
                pass

    t = threading.Thread(target=serve_loop, daemon=True)
    t.start()

    q_dir = tmp_path / "quarantine"
    audit_log = tmp_path / "audit.jsonl"
    sample = tmp_path / "eicar_test.com"
    sample.write_text(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        encoding="ascii",
    )

    gate_policy = {
        "malware_scan": {
            "enabled": True,
            "clamd_host": "127.0.0.1",
            "clamd_port": port,
            "fail_closed": True,
            "quarantine_dir": str(q_dir),
        }
    }

    try:
        exit_code = handle_scan_file(sample, gate_policy, audit_log_path=audit_log)
    finally:
        stop_event.set()
        t.join(timeout=2.0)

    assert exit_code == 2
    assert not sample.exists()
    quarantined = list(q_dir.glob("*.quarantine"))
    assert len(quarantined) == 1
    assert (q_dir / f"{quarantined[0].name}.meta").exists()

    append_event("eicar_e2e_verified", log_path=audit_log, meta={"exit_code": exit_code})
    ok, errors = verify_chain(audit_log)
    assert ok and not errors
    events = [json.loads(line)["event"] for line in audit_log.read_text(encoding="utf-8").splitlines()]
    assert events == ["file_quarantined", "eicar_e2e_verified"]

def test_docker_client_respects_timeout_arg():
    with patch("agent.monitor.docker.from_env") as from_env:
        client = from_env.return_value
        client.ping.return_value = True
        created = create_docker_client(timeout=7)
        assert created is client
        from_env.assert_called_once_with(timeout=7)
