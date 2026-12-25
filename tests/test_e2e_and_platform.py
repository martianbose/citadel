import socket
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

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
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(2.0)
    port = srv.getsockname()[1]

        def serve_once() -> None:
            conn = None
            try:
                conn, _ = srv.accept()
                conn.settimeout(2.0)
                buf = bytearray()

                def recv_until_nul() -> bytes:
                    while b"\0" not in buf:
                        part = conn.recv(4096)
                        if not part:
                            out = bytes(buf)
                            buf.clear()
                            return out
                        buf.extend(part)
                    idx = buf.index(b"\0") + 1
                    out = bytes(buf[:idx])
                    del buf[:idx]
                    return out

                def recv_exact(n: int) -> bytes:
                    while len(buf) < n:
                        part = conn.recv(max(4096, n - len(buf)))
                        if not part:
                            break
                        buf.extend(part)
                    out = bytes(buf[:n])
                    del buf[:n]
                    return out

                cmd = recv_until_nul()
                if cmd.startswith((b"zINSTREAM", b"INSTREAM")):
                    while True:
                        hdr = recv_exact(4)
                        if len(hdr) < 4:
                            break
                        (size,) = struct.unpack("!I", hdr)
                        if size == 0:
                            break
                        recv_exact(size)
                conn.sendall(b"stream: Eicar-Test-Signature FOUND\0")
            except OSError:
                pass
            finally:
                for sock in (conn, srv):
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass

    t = threading.Thread(target=serve_once, daemon=True)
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

    exit_code = handle_scan_file(sample, gate_policy, audit_log_path=audit_log)
    t.join(timeout=2.0)

    assert exit_code == 2

def test_docker_client_respects_timeout_arg():
    with patch("agent.monitor.docker.from_env") as from_env:
        client = from_env.return_value
        client.ping.return_value = True
        created = create_docker_client(timeout=7)
        assert created is client
        from_env.assert_called_once_with(timeout=7)
