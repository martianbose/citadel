import json
import socket
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

from agent.audit_log import append_event, verify_chain
from agent.cli import main
from agent.monitor import load_and_validate_policy
from agent.scanner import ScanResult, scan_file_clamd
from agent.url_guard import evaluate_url


def test_verify_chain_detects_tampering(tmp_path: Path):
    log = tmp_path / "audit.jsonl"
    append_event("start", log_path=log, meta={"actor": "cli"})
    append_event("url_blocked", log_path=log, meta={"score": 0.9})
    ok, errs = verify_chain(log)
    assert ok and not errs

    lines = log.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["event"] = "tampered_event"
    lines[0] = json.dumps(tampered)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok_after, errs_after = verify_chain(log)
    assert not ok_after
    assert any("hash mismatch" in e for e in errs_after)


def test_cli_appends_audit_events_for_url_and_quarantine(tmp_path: Path):
    audit_log = tmp_path / "audit.jsonl"
    q_dir = tmp_path / "quarantine"
    sample = tmp_path / "eicar.com"
    sample.write_text("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR", encoding="ascii")

    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "\n".join([
            'version: "1.0"',
            "sandbox:",
            '  container_name: "citadel-session"',
            '  image: "citadel-sandbox:latest"',
            "  max_runtime_seconds: 60",
            "  max_pids: 32",
            '  seccomp_profile: "sandbox/seccomp-profile.json"',
            "network:",
            '  default_action: "DENY"',
            "security_gates:",
            "  malware_scan:",
            "    enabled: true",
            "    fail_closed: true",
            f'    quarantine_dir: "{q_dir}"',
            "  link_guard:",
            "    enabled: true",
            "    risk_threshold: 0.65",
            "logging:",
            f'  audit_log_path: "{audit_log}"',
        ]) + "\n",
        encoding="utf-8",
    )

    assert main(["--policy", str(policy), "check-url", "http://192.168.1.50/login/verify"]) == 4
    with patch(
        "agent.cli.scan_file_clamd",
        return_value=ScanResult(verdict="INFECTED", signature="EICAR-Test", sha256="b" * 64),
    ):
        assert main(["--policy", str(policy), "scan-file", str(sample)]) == 2

    entries = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()]
    events = [e["event"] for e in entries]
    assert events == ["url_blocked", "file_quarantined"]
    ok, errs = verify_chain(audit_log)
    assert ok and not errs


def test_malformed_and_control_char_urls_are_flagged():
    assert evaluate_url("").flagged is True
    assert evaluate_url("https://example.com/login\r\nSet-Cookie: x=1").flagged is True
    assert evaluate_url(":::not-a-url:::").flagged is True


def test_clamd_instream_chunk_framing_and_terminator(tmp_path: Path):
    payload = b"A" * 200_000  # spans multiple 65536-byte INSTREAM chunks
    sample = tmp_path / "large.bin"
    sample.write_bytes(payload)

    received = bytearray()

    def serve_once(sock: socket.socket) -> None:
        with sock:
            assert sock.recv(10) == b"zINSTREAM\0"
            while True:
                hdr = sock.recv(4)
                if len(hdr) < 4:
                    break
                size = int.from_bytes(hdr, "big")
                if size == 0:
                    break
                buf = bytearray()
                while len(buf) < size:
                    chunk = sock.recv(size - len(buf))
                    if not chunk:
                        break
                    buf.extend(chunk)
                received.extend(buf)
            sock.sendall(b"stream: OK\0")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept_loop() -> None:
        conn, _ = srv.accept()
        serve_once(conn)
        srv.close()

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()

    res = scan_file_clamd(sample, host="127.0.0.1", port=port, timeout=2.0)
    t.join(timeout=2.0)
    assert res.verdict == "CLEAN"
    assert bytes(received) == payload


def test_schema_validation_rejects_bad_version(tmp_path: Path):
    bad = tmp_path / "bad_ver.yaml"
    bad.write_text(
        'version: "9.9"\nsandbox:\n  container_name: "c"\n  max_runtime_seconds: 10\nnetwork:\n  default_action: "DENY"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_and_validate_policy(bad)
