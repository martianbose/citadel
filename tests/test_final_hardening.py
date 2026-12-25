import concurrent.futures
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from agent.audit_log import append_event, verify_chain
from agent.cli import main
from agent.monitor import create_docker_client
from agent.scanner import parse_clamd_response


def test_parse_clamd_response_exact_matching():
    assert parse_clamd_response("stream: OK\x00") == ("CLEAN", None)
    assert parse_clamd_response("stream: Eicar-Signature FOUND\x00") == ("INFECTED", "Eicar-Signature")
    assert parse_clamd_response("OK_FAKE_SUBSTRING") == ("ERROR", "OK_FAKE_SUBSTRING")
    assert parse_clamd_response("") == ("ERROR", "empty clamd response")


def test_concurrent_append_event_preserves_chain(tmp_path: Path):
    log = tmp_path / "audit.jsonl"

    def worker(i: int) -> None:
        append_event(f"evt_{i}", log_path=log, meta={"i": i})

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(40)))

    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 40
    ok, errors = verify_chain(log)
    assert ok and not errors


def test_cli_verify_log_passes_and_fails_on_tamper(tmp_path: Path):
    log = tmp_path / "audit.jsonl"
    policy = tmp_path / "policy.yaml"
    policy.write_text('version: "1.0"\n', encoding="utf-8")

    append_event("init", log_path=log)
    assert main(["--policy", str(policy), "verify-log", "--log", str(log)]) == 0

    lines = log.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["meta"] = {"forged": True}
    log.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    assert main(["--policy", str(policy), "verify-log", "--log", str(log)]) == 5


def test_create_docker_client_raises_on_unreachable_daemon():
    with patch("agent.monitor.docker.from_env", side_effect=ConnectionError("no socket")):
        with pytest.raises(RuntimeError, match="Docker daemon unavailable"):
            create_docker_client(timeout=1.0)
