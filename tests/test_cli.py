from pathlib import Path
from unittest.mock import patch
from agent.cli import main
from agent.scanner import ScanResult


def test_cli_blocks_when_clamd_errors_fail_closed(tmp_path: Path):
    sample = tmp_path / "doc.pdf"
    sample.write_bytes(b"%PDF-1.4")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "security_gates:\n  malware_scan:\n    enabled: true\n    fail_closed: true\n",
        encoding="utf-8",
    )
    with patch("agent.cli.scan_file_clamd", return_value=ScanResult("ERROR", "conn refused", "a" * 64)):
        assert main(["--policy", str(policy), "scan-file", str(sample)]) == 3


def test_cli_blocks_unsafe_url(tmp_path: Path):
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "security_gates:\n  link_guard:\n    enabled: true\n    risk_threshold: 0.65\n",
        encoding="utf-8",
    )
    assert main(["--policy", str(policy), "check-url", "http://192.168.1.50/login/verify"]) == 4
