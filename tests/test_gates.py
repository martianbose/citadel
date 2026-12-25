from pathlib import Path
from agent.scanner import quarantine_file, scan_file_clamd
from agent.url_guard import evaluate_url


def test_url_guard_flags_ip_and_punycode():
    assert evaluate_url("http://192.168.1.50/login/verify").flagged is True
    assert "punycode_idn_homoglyph" in evaluate_url("https://xn--pypal-4ve.com/signin").reasons


def test_quarantine_moves_file(tmp_path: Path):
    sample = tmp_path / "payload.bin"
    sample.write_bytes(b"test-payload")
    dest = quarantine_file(sample, tmp_path / "quarantine", "EICAR-test")
    assert dest.exists() and not sample.exists()


def test_clamd_unreachable_returns_error(tmp_path: Path):
    sample = tmp_path / "clean.txt"
    sample.write_text("hello", encoding="utf-8")
    assert scan_file_clamd(sample, host="127.0.0.1", port=65534, timeout=0.2).verdict == "ERROR"
