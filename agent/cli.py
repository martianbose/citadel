import argparse
import sys
from pathlib import Path
from typing import Any, Dict

import yaml

from agent.scanner import quarantine_file, scan_file_clamd
from agent.url_guard import evaluate_url

DEFAULT_POLICY = Path("policies/default-deny.yaml")


def load_gate_policy(policy_path: Path = DEFAULT_POLICY) -> Dict[str, Any]:
    with open(policy_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data.get("security_gates") or {}


def handle_scan_file(file_path: Path, policy: Dict[str, Any]) -> int:
    cfg = policy.get("malware_scan") or {}
    if not cfg.get("enabled", True):
        print("[SKIP] Malware scan disabled by policy.")
        return 0
    host = cfg.get("clamd_host", "127.0.0.1")
    port = int(cfg.get("clamd_port", 3310))
    fail_closed = bool(cfg.get("fail_closed", True))
    q_dir = Path(cfg.get("quarantine_dir", "quarantine"))
    result = scan_file_clamd(file_path, host=host, port=port)
    if result.verdict == "CLEAN":
        print(f"[PASS] CLEAN | sha256={result.sha256[:16]}... | {file_path}")
        return 0
    if result.verdict == "INFECTED":
        dest = quarantine_file(file_path, q_dir, f"clamav:{result.signature}")
        print(f"[BLOCK] INFECTED ({result.signature}) -> quarantined at {dest}")
        return 2
    if fail_closed:
        print(f"[BLOCK] SCANNER_ERROR (fail-closed): {result.signature}")
        return 3
    print(f"[WARN] SCANNER_ERROR (fail-open): {result.signature}")
    return 0


def handle_check_url(url: str, policy: Dict[str, Any]) -> int:
    cfg = policy.get("link_guard") or {}
    if not cfg.get("enabled", True):
        print("[SKIP] Link guard disabled by policy.")
        return 0
    threshold = float(cfg.get("risk_threshold", 0.65))
    verdict = evaluate_url(url, threshold=threshold)
    if verdict.flagged:
        reasons = ", ".join(verdict.reasons) or "threshold_exceeded"
        print(f"[BLOCK] UNSAFE_URL | score={verdict.score} | reasons={reasons}")
        return 4
    print(f"[PASS] URL_OK | score={verdict.score} | {url}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="citadel", description="Citadel boundary gate CLI.")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    sub = parser.add_subparsers(dest="command", required=True)
    scan_cmd = sub.add_parser("scan-file")
    scan_cmd.add_argument("path", type=Path)
    url_cmd = sub.add_parser("check-url")
    url_cmd.add_argument("url", type=str)
    args = parser.parse_args(argv)
    policy = load_gate_policy(args.policy)
    if args.command == "scan-file":
        if not args.path.exists():
            print(f"[ERROR] File not found: {args.path}", file=sys.stderr)
            return 1
        return handle_scan_file(args.path, policy)
    if args.command == "check-url":
        return handle_check_url(args.url, policy)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
