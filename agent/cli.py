import argparse
import sys
from pathlib import Path
from typing import Any, Dict

import yaml

from agent.audit_log import append_event, verify_chain
from agent.scanner import quarantine_file, scan_file_clamd
from agent.url_guard import evaluate_url

DEFAULT_POLICY = Path("policies/default-deny.yaml")
DEFAULT_AUDIT_LOG = Path("logs/audit.jsonl")


def load_policy_data(policy_path: Path = DEFAULT_POLICY) -> Dict[str, Any]:
    with open(policy_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def load_gate_policy(policy_path: Path = DEFAULT_POLICY) -> Dict[str, Any]:
    return load_policy_data(policy_path).get("security_gates") or {}


def resolve_audit_log(policy_data: Dict[str, Any]) -> Path:
    logging_cfg = policy_data.get("logging") or {}
    return Path(logging_cfg.get("audit_log_path", DEFAULT_AUDIT_LOG))


def handle_scan_file(
    file_path: Path,
    policy: Dict[str, Any],
    audit_log_path: Path = DEFAULT_AUDIT_LOG,
) -> int:
    cfg = policy.get("malware_scan") or {}
    if not cfg.get("enabled", True):
        append_event("scan_skipped", log_path=audit_log_path, meta={"path": str(file_path)})
        print("[SKIP] Malware scan disabled by policy.")
        return 0
    host = cfg.get("clamd_host", "127.0.0.1")
    port = int(cfg.get("clamd_port", 3310))
    fail_closed = bool(cfg.get("fail_closed", True))
    q_dir = Path(cfg.get("quarantine_dir", "quarantine"))
    result = scan_file_clamd(file_path, host=host, port=port)
    if result.verdict == "CLEAN":
        append_event(
            "file_scan_clean",
            log_path=audit_log_path,
            meta={"path": str(file_path), "sha256": result.sha256},
        )
        print(f"[PASS] CLEAN | sha256={result.sha256[:16]}... | {file_path}")
        return 0
    if result.verdict == "INFECTED":
        dest = quarantine_file(file_path, q_dir, f"clamav:{result.signature}")
        append_event(
            "file_quarantined",
            log_path=audit_log_path,
            meta={
                "source": str(file_path),
                "quarantine_path": str(dest),
                "signature": result.signature,
                "sha256": result.sha256,
            },
        )
        print(f"[BLOCK] INFECTED ({result.signature}) -> quarantined at {dest}")
        return 2
    append_event(
        "file_scan_error",
        log_path=audit_log_path,
        meta={
            "path": str(file_path),
            "error": result.signature,
            "fail_closed": fail_closed,
            "sha256": result.sha256,
        },
    )
    if fail_closed:
        print(f"[BLOCK] SCANNER_ERROR (fail-closed): {result.signature}")
        return 3
    print(f"[WARN] SCANNER_ERROR (fail-open): {result.signature}")
    return 0


def handle_check_url(
    url: str,
    policy: Dict[str, Any],
    audit_log_path: Path = DEFAULT_AUDIT_LOG,
) -> int:
    cfg = policy.get("link_guard") or {}
    if not cfg.get("enabled", True):
        append_event("url_check_skipped", log_path=audit_log_path, meta={"url": url})
        print("[SKIP] Link guard disabled by policy.")
        return 0
    threshold = float(cfg.get("risk_threshold", 0.65))
    verdict = evaluate_url(url, threshold=threshold)
    if verdict.flagged:
        reasons = ", ".join(verdict.reasons) or "threshold_exceeded"
        append_event(
            "url_blocked",
            log_path=audit_log_path,
            meta={"url": url, "score": verdict.score, "reasons": verdict.reasons},
        )
        print(f"[BLOCK] UNSAFE_URL | score={verdict.score} | reasons={reasons}")
        return 4
    append_event(
        "url_allowed",
        log_path=audit_log_path,
        meta={"url": url, "score": verdict.score},
    )
    print(f"[PASS] URL_OK | score={verdict.score} | {url}")
    return 0


def handle_verify_log(log_path: Path) -> int:
    ok, errors = verify_chain(log_path)
    if ok:
        print(f"[PASS] AUDIT_CHAIN_VALID | {log_path}")
        return 0
    print(f"[FAIL] AUDIT_CHAIN_INVALID | {log_path} | {'; '.join(errors)}")
    return 5


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="citadel", description="Citadel boundary gate CLI.")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    sub = parser.add_subparsers(dest="command", required=True)
    scan_cmd = sub.add_parser("scan-file")
    scan_cmd.add_argument("path", type=Path)
    url_cmd = sub.add_parser("check-url")
    url_cmd.add_argument("url", type=str)
    verify_cmd = sub.add_parser("verify-log")
    verify_cmd.add_argument("--log", type=Path, default=None)
    args = parser.parse_args(argv)
    policy_data = load_policy_data(args.policy)
    policy = policy_data.get("security_gates") or {}
    audit_log_path = resolve_audit_log(policy_data)
    if args.command == "scan-file":
        if not args.path.exists():
            append_event("file_missing", log_path=audit_log_path, meta={"path": str(args.path)})
            print(f"[ERROR] File not found: {args.path}", file=sys.stderr)
            return 1
        return handle_scan_file(args.path, policy, audit_log_path=audit_log_path)
    if args.command == "check-url":
        return handle_check_url(args.url, policy, audit_log_path=audit_log_path)
    if args.command == "verify-log":
        target_log = args.log if args.log is not None else audit_log_path
        return handle_verify_log(target_log)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
