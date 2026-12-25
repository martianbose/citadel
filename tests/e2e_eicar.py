import tempfile
from pathlib import Path
from agent.audit_log import append_event, verify_chain
from agent.cli import handle_scan_file, load_gate_policy

EICAR_PART_1 = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$"
EICAR_PART_2 = r"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

def main() -> int:
    policy = load_gate_policy(Path("policies/default-deny.yaml"))
    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "eicar_test.com"
        sample.write_text(EICAR_PART_1 + EICAR_PART_2, encoding="ascii")
        exit_code = handle_scan_file(sample, policy)
        log_path = Path(tmp) / "audit.jsonl"
        append_event("eicar_e2e_check", log_path=log_path, meta={"exit_code": exit_code})
        ok, errors = verify_chain(log_path)
        print(f"EICAR exit code: {exit_code} | audit valid: {ok} {errors}")
        return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(main())
