import fcntl
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

GENESIS_HASH = "0" * 64


def _compute_entry_hash(prev_hash: str, timestamp: str, event: str, meta: Dict) -> str:
    payload = json.dumps(
        {"prev": prev_hash, "ts": timestamp, "event": event, "meta": meta},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _last_hash(log_path: Path) -> str:
    if not log_path.exists() or log_path.stat().st_size == 0:
        return GENESIS_HASH
    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    return json.loads(lines[-1])["hash"] if lines else GENESIS_HASH


def append_event(
    event: str,
    log_path: Path = Path("logs/audit.jsonl"),
    meta: Optional[Dict] = None,
) -> Dict:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = log_path.parent / f".{log_path.name}.lock"
    meta = meta or {}

    with open(lock_path, "a+", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            prev_hash = _last_hash(log_path)
            ts = datetime.now(timezone.utc).isoformat()
            entry_hash = _compute_entry_hash(prev_hash, ts, event, meta)
            record = {
                "ts": ts,
                "event": event,
                "meta": meta,
                "prev": prev_hash,
                "hash": entry_hash,
            }
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
                f.flush()
            return record
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def verify_chain(log_path: Path = Path("logs/audit.jsonl")) -> Tuple[bool, List[str]]:
    if not log_path.exists():
        return True, []
    errors: List[str] = []
    expected_prev = GENESIS_HASH
    for line_no, raw in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            errors.append(f"Line {line_no}: corrupted JSON")
            continue
        if rec.get("prev") != expected_prev:
            errors.append(f"Line {line_no}: broken prev-hash link")
        recomputed = _compute_entry_hash(
            rec.get("prev", ""),
            rec.get("ts", ""),
            rec.get("event", ""),
            rec.get("meta", {}),
        )
        if rec.get("hash") != recomputed:
            errors.append(f"Line {line_no}: hash mismatch")
        expected_prev = rec.get("hash", "")
    return len(errors) == 0, errors
