import hashlib
import re
import shutil
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass
class ScanResult:
    verdict: str
    signature: Optional[str]
    sha256: str


_FOUND_RE = re.compile(r"^(?:stream:\s*)?(.+?)\s+FOUND$", re.IGNORECASE)
_OK_RE = re.compile(r"^(?:stream:\s*)?OK$", re.IGNORECASE)


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_clamd_response(response: str) -> tuple[str, Optional[str]]:
    cleaned = response.replace("\x00", "").strip()
    if not cleaned:
        return "ERROR", "empty clamd response"
    found_match = _FOUND_RE.match(cleaned)
    if found_match:
        return "INFECTED", found_match.group(1).strip()
    if _OK_RE.match(cleaned):
        return "CLEAN", None
    return "ERROR", cleaned


def scan_file_clamd(
    file_path: Path,
    host: str = "127.0.0.1",
    port: int = 3310,
    timeout: float = 10.0,
) -> ScanResult:
    digest = compute_sha256(file_path)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"zINSTREAM\0")
            with open(file_path, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    sock.sendall(len(chunk).to_bytes(4, "big") + chunk)
            sock.sendall((0).to_bytes(4, "big"))
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            response = b"".join(chunks).decode("utf-8", errors="replace")

        verdict, detail = parse_clamd_response(response)
        if verdict == "CLEAN":
            return ScanResult(verdict="CLEAN", signature=None, sha256=digest)
        if verdict == "INFECTED":
            return ScanResult(verdict="INFECTED", signature=detail, sha256=digest)
        return ScanResult(verdict="ERROR", signature=detail, sha256=digest)
    except OSError as exc:
        return ScanResult(verdict="ERROR", signature=str(exc), sha256=digest)


def quarantine_file(file_path: Path, quarantine_dir: Path, reason: str) -> Path:
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    digest = compute_sha256(file_path)
    dest = quarantine_dir / f"{digest[:16]}_{file_path.name}.quarantine"
    shutil.move(str(file_path), str(dest))
    (quarantine_dir / f"{dest.name}.meta").write_text(
        f"original={file_path}\nsha256={digest}\nreason={reason}\n",
        encoding="utf-8",
    )
    return dest
