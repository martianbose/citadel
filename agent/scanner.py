import hashlib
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


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_file_clamd(
    file_path: Path,
    host: str = "127.0.0.1",
    port: int = 3310,
    timeout: float = 10.0,
) -> ScanResult:
    digest = compute_sha256(file_path)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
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
            response = b"".join(chunks).decode("utf-8", errors="replace").strip()

        if "FOUND" in response:
            sig = response.split(":", 1)[1].replace("FOUND", "").strip() if ":" in response else response
            return ScanResult(verdict="INFECTED", signature=sig, sha256=digest)
        if "OK" in response:
            return ScanResult(verdict="CLEAN", signature=None, sha256=digest)
        return ScanResult(verdict="ERROR", signature=response, sha256=digest)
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
