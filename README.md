# Citadel

## Overview

**Citadel** is a defense-in-depth cybersecurity toolkit for inspecting files and links before they enter your environment, running workloads inside a locked-down sandbox, and keeping a tamper-evident record of every security decision.

Instead of relying on a single control, Citadel pairs four layers:

- **Boundary gates:** Scans files with ClamAV (`INSTREAM`), scores URLs for phishing or malformed-input risks, and fails closed when a check cannot complete safely.
- **Quarantine with provenance:** Moves flagged files out of the working path and saves a matching `.meta` record with the original path, SHA-256 hash, and reason.
- **Hardened sandboxing and kill-switch:** Launches workloads under strict policy constraints (read-only root, dropped capabilities, `seccomp`, PID caps, network isolation) and terminates containers that drift out of bounds.
- **Verifiable audit ledger:** Appends every gate outcome and monitor action to a `flock`-serialized, SHA-256 hash-chained JSONL log that operators can validate with `verify-log`.

Defense-in-depth cybersecurity toolkit with default-deny policies, ClamAV boundary scanning, phishing/URL guard, SHA-256 hash-chained audit logs, and hardened sandbox orchestration.

## Quickstart
- docker build -t citadel-sandbox:latest ./sandbox
- ./sandbox/run-sandbox.sh
- python -m agent.monitor
- python -m agent.cli check-url "https://example.com"

## Tests
- PYTHONPATH=. pytest -v tests

## System Architecture

```mermaid
flowchart LR
    CLI["CLI / Entrypoint"] --> Loader["Policy Loader (YAML)"]
    Schema["policy.schema.json"] -. validates .-> Loader
    Loader -->|Valid| Link["link_guard (URL/IP/Punycode)"]
    Link -->|Pass| Clam["malware_scan (clamd INSTREAM)"]
    Link -->|Block| Audit["Hash-Chained Audit Log"]
    Clam -->|FOUND| Quarantine["Quarantine Store + .meta"]
    Quarantine --> Audit
    Clam -->|Error + fail_closed| Audit
    Clam -->|Clean| Sandbox["Docker + seccomp + Limits"]
    Sandbox --> Monitor["Runtime Monitor / Kill Switch"]
    Monitor --> Audit
```

## Runtime Support & Scanner Verification

- **Supported Python runtime floor:** Python `3.12` (minimum tested in CI), with `3.14` verified in the CI matrix and local development.
- **Stubbed protocol tests (default CI):** `tests/test_e2e_and_platform.py` and `tests/test_audit_and_hardening.py` validate `zINSTREAM` chunk framing, NUL-delimited responses, fail-closed error handling (`exit_code == 3`), and quarantine/audit-chain behavior against a local TCP stub—no external `clamd` binary required.
- **Live `clamd` daemon verification (optional):** Real signature-database loading and daemon socket behavior are opt-in via `workflow_dispatch` (`run_live_clamd: true`) or a local `clamav-daemon` instance on `127.0.0.1:3310`, keeping default PR/push runs fast and offline-safe.
