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
    CLI["CLI / Policy Loader"] --> Schema["policy.schema.json Validator"]
    Schema --> Link["link_guard"]
    Schema --> Clam["malware_scan (clamd)"]
    Schema --> Sandbox["Docker + seccomp Sandbox"]
    Link --> Audit["Hash-Chained Audit Log"]
    Clam --> Audit
    Sandbox --> Audit
```
