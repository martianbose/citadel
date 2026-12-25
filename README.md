# Citadel

Defense-in-depth cybersecurity toolkit with default-deny policies, ClamAV boundary scanning, phishing/URL guard, SHA-256 hash-chained audit logs, and hardened sandbox orchestration.

## Quickstart
- docker build -t citadel-sandbox:latest ./sandbox
- ./sandbox/run-sandbox.sh
- python -m agent.monitor
- python -m agent.cli check-url "https://example.com"

## Tests
- PYTHONPATH=. pytest -v tests
