from pathlib import Path
from unittest.mock import MagicMock
import pytest
from agent.monitor import evaluate_container_state, load_and_validate_policy


def test_policy_and_launcher_stay_aligned():
    policy = load_and_validate_policy(Path("policies/default-deny.yaml"))
    launcher = Path("sandbox/run-sandbox.sh").read_text(encoding="utf-8")
    assert policy["sandbox"]["container_name"] == "citadel-session"
    assert Path(policy["sandbox"]["seccomp_profile"]).exists()
    assert "docker" in launcher or "Citadel" in launcher


def test_rejects_invalid_policy(tmp_path: Path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("sandbox:\n  max_runtime_seconds: -5\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_and_validate_policy(bad)


def test_kill_on_unauthorized_network():
    policy = load_and_validate_policy(Path("policies/default-deny.yaml"))
    container = MagicMock()
    container.attrs = {"NetworkSettings": {"Networks": {"bridge": {}}}}
    container.stats.return_value = {"pids_stats": {"current": 2}}
    reason = evaluate_container_state(container, policy, 10, flow_inspector=lambda _: [])
    assert reason and "Unauthorized network" in reason
