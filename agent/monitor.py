import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import docker
import yaml

try:
    import jsonschema  # type: ignore
except ImportError:  # pragma: no cover
    jsonschema = None

from agent.audit_log import append_event

DEFAULT_POLICY_PATH = Path("policies/default-deny.yaml")
DEFAULT_SCHEMA_PATH = Path("policies/policy.schema.json")
DEFAULT_LOG_PATH = Path("logs/audit.jsonl")


def validate_policy_schema(
    policy: Dict[str, Any],
    schema_path: Path = DEFAULT_SCHEMA_PATH,
) -> None:
    if schema_path.exists():
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        if jsonschema is not None:
            try:
                jsonschema.validate(instance=policy, schema=schema)
                return
            except jsonschema.ValidationError as exc:
                raise ValueError(f"Policy schema validation failed: {exc.message}") from exc
        required_top = schema.get("required") or []
        for key in required_top:
            if key not in policy:
                raise ValueError(f"Policy missing required section: {key}")
        expected_version = (schema.get("properties") or {}).get("version", {}).get("const")
        if expected_version and policy.get("version") != expected_version:
            raise ValueError(f"Policy version must be {expected_version}")
        props = schema.get("properties") or {}
        if schema.get("additionalProperties") is False:
            extra_top = set(policy.keys()) - set(props.keys())
            if extra_top:
                raise ValueError(f"Policy schema validation failed: unexpected keys {sorted(extra_top)}")
        for section, spec in props.items():
            if isinstance(spec, dict) and spec.get("additionalProperties") is False:
                val = policy.get(section)
                if isinstance(val, dict):
                    allowed = set((spec.get("properties") or {}).keys())
                    extra = set(val.keys()) - allowed
                    if extra:
                        raise ValueError(
                            f"Policy schema validation failed: unexpected keys in {section}: {sorted(extra)}"
                        )

    sandbox = policy.get("sandbox") or {}
    network = policy.get("network") or {}
    container_name = sandbox.get("container_name")
    if not container_name or not isinstance(container_name, str):
        raise ValueError("Policy missing valid sandbox.container_name")
    max_runtime = sandbox.get("max_runtime_seconds", 1800)
    if not isinstance(max_runtime, (int, float)) or isinstance(max_runtime, bool) or max_runtime <= 0:
        raise ValueError("Policy sandbox.max_runtime_seconds must be positive")
    max_pids = sandbox.get("max_pids", 64)
    if not isinstance(max_pids, int) or isinstance(max_pids, bool) or max_pids < 1:
        raise ValueError("Policy sandbox.max_pids must be >= 1")
    default_action = network.get("default_action", "DENY")
    if default_action not in {"DENY", "ALLOWLIST"}:
        raise ValueError("Policy network.default_action must be DENY or ALLOWLIST")


def load_and_validate_policy(
    policy_path: Path = DEFAULT_POLICY_PATH,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
) -> Dict[str, Any]:
    with open(policy_path, "r", encoding="utf-8") as f:
        policy = yaml.safe_load(f) or {}
    if not isinstance(policy, dict):
        raise ValueError("Policy root must be a mapping")
    validate_policy_schema(policy, schema_path=schema_path)

    sandbox = policy.get("sandbox") or {}
    network = policy.get("network") or {}
    telemetry = policy.get("telemetry") or {}
    return {
        "sandbox": {
            "container_name": sandbox["container_name"],
            "max_runtime_seconds": float(sandbox.get("max_runtime_seconds", 1800)),
            "max_pids": int(sandbox.get("max_pids", 64)),
            "seccomp_profile": str(sandbox.get("seccomp_profile", "sandbox/seccomp-profile.json")),
        },
        "network": {
            "default_action": network.get("default_action", "DENY"),
            "allowed_networks": list(network.get("allowed_networks") or ["none"]),
        },
        "telemetry": {
            "inspect_stats": bool(telemetry.get("inspect_stats", True)),
            "flow_check_cmd": str(telemetry.get("flow_check_cmd", "ss -tupn")),
        },
    }


def default_flow_inspector(cmd: str) -> List[str]:
    parts = cmd.split()
    if not parts or shutil.which(parts[0]) is None:
        return []
    proc = subprocess.run(parts, capture_output=True, text=True, timeout=3, check=False)
    return [line for line in proc.stdout.splitlines() if "ESTAB" in line or "SYN-SENT" in line]


def evaluate_container_state(
    container: Any,
    policy: Dict[str, Any],
    elapsed_seconds: float,
    flow_inspector: Callable[[str], List[str]] = default_flow_inspector,
) -> Optional[str]:
    max_runtime = policy["sandbox"]["max_runtime_seconds"]
    if elapsed_seconds > max_runtime:
        return f"Max runtime ({max_runtime}s) exceeded"
    networks = container.attrs.get("NetworkSettings", {}).get("Networks", {}) or {}
    allowed_nets = set(policy["network"]["allowed_networks"])
    if policy["network"]["default_action"] == "DENY":
        disallowed = [name for name in networks.keys() if name not in allowed_nets]
        if disallowed:
            return f"Unauthorized network attached: {disallowed}"
    if policy["telemetry"]["inspect_stats"] and hasattr(container, "stats"):
        stats = container.stats(stream=False) or {}
        pids = (stats.get("pids_stats") or {}).get("current", 0)
        max_pids = policy["sandbox"]["max_pids"]
        if pids and pids > max_pids:
            return f"PID limit exceeded: {pids} > {max_pids}"
    if policy["network"]["default_action"] == "DENY" and "none" in allowed_nets:
        active_flows = flow_inspector(policy["telemetry"]["flow_check_cmd"])
        if active_flows:
            return f"Unexpected active socket flows detected: {len(active_flows)}"
    return None


def enforce_kill_switch(container: Any, reason: str, log_path: Path = DEFAULT_LOG_PATH) -> None:
    name = getattr(container, "name", "unknown")
    append_event(f"KILL-SWITCH TRIGGERED: {reason} — terminating {name}", log_path)
    try:
        container.kill()
    except Exception as exc:
        append_event(f"Termination error: {exc}", log_path)


def create_docker_client(timeout: float = 10.0) -> docker.DockerClient:
    try:
        client = docker.from_env(timeout=timeout)
        client.ping()
        return client
    except Exception as exc:
        raise RuntimeError(f"Docker daemon unavailable: {exc}") from exc


def monitor(policy_path: Path = DEFAULT_POLICY_PATH, poll_interval: float = 2.0) -> None:
    policy = load_and_validate_policy(policy_path)
    container_name = policy["sandbox"]["container_name"]
    client: Optional[docker.DockerClient] = None
    start_times: Dict[str, float] = {}
    append_event(f"Citadel Monitor started for '{container_name}'.")
    while True:
        try:
            if client is None:
                client = create_docker_client()
            container = client.containers.get(container_name)
            now = time.time()
            start = start_times.setdefault(container.id, now)
            violation = evaluate_container_state(container, policy, now - start)
            if violation:
                enforce_kill_switch(container, violation)
                start_times.pop(container.id, None)
        except docker.errors.NotFound:
            pass
        except RuntimeError as exc:
            client = None
            append_event(f"Docker connection error: {exc}")
        except Exception as exc:
            append_event(f"Monitor error: {exc}")
        time.sleep(poll_interval)


if __name__ == "__main__":
    monitor()
