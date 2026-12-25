import json
from pathlib import Path
import pytest

import agent.monitor as monitor_mod


def test_fallback_schema_rejects_nested_sandbox_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(monitor_mod, "jsonschema", None)

    schema_path = tmp_path / "policy.schema.json"
    schema_path.write_text(
        json.dumps(
            {
                "type": "object",
                "required": ["version", "sandbox", "network"],
                "additionalProperties": False,
                "properties": {
                    "version": {"const": "1.0"},
                    "sandbox": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "container_name": {"type": "string"},
                            "max_runtime_seconds": {"type": "number"},
                            "max_pids": {"type": "integer"},
                        },
                    },
                    "network": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "default_action": {"type": "string"},
                        },
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    policy = {
        "version": "1.0",
        "sandbox": {
            "container_name": "citadel-session",
            "max_runtime_seconds": 60,
            "max_pids": 32,
            "rogue_flag": True,
        },
        "network": {"default_action": "DENY"},
    }

    with pytest.raises(ValueError, match="Policy schema validation failed"):
        monitor_mod.validate_policy_schema(policy, schema_path=schema_path)
