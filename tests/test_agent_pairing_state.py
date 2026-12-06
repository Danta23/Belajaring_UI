from __future__ import annotations

import json
import os
import stat

from agents.common.runner import AgentState


def test_agent_state_removes_legacy_bearer_and_keeps_private_state_restricted(tmp_path):
    state_path = tmp_path / "agent-state.json"
    state_path.write_text(
        json.dumps(
            {
                "agent_id": "legacy-agent",
                "agent_token": "old-bearer-secret",
                "server_url": "http://127.0.0.1:8745",
            }
        ),
        encoding="utf-8",
    )

    state = AgentState.load(state_path)

    assert state.agent_id == "legacy-agent"
    saved = json.loads(state_path.read_text(encoding="utf-8"))
    assert "agent_token" not in saved
    if os.name != "nt":
        assert stat.S_IMODE(state_path.stat().st_mode) == 0o600


def test_agent_state_save_uses_atomic_private_file(tmp_path):
    state_path = tmp_path / "agent-state.json"
    state = AgentState(
        agent_id="test-agent",
        agent_private_key="private-test-key",
        server_public_key="public-test-key",
    )

    state.save(state_path)

    assert json.loads(state_path.read_text(encoding="utf-8"))["agent_private_key"] == "private-test-key"
    assert list(tmp_path.iterdir()) == [state_path]
    if os.name != "nt":
        assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
