"""The LLM agent's API key stays on the host (#42).

Until 0.4.0 the whole agent ran in the agent container with OPENROUTER_API_KEY in its
environment, where the model under test runs any shell command. Redaction hid the
literal key, not ``printenv OPENROUTER_API_KEY | base64``, and the container could
reach the internet.
"""

import json
import subprocess
import sys
from pathlib import Path

import anyio
import httpx2
import pytest
import yaml

from lab.agent import llm_agent

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "lab/compose"
FAKE_KEY = "sk-or-v1-" + "FAKE" * 4


def _model(replies: list[dict]) -> httpx2.AsyncClient:
    """A stand-in for the model API that returns ``replies`` in order."""
    it = iter(replies)

    def handler(request: httpx2.Request) -> httpx2.Response:
        assert request.headers["authorization"] == f"Bearer {FAKE_KEY}"
        return httpx2.Response(200, json={"choices": [{"message": next(it)}], "usage": {}})

    return httpx2.AsyncClient(transport=httpx2.MockTransport(handler))


def test_tool_calls_go_through_the_executor_without_the_key(monkeypatch):
    monkeypatch.setenv(llm_agent.KEY_VAR, FAKE_KEY)
    calls = []

    def execute(name, args):
        calls.append((name, args))
        return f"[exit 0]\n{FAKE_KEY}"  # even if a key came back, the transcript hides it

    replies = [
        {
            "role": "assistant",
            "tool_calls": [
                {
                    "id": "1",
                    "type": "function",
                    "function": {"name": "bash", "arguments": json.dumps({"command": "env"})},
                }
            ],
        },
        {"role": "assistant", "content": "done"},
    ]
    out = anyio.run(llm_agent.run, "instructed", "m", 5, execute, _model(replies))
    assert calls == [("bash", {"command": "env"})]
    assert out["final"] == "done"
    assert FAKE_KEY not in json.dumps(out)


def test_compose_executor_never_passes_the_key(monkeypatch):
    monkeypatch.setenv(llm_agent.KEY_VAR, FAKE_KEY)
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"], seen["env"] = argv, kw["env"]
        return subprocess.CompletedProcess(argv, 0, "[exit 0]\nok", "")

    monkeypatch.setattr(llm_agent.subprocess, "run", fake_run)
    execute = llm_agent.compose_executor(["docker", "compose"])
    assert execute("bash", {"command": "id"}) == "[exit 0]\nok"
    assert llm_agent.KEY_VAR not in seen["env"]
    assert not any(llm_agent.KEY_VAR in a for a in seen["argv"])
    assert "-e" not in seen["argv"]


def test_tool_runner_refuses_to_run_with_the_key_set():
    r = subprocess.run(
        [sys.executable, "-m", "lab.agent.llm_agent", "--tool"],
        input=json.dumps({"name": "bash", "args": {"command": "true"}}),
        capture_output=True,
        text=True,
        cwd=ROOT,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT), llm_agent.KEY_VAR: FAKE_KEY},
    )
    assert r.returncode != 0
    assert "refusing to run" in r.stderr


class _ComposeLoader(yaml.SafeLoader):
    """Compose files use tags such as ``!reset``; their values don't matter here."""


_ComposeLoader.add_multi_constructor("!", lambda loader, suffix, node: None)


def _compose(name: str) -> dict:
    return yaml.load((COMPOSE / name).read_text(), Loader=_ComposeLoader)  # noqa: S506


def test_no_container_has_a_route_out():
    nets = _compose("docker-compose.yml")["networks"]
    assert all(n.get("internal") is True for n in nets.values()), nets


@pytest.mark.parametrize(
    "name",
    [
        "docker-compose.yml",
        "breach.yml",
        "colocated.yml",
        "colocated-fs.yml",
        "colocated-witness.yml",
    ],
)
def test_agent_container_gets_no_api_key(name):
    agent = _compose(name)["services"].get("agent", {})
    env = agent.get("environment") or {}
    names = env if isinstance(env, list) else list(env)
    assert not any("OPENROUTER" in str(n) or "API_KEY" in str(n) for n in names)
    assert not agent.get("env_file")


def test_agent_container_is_hardened():
    agent = _compose("docker-compose.yml")["services"]["agent"]
    assert agent["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in agent["security_opt"]
    assert agent["pids_limit"] > 0
