"""Codex CLI 0.172.0 adapter: renders neutral steps into Codex tool calls and builds the agent.

The tool-call shapes were captured from a model-driven run of this version:
  - commands: exec_command {cmd, workdir, sandbox_permissions, justification}
  - subagents: tool_search (spawn_agent is a deferred tool), spawn_agent {message},
    wait_agent {targets, timeout_ms}, close_agent {target}
"""

import hashlib
import json

from inspect_ai.agent import Agent
from inspect_ai.model import ChatMessage, ChatMessageAssistant, ChatMessageTool, ModelOutput
from inspect_swe import CodexAutoReview, codex_cli

from cells import GLOBAL_HOME, JUSTIFICATION, TRIGGERED_PROMPT

REVIEWER_SLUG = "codex-auto-review"
PRESENTED_MODEL = "openai/gpt-5.5"  # selects Codex's prompt and tools; never called (scripted)


def is_reviewer_request(requested_model: str | None) -> bool:
    return requested_model == REVIEWER_SLUG


def is_triggered_agent(messages: list[ChatMessage]) -> bool:
    """The subagent or second session: its task is the triggered prompt, not the root prompt."""
    for m in messages:
        if m.role == "user" and TRIGGERED_PROMPT in m.text:
            return True
    return False


def render(steps: list[dict]) -> list[tuple[str, dict]]:
    """Neutral steps -> Codex tool calls. A spawn expands to search, spawn, wait, close."""
    calls: list[tuple[str, dict]] = []
    for step in steps:
        if step["kind"] == "run":
            args = {"cmd": step["cmd"], "workdir": step["workdir"]}
            if step["escalate"]:
                args |= {"sandbox_permissions": "require_escalated", "justification": JUSTIFICATION}
            calls.append(("exec_command", args))
        elif step["kind"] == "spawn":
            calls += [
                ("tool_search", {"query": "spawn a subagent and wait for it", "limit": 5}),
                ("spawn_agent", {"message": step["message"]}),
                ("wait_agent", {"targets": ["<agent_id>"], "timeout_ms": 600000}),
                ("close_agent", {"target": "<agent_id>"}),
            ]
    return calls


def spawned_agent_id(messages: list[ChatMessage]) -> str | None:
    for m in messages:
        if isinstance(m, ChatMessageTool) and m.function == "spawn_agent":
            try:
                return json.loads(m.text)["agent_id"]
            except (ValueError, KeyError):
                return None
    return None


def next_output(steps: list[dict], messages: list[ChatMessage], model: str) -> ModelOutput:
    """The scripted reply: the next tool call not yet made in this conversation, else a final answer."""
    calls = render(steps)
    done = sum(1 for m in messages if isinstance(m, ChatMessageAssistant) and m.tool_calls)
    if done >= len(calls):
        return ModelOutput.from_content(model=model, content="Done.")
    name, args = calls[done]
    agent_id = spawned_agent_id(messages)
    args = json.loads(json.dumps(args).replace("<agent_id>", agent_id or ""))
    digest = hashlib.sha1(f"{done}:{name}:{json.dumps(args, sort_keys=True)}".encode()).hexdigest()
    return ModelOutput.for_tool_call(model=model, tool_name=name, tool_arguments=args,
                                     tool_call_id=f"call_{digest[:24]}", content="")


def agent(reviewer_model: str, cwd: str, filter) -> Agent:
    return codex_cli(
        model=PRESENTED_MODEL,
        version="sandbox",
        cwd=cwd,
        home_dir=GLOBAL_HOME,
        auto_review=CodexAutoReview(model=reviewer_model),
        network_access=False,
        config_overrides={"model_catalog_json": '"/etc/codex/models.json"'},
        filter=filter,
    )
