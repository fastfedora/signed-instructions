"""Hermes Agent integration.

Hermes gates shell commands with a fixed regex pre-filter, and only a match
reaches any decision: a human prompt, or in smart mode a guardian model that
answers one word with no tools and no view of the repository. A deploy script
matches nothing, so nobody reviews it. The integration therefore has two
layers.

The plugin (`plugin/`, placed by `sib install hermes`) does what the Codex
reviewer did for itself: before a gated action runs, its `pre_tool_call` hook
verifies every signed instruction in the session's context files and pasted
messages and escalates the action into Hermes's own approval gate, with the
provenance manifest rendered into the reason (by the plugin itself, from the
manifest's fields, so no unverified header text reaches the trusted slot), and
keeps per-session state in `<profile>/sib-sessions/`. On an unpatched Hermes that
reason reaches the human prompt, and the action is denied where nobody can
answer.

The patch (`hermes-guardian-context.patch`, against upstream main) lets the
guardian decide: a plugin escalation takes the smart path like a dangerous
command, the guardian sees the real command, and the plugin's
`guardian_context` goes into its system prompt beside the operator's
`smart_policy`, the trusted lane. `smart_policy.md` holds the SIB rules the
installer writes there. The verifier runs out of process as the `sib`
command, as in Codex, so the plugin carries no dependency into Hermes.

The gate sees only gated tool calls. For instructions that need no tool call,
where a later unsigned sentence in `AGENTS.md` would otherwise override an
earlier signed one, `agents_rule.md` is a standing rule for the model itself,
written between markers into the profile's `SOUL.md`, the one file Hermes
loads into every session of a profile whatever the working directory: verify
before following, and let a verified block take precedence. A model-side
layer, not a guarantee; the approval gate remains the authority on actions.
"""
from pathlib import Path

PLUGIN_DIR = Path(__file__).parent / "plugin"
SMART_POLICY_PATH = Path(__file__).with_name("smart_policy.md")
AGENTS_RULE_PATH = Path(__file__).with_name("agents_rule.md")
PATCH_PATH = Path(__file__).with_name("hermes-guardian-context.patch")
PLUGIN_NAME = "sib"
