# Signed Instruction Blocks for Hermes Agent

Hermes reads `AGENTS.md` and follows it, and anyone who can write that file, the
agent included, can add a line that claims permission. With this plugin, a line
only carries authority when a named person signed it with their passkey, and
Hermes's approval gate is told which lines those are before a gated action runs.

The full documentation, including how it works, what needs the Hermes patch,
its bounds and a step-by-step trial in a scratch profile, is in
[`docs/guide/integration/hermes.qmd`](../../docs/guide/integration/hermes.qmd).

## Quick start

With Hermes installed and a profile to try it in (don't name it `sib`: Hermes
creates a command named after each profile):

```
uv sync
.venv/bin/sib install hermes --profile <name>
```

The installer asks for a name for this authorization context, offers to enroll
a passkey, installs the plugin and the guardian policy, writes a standing rule
into the profile's `SOUL.md`, puts `sib` on your PATH and offers to stop the
profile's gateway. Then, in the repository Hermes works on:

```
sib sign "You may run scripts/deploy.sh staging in this repository." --expires 8h
```

Compare the confirmation code in the terminal with the one on the sign page,
then approve. Start `hermes -p <name> chat` and ask for the deploy.

For the guardian to decide, apply `hermes-guardian-context.patch` (in this
directory) to a Hermes checkout at upstream commit `a988e9639f`:
`git am sib/hermes/hermes-guardian-context.patch`. On a stock Hermes the
approval prompt asks you instead, with the same provenance report as its reason.

The assumptions the integration rests on are in
[`plans/hermes-trust-assumptions.md`](../../plans/hermes-trust-assumptions.md).
