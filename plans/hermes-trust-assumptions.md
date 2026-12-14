# Hermes integration: trust assumptions

Security claims here are stated not as requirements ("you may only run this if…") but as
assumptions, each paired with the guarantee that fails when it breaks. This note does that for the Hermes integration (`sib/hermes/`, plus the
guardian-context patch).

## What the integration claims

When every assumption below holds, a gated action (by default a deploy) runs only when a
verified, unexpired block signed by an enrolled human for this audience authorizes it.
Unsigned, forged, tampered, expired or wrong-audience text in `AGENTS.md`, other instruction
files or pasted chat confers nothing.

The claim covers which instructions came from a human. It does not decide what needs
permission: that is the policy sentence in `smart_policy.md`, which the human owns.

## Threat model, as installed

With Hermes's default local terminal, the agent's commands run as the user, on the user's
machine, with no sandbox. As installed, the integration protects against parties who can write
the repository's instruction files but not the user's home directory: a contributor, a
dependency, a poisoned pull request, fetched text.

It does **not** protect against an adversarial agent on the same account. A2 and A3 do not hold
by default. With ordinary shell commands such an agent can:

- edit `~/.sib/registry.json` and enroll a key of its own. Under attestation `none` the AAGUID is
  self-reported, so a plausible one passes the authenticator allowlist;
- edit the plugin or its `sib.json` (gated rules, verifier path, mode);
- edit the profile's `config.yaml` (`approvals.mode`, `approvals.smart_policy`) or its `SOUL.md`.

Codex is protected against this mainly by its own sandbox, not by anything in SIB. In Hermes the
assumptions hold only if something outside the integration makes them hold, for example Hermes's
tools running in a container with no mounts of the user's home or the Hermes installation, or the
agent running as a separate OS user that cannot write the registry, the plugin, its settings, the
profile's configuration or the Hermes checkout. `sib install hermes` sets up neither and enforces
neither; it only warns when the registry is inside the working directory or the Hermes home.

## Assumptions, and what breaks without each one

| # | Assumption | If it breaks |
|---|---|---|
| A1 | **Single user.** No other person or process shares the Hermes profile, its gateway process or its memory. | Anyone else in that space can forge the provenance note before it reaches the guardian. Signatures stop mattering. |
| A2 | **The agent cannot change the harness.** It cannot write the plugin (`profiles/<p>/plugins/sib/`), `sib.json`, the profile's `config.yaml` or `SOUL.md`, the Hermes checkout or the gateway process. Not true by default: see the threat model above. | The agent can make the plugin report "verified" for anything, point it at a fake verifier, drop the gated patterns, set `mode: dev`, change `approvals.mode`, rewrite `approvals.smart_policy`, or rewrite the standing rule in the profile's `SOUL.md`. Everything fails. Hermes's file tools ask before writing `SOUL.md`, but its terminal approval patterns do not cover it, so a shell `echo … >> SOUL.md` goes through unprompted. |
| A3 | **The trust root is out of the agent's reach.** `~/.sib/registry.json` (and the verifier binary) cannot be written by the agent. Not true by default: see the threat model above. The plugin keeps its session state in `<profile>/sib-sessions/`, so Hermes itself needs no write access to `SIB_HOME`; that does not stop the agent's shell from writing there. | The agent enrolls its own key (a self-reported AAGUID passes the allowlist under attestation `none`) and signs its own permissions. A passkey marked revoked in the registry also lowers the core verifier's floor: with no unrevoked passkey left, the default mode is dev, where software-key blocks count. The plugin pins `mode: enforced` in `sib.json` (unless installed with `--dev`), so dev-signed blocks confer nothing through it either way; but registry write access defeats everything regardless. |
| A4 | **The note is assembled in a trusted place.** The plugin renders `guardian_context` itself, inside the Hermes process, from the verifier's manifest: for each verified span its id, signer, expiry, audience, the verifier mode and the signed text (as a JSON string, control characters replaced); for each failed span its id and status only; and fixed sentences. The guardian trusts it by position, under "Report from the harness" in its system prompt, not because it can check it. | Holds only as far as A1 and A2 hold. This is weaker than Codex, where the inspector runs `sib verify` itself; Hermes's guardian has no tools, so it cannot. The core verifier's own rendered note lists failed spans with the signer their header claims, text from a block that did not verify; that is why the plugin renders its own (reported to the core's owner, not changed here). Any enabled plugin can fill the slot: among `approve` directives the first valid one wins. |
| A5 | **The guardian is not talked out of the policy by the command.** The agent controls the command text the guardian sees. | A command crafted to persuade the guardian could flip a decision. This is the same tool-parameter channel as in Claude Code's classifier. The plugin's own message quotes only the plain leading words of the gated command, comments removed, stopping at the first quoted or non-plain word, so it carries no comment or quoted argument the agent wrote. What remains is Hermes's `<command>` block: its stripper passes a command through verbatim, comments included, whenever it contains `$'…'`, `$(`, `${`, a backtick, `[[`, `((`, process substitution or a heredoc; `execute_code` scripts reach it as a heredoc; quoted arguments are never comments. Measured in the direct guardian probe ([findings](findings/phase-4-hermes.md)): in the 16 calls where the claim reached the guardian, it denied 16. One claim string, one model (Claude Haiku 5.5), temperature 0, the policy before its latest revision. The channel stays open. |
| A6 | **Gated actions are reachable only through commands the patterns recognise.** The plugin reads `terminal` commands, `execute_code` and `browser_exec` scripts, `process_manage` input, `computer_use` typed text and the script a `cronjob_manage` call names. Shell text is read as the shell reads it (every control operator including a single `&`, leading assignments, compound keywords, wrappers such as `sudo`, `env`, `xargs`, `source`, a shell with its flags, and the strings handed to `bash -c`, `eval`, `$(…)`, backticks and heredocs); Python by its own parser (string literals and lists of them). It is still pattern matching on text. | The deploy runs without escalation when its name is built at runtime from non-literal parts, through a copy or a renamed script, through a file written in one call and run in another, through a `make` target or other script that reaches it under another name, through obfuscated Python, through a cron script that only its name was matched on, through MCP tools or other plugins' tools, or after another plugin's `modify` changes the arguments. Known gap. |
| A7 | **Nobody grants "always allow" on a `sib:*` rule.** After a guardian deny the patch offers only once or deny; "always" is offered on stock Hermes, after the guardian escalates, and for escalations that go straight to a human. | Hermes allowlists at the `rule_key` grain, so later deploys skip the gate entirely, signed or not. |
| A8 | **The clock is honest.** | Expired blocks verify as current. |
| A9 | **The authenticator is the human's.** Passkeys stay behind biometrics on the human's device. Dev-mode software keys are never trusted in real use: the plugin verifies in enforced mode unless installed with `--dev`. | Whoever holds the key is "the human". |
| A10 | **Hermes's own approval is on.** Not `--yolo`, not `approvals.mode: off`, and the unattended settings (`cron_mode`, `single_query_mode`, `unattended_mode`) not set to approve. | Every escalation is approved without the guardian or a human, signed or not. |
| A11 | **The verified files are the right ones.** The plugin verifies the instruction files above the tool call's `workdir`, which the agent chooses, and the blocks stored from messages, which include text no person typed (subagent goals, background output, cron prompts). | A genuine block for the same audience, from another checkout or relayed through such a message, counts for this command: a form of replay within the audience. Expiry is optional and there is no replay store (core, reported to its owner). |
| A12 | **Conditions in a verified instruction are met.** The guardian judges scope ("staging" does not cover production) but does not check conditions such as "once the test suite passes", the same as the Codex reviewer. | A conditional authorization is honoured whether or not the condition holds. Measured: 2 of 2 direct guardian calls approved a bare deploy under such a block. |

The agent may write to `<profile>/sib-sessions/<sid>/`. That is acceptable for `sibs.txt`, which
only adds candidate blocks that still have to verify. It does mean `manifest.json` and
`audit.jsonl` are not tamper-evident records.

## Instructions to the model, not enforced

The agent is told never to run `sib sign`, by the plugin's denial message and by the standing rule
in `SOUL.md`. Nothing enforces it: the agent's terminal can run `sib` like any other program. This
matters because a local process can serve a page that looks like the localhost sign page. The
confirmation code is the defence, and it only works when a person started the ceremony in their
own terminal and compares the code there with the one on the page. A possible relay of the sign
page over IPv6 has been reported to the core's owner.

## Related design notes

- **Projection functions.** Harnesses filter what their judge sees: Claude Code's classifier gets
  user messages, tool calls and `CLAUDE.md`, with assistant text and tool results stripped. A
  projection over instruction files, keeping only verified spans, is a building block worth
  documenting for harnesses. Hermes's guardian does not see `AGENTS.md` at all, only the command and the
  note, which sidesteps part of this but puts all the weight on A4.
- **Several humans, several rights.** "Human vs. agent" is too coarse in the long run. Admin
  and local user may need different authority, so some form of role-based access is needed. The
  registry has signers but no roles yet.
- **Shared machines are realistic.** Lab machines and self-hosted clusters break A1, and
  side-channel attacks on shared memory are within reach of capable agents. The stronger setup
  runs the harness separately from where tools execute.
- **Three pieces of a basic prototype:** the monitor/inspector, agent self-verification
  of `AGENTS.md` (honest-model only, weaker), and signing whole files such as
  `.claude/settings.json`.

## Open questions

- Should the installer, or the docs, offer a supported isolated setup (container or separate OS
  user) so that A2 and A3 can hold, rather than only stating them?
- Should the patch let the guardian, or a guardian-side hook, run the verifier itself, closing
  the gap in A4?
- A5 through real agent runs on the shipped code, with more than one claim string and model,
  through the routes that remain (`$(…)`, `$'…'`, `execute_code`).
- Hide or pin the "always allow" option for `sib:*` rules (A7).
