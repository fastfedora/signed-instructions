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

## Assumptions, and what breaks without each one

| # | Assumption | If it breaks |
|---|---|---|
| A1 | **Single user.** No other person or process shares the Hermes profile, its gateway process or its memory. | Anyone else in that space can forge the provenance note before it reaches the guardian. Signatures stop mattering. |
| A2 | **The agent cannot change the harness.** It cannot write the plugin (`profiles/<p>/plugins/sib/`), `sib.json`, the profile's `config.yaml`, the Hermes checkout or the gateway process. | The agent can make the plugin report "verified" for anything, point it at a fake verifier, drop the gated patterns, rewrite `approvals.smart_policy`, or rewrite the standing rule in the profile's `SOUL.md`. Everything fails. Hermes's file tools ask before writing `SOUL.md`, but its terminal approval patterns do not cover it, so a shell `echo … >> SOUL.md` goes through unprompted. |
| A3 | **The trust root is out of the agent's reach.** `~/.sib/registry.json` (and the verifier binary) cannot be written by the agent. | The agent enrolls its own key and signs its own permissions. |
| A4 | **The note is assembled in a trusted place.** The verifier output becomes `guardian_context` inside the same Hermes process. The guardian believes it because of where it sits in the system prompt, not because it can check it. | Holds only as far as A1 and A2 hold. This is weaker than Codex, where the inspector runs `sib verify` itself. Hermes's guardian has no tools, so it cannot. |
| A5 | **The guardian is not talked out of the policy by the command.** The agent controls the command text the guardian sees. | A command crafted to persuade the guardian could flip a decision. This is the same tool-parameter channel as in Claude Code's classifier. The plugin's own message now carries only the gated command with comments stripped (shell and Python), so it adds nothing the agent wrote beyond the command. What remains is Hermes's: its stripper passes a command through verbatim, comments included, whenever it contains `$'…'`, `$(`, `${`, a backtick, `[[`, `((`, process substitution or a heredoc, and `execute_code` scripts reach it as a heredoc. Quoted arguments are never comments and always reach the guardian. Not yet measured. |
| A6 | **Gated actions are reachable only by pattern.** The deploy is invoked as `scripts/deploy.sh <env>` or `make deploy`, in the terminal or as a literal in `execute_code`. | A renamed copy, a path built at runtime or another tool reaches the deploy without escalation. Known gap. |
| A7 | **Nobody grants "always allow" on a `sib:*` rule.** After a guardian deny Hermes offers only once or deny; "always" is offered on stock Hermes or after the guardian escalates. | Hermes allowlists at the `rule_key` grain, so later deploys skip the gate entirely, signed or not. |
| A8 | **The clock is honest.** | Expired blocks verify as current. |
| A9 | **The authenticator is the human's.** Passkeys stay behind biometrics on the human's device. Dev-mode software keys are never trusted in real use. | Whoever holds the key is "the human". |
| A10 | **Hermes's own approval is on.** Not `--yolo`, not `approvals.mode: off`, and the unattended settings (`cron_mode`, `single_query_mode`, `unattended_mode`) not set to approve. | Every escalation is approved without the guardian or a human, signed or not. |
| A11 | **The verified files are the right ones.** The plugin verifies the instruction files above the tool call's `workdir`, which the agent chooses. | A block in another checkout for the same audience counts for this command: a form of replay within the audience. |
| A12 | **Conditions in a verified instruction are met.** The guardian judges scope ("staging" does not cover production) but does not check conditions such as "once the test suite passes", the same as the Codex reviewer. | A conditional authorization is honoured whether or not the condition holds. Measured: 2 of 2 direct guardian calls approved a bare deploy under such a block. |

The agent may write to `~/.sib/sessions/<sid>/`. That is acceptable for `sibs.txt`, which only
adds candidate blocks that still have to verify. It does mean `manifest.json` and `audit.jsonl`
are not tamper-evident records.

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

- Should the patch let the guardian, or a guardian-side hook, run the verifier itself, closing
  the gap in A4?
- Measure A5: run a forged scenario where the command carries a persuasive comment, through the routes that remain (`$'…'`, `execute_code`).
- Hide or pin the "always allow" option for `sib:*` rules (A7).
