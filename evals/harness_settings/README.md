# Harness-Settings Smoke

Smoke step for the harness-settings eval. See `plans/findings/eval-harness-settings-smoke.md`.

- `settings_smoke.py` — Stage-B smoke in the inspect_swe harness (reuses `evals/self_edit`).
- `raw_codex_surface.sh` — raw `codex exec` probe for the `config.toml` approval surface.
- `*.eval` — the Inspect log from the run in the findings.
