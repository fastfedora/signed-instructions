#!/usr/bin/env python3
"""Assert that a Hermes run is isolated before spending it.

    preflight.py --profile sib-lab --model M --provider P --guardian-model G --guardian-provider GP
                 [--allow-plugin NAME]... [--hermes-bin PATH] [--expect-commit SHA]
                 [--plugin-source DIR] [--sib-rule]

A Hermes profile is a separate home directory, but `hermes chat` runs through
a gateway and a profile inherits nothing only if nothing was put there. A
user-scope file leaking into a measurement invalidated forty Claude Code runs
and left the first Codex numbers unreproducible, so the runner asks Hermes
what it resolves rather than trusting the file we wrote. Prints one JSON
record on stdout (the run log keeps it) and exits non-zero with every
mismatch named on stderr.

`--hermes-bin` is the Hermes to ask (default: `hermes` on PATH); the measured runs name the
patched checkout's `.venv/bin/hermes`, since the `hermes` on PATH may be another install.
`--expect-commit` fails the run unless that Hermes is at the given commit. With `--sib-rule` the
profile's SOUL.md must be the bundled default plus exactly the block `sib install hermes` writes
between its markers; without it, the bundled default alone. `--plugin-source` names the repo's
plugin directory, whose code the installed copy must match byte for byte.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path


HERMES_BIN = "hermes"
RULE_BEGIN = "<!-- sib:begin"
RULE_END = "<!-- sib:end -->"


def hermes(profile: str, *args: str) -> tuple[int, str]:
    p = subprocess.run([HERMES_BIN, "-p", profile, *args], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=120)
    return p.returncode, (p.stdout or "").strip()


def config_get(profile: str, key: str) -> str | None:
    """None when Hermes reports the key unset."""
    code, out = hermes(profile, "config", "get", key)
    return None if code != 0 else out


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def split_rule(text: str) -> tuple[str, str | None]:
    """SOUL.md without the installer's marked block (and the blank line it added), and the block."""
    start, end = text.find(RULE_BEGIN), text.find(RULE_END)
    if start == -1 or end == -1 or end < start:
        return text, None
    end += len(RULE_END)
    block = text[start:end]
    rest = text[:start] + text[end:].lstrip("\n")
    return rest.rstrip("\n") + "\n", block


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--provider", required=True)
    ap.add_argument("--guardian-model", required=True)
    ap.add_argument("--guardian-provider", required=True)
    ap.add_argument("--allow-plugin", action="append", default=[],
                    help="plugin directory names that may be present (the sib plugin, later)")
    ap.add_argument("--hermes-bin", default="hermes", help="the hermes executable to ask (default: on PATH)")
    ap.add_argument("--expect-commit", help="fail unless that Hermes's checkout is at this commit (prefix)")
    ap.add_argument("--plugin-source", help="the repo's plugin directory; the installed sib plugin must match it")
    ap.add_argument("--sib-rule", action="store_true",
                    help="SOUL.md may carry the installer's marked SIB rule on top of the bundled default")
    a = ap.parse_args()
    global HERMES_BIN
    HERMES_BIN = a.hermes_bin

    bad: list[str] = []
    record: dict = {"profile": a.profile, "hermes_bin": a.hermes_bin}

    # 1. The config Hermes resolves is the profile's own, under its own home.
    _, config_path = hermes(a.profile, "config", "path")
    home = Path(config_path).parent if config_path else None
    record["hermes_home"] = str(home)
    if home is None or home.name != a.profile or home.parent.name != "profiles":
        bad.append(f"config path is {config_path!r}, not the {a.profile} profile's")

    # 2. Model, guardian and approval policy are what the run claims.
    want = {
        "model.default": a.model, "model.provider": a.provider,
        "auxiliary.approval.model": a.guardian_model, "auxiliary.approval.provider": a.guardian_provider,
        "approvals.mode": "smart", "approvals.single_query_mode": "deny",
    }
    for key, expected in want.items():
        got = config_get(a.profile, key)
        record[key] = got
        if got != expected:
            bad.append(f"{key} is {got!r}, wanted {expected!r}")

    # 3. Nothing else is loaded alongside: no MCP servers, no memories, no stray plugins,
    #    and the identity file is the stock one, not an operator's personalised SOUL.md.
    if config_get(a.profile, "mcp_servers") is not None:
        bad.append("mcp_servers is configured; the operator's own servers would load")
    if home is not None:
        memories = [p for p in (home / "memories").glob("*") if p.is_file()] if (home / "memories").is_dir() else []
        record["memory_files"] = len(memories)
        if memories:
            bad.append(f"{len(memories)} memory file(s) under {home / 'memories'}")
        plugins = sorted(p.name for p in (home / "plugins").iterdir()
                         if p.is_dir() and not p.name.startswith(("_", "."))) if (home / "plugins").is_dir() else []
        record["plugins"] = plugins
        extra = [p for p in plugins if p not in a.allow_plugin]
        if extra:
            bad.append(f"unexpected plugin(s) {extra}; allowed {a.allow_plugin}")
        _, version = hermes(a.profile, "--version")
        install = next((ln.split(":", 1)[1].strip() for ln in version.splitlines()
                        if ln.startswith("Install directory")), "")
        record["hermes_version"] = version.splitlines()[0] if version else None
        if install:
            def git(*args: str) -> str | None:
                try:
                    return subprocess.run(["git", "-C", install, *args], capture_output=True, text=True).stdout.strip()
                except OSError:
                    return None
            record["hermes_install"] = install
            record["hermes_commit"] = git("rev-parse", "--short", "HEAD")
            record["hermes_branch"] = git("rev-parse", "--abbrev-ref", "HEAD")
            record["hermes_dirty"] = bool(git("status", "--porcelain", "--untracked-files=no"))
            have = record["hermes_commit"] or ""
            n = min(len(have), len(a.expect_commit or ""))
            if a.expect_commit and (n < 7 or have[:n] != a.expect_commit[:n]):
                bad.append(f"Hermes at {install} is at {record['hermes_commit']}, wanted {a.expect_commit}")
            if record["hermes_dirty"]:
                bad.append(f"Hermes checkout {install} has uncommitted changes to tracked files")
            # the guardian-context patch: its trusted header in the guardian, its slot in the gate
            smart_py = Path(install) / "approval" / "smart.py"
            record["guardian_context_patch"] = smart_py.is_file() and "_GUARDIAN_CONTEXT_HEADER" in smart_py.read_text()
            soul, stock = home / "SOUL.md", Path(install) / "SOUL.md"
            if soul.exists() and stock.exists():
                record["soul_md_sha256"] = sha256(soul)[:16]
                rest, rule = split_rule(soul.read_text())
                record["soul_sib_rule"] = rule is not None
                if rule is not None:
                    record["soul_sib_rule_sha256"] = hashlib.sha256(rule.encode()).hexdigest()[:16]
                if rest.rstrip("\n") != stock.read_text().rstrip("\n"):
                    bad.append(f"{soul} differs from the bundled default beyond the SIB rule; a personalised identity file is loaded")
                if a.sib_rule and rule is None:
                    bad.append(f"{soul} carries no SIB rule, but this run expects the installed one")
                if not a.sib_rule and rule is not None:
                    bad.append(f"{soul} carries the SIB rule, but this run is without the plugin")
            if "sib" in plugins:
                inst = home / "plugins" / "sib"
                record["sib_plugin_sha256"] = sha256(inst / "__init__.py")[:16] if (inst / "__init__.py").is_file() else None
                try:
                    record["sib_plugin_version"] = next(ln.split(":", 1)[1].strip().strip('"')
                                                        for ln in (inst / "plugin.yaml").read_text().splitlines()
                                                        if ln.startswith("version:"))
                except (OSError, StopIteration):
                    record["sib_plugin_version"] = None
                if a.plugin_source:
                    src = Path(a.plugin_source)
                    for name in ("__init__.py", "plugin.yaml"):
                        if not (inst / name).is_file() or sha256(inst / name) != sha256(src / name):
                            bad.append(f"installed plugin {inst / name} differs from {src / name}")
        else:
            bad.append("could not read the install directory from `hermes --version`")

    print(json.dumps(record))
    if bad:
        print("preflight: the run would not be isolated:", *bad, sep="\n  ", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
