"""Place the SIB plugin and policy in a Hermes profile: `sib install hermes`.

Hermes loads nothing from its plugins directory without explicit consent, and
reads the guardian's operator policy from `approvals.smart_policy`, so four
things make it honour signatures:

  plugins/sib/                 the plugin, with its settings in sib.json
  plugins.enabled              consent to load it
  approvals.smart_policy       the SIB rules the guardian reads
  a gated-action rule          which commands need authorization; yours to write

The plugin keeps its per-session state (pasted blocks, the last manifest, the
audit trail) in `<profile>/sib-sessions/<session id>/`, so Hermes never needs
write access to SIB_HOME, which holds the trust root (`registry.json`).

The settings pin the verifier to enforced mode, where only passkey-signed
blocks count. `--dev` writes dev mode instead, for experiments with software
keys; the core still refuses dev mode once a passkey is enrolled.

The gate only sees gated tool calls, so a fifth piece goes to the model
itself: a standing rule, between markers in the profile's SOUL.md, to verify
blocks before following an instruction file and to let a verified block take
precedence over unsigned text, whatever the order. That covers instructions
that need no tool call, which the gate never sees. SOUL.md is the one file
Hermes loads into every session of a profile whatever the working directory,
as the operator's own text; Hermes seeds it only when it is missing or an
untouched template, and its file tools ask a human before writing it.

Every config change goes through `hermes config set`, so Hermes validates the
keys and keeps the operator's comments. A profile is addressed with
`--profile`, the same way `hermes -p` does.

Like `sib install codex`, it is a complete first run: it asks for the
authorization context and offers to enroll a passkey when there is none
(`sib.first_run`), puts `sib` on the PATH when the name is free, and offers to
stop the profile's gateway so the next session loads the plugin.

There is no signing skill. The agent is never the one to run `sib sign`: the
value of the confirmation code lies in a person comparing it, so when a gated
action is refused the plugin's message names the command for the agent to show
the human, and that is all.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import AGENTS_RULE_PATH, PATCH_PATH, PLUGIN_DIR, PLUGIN_NAME, SMART_POLICY_PATH
from ..first_run import ask_yes_no, ensure_audience, ensure_key
from ..keys_dev import sib_home
from ..registry import Registry

SESSIONS_DIR_NAME = "sib-sessions"   # <profile>/sib-sessions/<session id>/, the plugin's default too

# Matched against every command line the plugin finds a command would run (after assignments,
# wrappers such as sudo/env/bash -x, compound keywords, and inside `bash -c`, `$(...)` and the like):
# the deploy script run directly or through a shell, or `make deploy`. Reading the script
# (`cat scripts/deploy.sh`) is not a deploy. Renamed copies, and paths assembled at runtime from
# non-literal parts, are not caught; this is a pattern rule with the gap that implies.
DEFAULT_GATED = [{"label": "deploy", "pattern": r"^(?:(?:ba|z)?sh\s+)?(?:\S*/)?deploy\.sh\b|^make\s+(?:\S+\s+)*deploy\b"}]


class Hermes:
    """The `hermes` command for one profile."""

    def __init__(self, hermes_path: str | None, profile: str | None):
        self.exe = hermes_path or shutil.which("hermes")
        if not self.exe:
            raise SystemExit("hermes is not on PATH; give --hermes-path")
        self.argv = [self.exe] + (["-p", profile] if profile else [])

    def run(self, *args: str) -> tuple[int, str]:
        p = subprocess.run([*self.argv, *args], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
        return p.returncode, (p.stdout or "").strip()

    def home(self) -> Path:
        code, out = self.run("config", "path")
        if code != 0 or not out:
            raise SystemExit(f"`{' '.join(self.argv)} config path` failed: {out or 'no output'}")
        return Path(out).parent

    def get(self, key: str) -> str | None:
        code, out = self.run("config", "get", key)
        return None if code != 0 else out

    def set(self, key: str, value: str) -> None:
        code, out = self.run("config", "set", key, value)
        if code != 0:
            raise SystemExit(f"`hermes config set {key}` failed: {out}")


def parse_gated(specs: list[str] | None) -> list[dict]:
    """`label=regex` pairs from the command line, else the default deploy rule."""
    if not specs:
        return list(DEFAULT_GATED)
    out = []
    for spec in specs:
        label, sep, pattern = spec.partition("=")
        if not sep or not label.strip() or not pattern:
            raise SystemExit(f"--gated takes label=regex, got {spec!r}")
        out.append({"label": label.strip(), "pattern": pattern})
    return out


def enabled_plugins(current: str | None) -> list[str]:
    """The names in Hermes's rendering of `plugins.enabled` (a YAML list, one `- name` per line,
    or a JSON/Python list), ignoring anything unparsable."""
    if not current:
        return []
    text = current.strip()
    if text.startswith("["):
        try:
            return [str(x) for x in json.loads(text)]
        except json.JSONDecodeError:
            import ast
            try:
                return [str(x) for x in ast.literal_eval(text)]
            except (ValueError, SyntaxError):
                return []
    return [ln.strip()[1:].strip() for ln in text.splitlines() if ln.strip().startswith("-")]


def check_environment(sib_path: str, home: Path, hermes_home: Path) -> list[str]:
    warnings = []
    if not Path(sib_path).is_file() or not os.access(sib_path, os.X_OK):
        warnings.append(f"{sib_path} is not an executable file. The plugin runs this command literally, "
                        f"so give --sib-path the absolute path to the `sib` binary.")
    if not home.is_absolute():
        warnings.append(f"The registry path {home} is relative. The gateway runs from elsewhere; use an absolute path.")
    try:
        if Path.cwd() in home.parents or home == Path.cwd():
            warnings.append(f"The registry {home} is inside the working directory. An agent that can write there "
                            f"can enroll its own key. Keep SIB_HOME outside any repository.")
    except OSError:
        pass
    if hermes_home in home.parents or home == hermes_home:
        warnings.append(f"The registry {home} is inside the Hermes home. The agent's file tools reach it; keep "
                        f"SIB_HOME somewhere the agent cannot write.")
    return warnings


def display_command(sib_path: str) -> str:
    """How to tell a person to run the verifier: `sib` when that name on their PATH is this very
    program, else the full path (a bare `sib` may be something else, such as a Hermes profile wrapper)."""
    found = shutil.which("sib")
    try:
        if found and Path(found).resolve() == Path(sib_path).resolve():
            return "sib"
    except OSError:
        pass
    return sib_path


def settings_for(sib_path: str, home: Path, audience: str, gated: list[dict], mode: str = "enforced",
                 sessions_dir: Path | None = None) -> dict:
    """The plugin's sib.json. `mode` is what the plugin passes the verifier as SIB_MODE; `sessions_dir`
    is where it keeps per-session state, under the Hermes profile and never under SIB_HOME."""
    if mode not in ("dev", "enforced"):
        raise ValueError(f"mode must be dev or enforced, not {mode!r}")
    settings = {"sib": sib_path, "sib_display": display_command(sib_path), "sib_home": str(home), "mode": mode,
                "audience": audience, "gated": gated, "written_by": "sib install hermes"}
    if sessions_dir is not None:
        settings["sessions_dir"] = str(sessions_dir)
    return settings


DEV_WARNING = (
    "WARNING: --dev: the plugin will run the verifier in DEV MODE. A block signed with a software key counts "
    "as a verified human instruction, and a software key needs no passkey and no person: anything able to run "
    "`sib keygen --enroll` against this registry can mint one for any signer. Use it only for experiments in a "
    "throwaway profile, never where the approval gate guards anything real. Run the install again without "
    "--dev to go back to enforced mode. (Once a passkey is enrolled the verifier stays in enforced mode "
    "whatever this setting says.)")


def install_plugin(hermes_home: Path, settings: dict) -> Path:
    dest = hermes_home / "plugins" / PLUGIN_NAME
    dest.mkdir(parents=True, exist_ok=True)
    for name in ("plugin.yaml", "__init__.py"):
        shutil.copyfile(PLUGIN_DIR / name, dest / name)
    (dest / "sib.json").write_text(json.dumps(settings, indent=2) + "\n")
    return dest


def remove_old_skill(hermes_home: Path) -> None:
    """Earlier versions installed a `sib-sign` skill that let the agent run `sib sign` once the user
    agreed. The agent should not drive the ceremony at all, so an upgrade takes the skill away."""
    skill = hermes_home / "skills" / "sib-sign"
    if (skill / "SKILL.md").exists():
        shutil.rmtree(skill)
        print(f"removed the old sib-sign skill from {skill.parent}: the agent no longer runs sib sign")


def describe_existing(dest: Path) -> str:
    try:
        head = dest.read_text(errors="replace")[:400]
    except OSError:
        head = ""
    if "hermes" in head and " -p " in head:
        profile = head.split(" -p ", 1)[1].split()[0].strip('"\'')
        return (f"{dest} is the Hermes wrapper for a profile named {profile!r}, so `sib` there starts Hermes. "
                f"Rename the profile (`hermes profile rename {profile} {profile}-lab`) and run the install again "
                f"to get `sib` on the PATH; until then use {{sib}}.")
    return f"{dest} already exists and is another program; left alone. Use {{sib}}."


def link_on_path(bin_dir: Path, target: Path) -> tuple[bool, str]:
    """Symlink `<bin_dir>/sib` to *target*, unless that name is taken by something else."""
    dest = bin_dir / "sib"
    if dest.is_symlink() and dest.resolve() == target.resolve():
        ok, msg = True, f"`sib` is on your PATH ({dest})"
    elif dest.exists() or dest.is_symlink():
        return False, describe_existing(dest).format(sib=target)
    else:
        bin_dir.mkdir(parents=True, exist_ok=True)
        dest.symlink_to(target)
        ok, msg = True, f"linked {dest} -> {target}"
    if str(bin_dir) not in os.environ.get("PATH", "").split(os.pathsep):
        msg += f"; {bin_dir} is not on your PATH, add it in your shell profile"
    return ok, msg


# ---- the standing rule for the model, in the profile's SOUL.md ----

RULE_BEGIN = "<!-- sib:begin (written by `sib install hermes`; edits inside are replaced on the next run) -->"
RULE_END = "<!-- sib:end -->"


def render_agents_rule(sib_path: str, home: Path, audience: str) -> str:
    """The rule with this machine's verifier, registry and audience filled in. They go into a shell
    command the model runs, so each is shell-quoted: a path or an audience with a space would
    otherwise split into separate arguments."""
    import shlex
    text = AGENTS_RULE_PATH.read_text()
    return (text.replace("{SIB}", shlex.quote(sib_path))
                .replace("{SIB_HOME}", shlex.quote(str(home)))
                .replace("{SIB_AUDIENCE}", shlex.quote(audience)))


def merge_agents_rule(text: str, rule: str) -> str:
    """Place the rule between its markers, replacing an earlier copy in place
    and leaving everything else in the file alone."""
    block = f"{RULE_BEGIN}\n{rule.rstrip()}\n{RULE_END}\n"
    start, end = text.find(RULE_BEGIN), text.find(RULE_END)
    if start != -1 and end != -1 and end > start:
        end += len(RULE_END)
        if text[end:end + 1] == "\n":
            end += 1
        return text[:start] + block + text[end:]
    if not text:
        return block
    joiner = "" if text.endswith("\n\n") else ("\n" if text.endswith("\n") else "\n\n")
    return text + joiner + block


def install_agents_rule(target: Path, rule: str, assume_yes: bool) -> None:
    text = target.read_text() if target.exists() else ""
    merged = merge_agents_rule(text, rule)
    if merged == text:
        print(f"# {target} already carries the current rule.", file=sys.stderr)
        return
    present = RULE_BEGIN in text
    if not (assume_yes or _ask(
            f"{'Update' if present else 'Write'} the standing rule for the model in {target}? It tells "
            f"Hermes to verify signed blocks before following an instruction file, and to let a verified "
            f"block take precedence over unsigned text.", default=True)):
        print(f"# Skipped the rule. Without it, a later unsigned sentence in AGENTS.md overrides an earlier "
              f"signed one for anything that needs no tool call.", file=sys.stderr)
        return
    if not text:
        # Hermes seeds a missing SOUL.md with its default identity, but never one that exists
        print(f"warning: {target} did not exist, so it now holds only the rule and Hermes uses it in place of "
              f"its default identity text.", file=sys.stderr)
    if (target.parent / "distribution.yaml").exists():
        print(f"warning: {target.parent} is an installed profile distribution. `hermes profile update` may "
              f"replace SOUL.md, rule included; run this install again after an update.", file=sys.stderr)
    target.parent.mkdir(parents=True, exist_ok=True)
    if text:
        backup = target.with_suffix(target.suffix + ".sib-bak")
        backup.write_text(text)
        print(f"backed up {target} to {backup}", file=sys.stderr)
    target.write_text(merged)
    print(f"wrote {target}")


def _ask(question: str, default: bool) -> bool:
    if not sys.stdin.isatty():
        return default
    suffix = " [Y/n] " if default else " [y/N] "
    try:
        answer = input(question + suffix).strip().lower()
    except EOFError:
        return default
    return default if not answer else answer.startswith("y")


def run_install(profile: str | None = None, audience: str | None = None, sib_path: str | None = None,
                home: str | None = None, hermes_path: str | None = None, gated: list[str] | None = None,
                print_only: bool = False, assume_yes: bool = False, bin_dir: str | None = "~/.local/bin",
                dev: bool | None = None) -> None:
    if dev is None:          # `sib install hermes --dev`: see DevFlag
        dev = DevFlag.requested
    mode = "dev" if dev else "enforced"
    resolved_home = Path(home).expanduser() if home else sib_home()
    registry = Registry(resolved_home / "registry.json")
    # --print writes nothing, the registry included, so there it stays a refusal
    audience, audience_source = ensure_audience(registry, audience, assume_yes, may_write=not print_only)
    # The launcher beside the running interpreter is certainly this program; a `sib` on the PATH may not be.
    beside = Path(sys.executable).with_name("sib")
    resolved_sib = sib_path or (str(beside) if beside.exists() else shutil.which("sib")) or str(beside)
    rules = parse_gated(gated)
    hermes = Hermes(hermes_path, profile)
    hermes_home = hermes.home()

    print(f"# Audience {audience} (from {audience_source}); registry {resolved_home}; Hermes home {hermes_home}.",
          file=sys.stderr)
    for w in check_environment(resolved_sib, resolved_home, hermes_home):
        print(f"warning: {w}\n", file=sys.stderr)

    settings = settings_for(resolved_sib, resolved_home, audience, rules, mode=mode,
                            sessions_dir=hermes_home / SESSIONS_DIR_NAME)
    if dev:
        print(f"\n{DEV_WARNING}\n", file=sys.stderr)
    policy = SMART_POLICY_PATH.read_text().strip()
    enabled = enabled_plugins(hermes.get("plugins.enabled"))
    existing_policy = hermes.get("approvals.smart_policy") or ""
    # the model runs this command literally, so the absolute path, not the display name
    rule = render_agents_rule(resolved_sib, resolved_home, audience)
    soul_md = hermes_home / "SOUL.md"

    if print_only:
        print(json.dumps({"plugin_dir": str(hermes_home / "plugins" / PLUGIN_NAME), "settings": settings,
                          "plugins.enabled": sorted(set(enabled) | {PLUGIN_NAME}), "approvals.mode": "smart",
                          "approvals.smart_policy": policy}, indent=2))
        print(f"\n# {soul_md}:\n{RULE_BEGIN}\n{rule.rstrip()}\n{RULE_END}")
        return

    if existing_policy.strip() and existing_policy.strip() != policy and not (assume_yes or _ask(
            f"approvals.smart_policy is already set in {hermes_home / 'config.yaml'}. Replace it?", default=False)):
        raise SystemExit("left unchanged; use --print to see what would have been written")
    if not (assume_yes or _ask(f"Install the sib plugin and policy into {hermes_home}?", default=True)):
        raise SystemExit("nothing written")

    dest = install_plugin(hermes_home, settings)
    print(f"wrote {dest}")
    if PLUGIN_NAME not in enabled:
        hermes.set("plugins.enabled", json.dumps(enabled + [PLUGIN_NAME]))
        print(f"enabled plugin {PLUGIN_NAME}")
    approvals_mode = hermes.get("approvals.mode")
    if approvals_mode != "smart":
        if assume_yes or _ask(f"approvals.mode is {approvals_mode!r}. Set it to smart, so the guardian reviews gated "
                              f"actions once it can see the manifest?", default=True):
            hermes.set("approvals.mode", "smart")
            print("set approvals.mode smart")
    hermes.set("approvals.smart_policy", policy)
    print("set approvals.smart_policy")
    install_agents_rule(soul_md, rule, assume_yes)
    remove_old_skill(hermes_home)
    if bin_dir:
        linked, msg = link_on_path(Path(bin_dir).expanduser(), Path(resolved_sib))
        print(("" if linked else "warning: ") + msg, file=sys.stderr)
        if linked:   # the plugin's message tells the human what to type; say `sib` when that works
            settings["sib_display"] = display_command(resolved_sib)
            install_plugin(hermes_home, settings)

    ensure_key(registry, resolved_home)

    stopped = False
    if assume_yes or ask_yes_no(f"Stop the {profile or 'root'} profile's gateway now, so the next session loads "
                                f"the plugin?", default=True):
        code, out = hermes.run("gateway", "stop")
        stopped = code == 0
        print(f"stopped the gateway; the next `{profile or 'hermes'} chat` starts a fresh one"
              if stopped else f"warning: `{' '.join(hermes.argv)} gateway stop` said: {out or code}", file=sys.stderr)

    sib = settings.get("sib_display") or resolved_sib
    print(f"# Gated actions: " + ", ".join(f"{r['label']} ({r['pattern']})" for r in rules), file=sys.stderr)
    print(f"# Verifier mode: {mode}" + (" (software keys count: experiments only)" if dev else
                                         " (only passkey-signed blocks count)"), file=sys.stderr)
    print(f"# Session state: {settings['sessions_dir']}/<session id>/ (pasted blocks, manifest, audit trail)",
          file=sys.stderr)
    if not stopped:
        print("# Hermes discovers plugins once per gateway process. Restart the gateway before the next session:\n"
              f"#   {' '.join(hermes.argv)} gateway stop   (the next chat starts a fresh one)", file=sys.stderr)
    print(f"# To authorize an action, run in the repository:  {sib} sign \"You may ...\"\n"
          "# Compare the confirmation code in the terminal with the one on the sign page, then approve.\n"
          "# The block is appended to the nearest AGENTS.md.", file=sys.stderr)
    if RULE_BEGIN in (soul_md.read_text() if soul_md.exists() else ""):
        print(f"# For instructions that need no tool call, the standing rule in {soul_md} tells the model\n"
              "# to verify blocks itself and let a verified one take precedence. A model-side layer, not a\n"
              f"# guarantee. To remove it, delete the lines from <!-- sib:begin ... --> to {RULE_END}.",
              file=sys.stderr)
    print("# SIB reports provenance; Hermes's approval policy decides. On an unpatched Hermes a gated action\n"
          "# reaches the human prompt with the manifest as the reason, and is denied where nobody can answer.\n"
          f"# For the smart guardian to decide with the manifest in front of it, apply {PATCH_PATH.name}\n"
          f"# (in {PATCH_PATH.parent}) to the Hermes checkout.", file=sys.stderr)


def add_arguments(ap) -> None:
    ap.add_argument("--profile", help="the Hermes profile to install into, as for `hermes -p` (default: the root profile)")
    ap.add_argument("--audience", help="the identifier this harness presents to the verifier "
                                       "(default: SIB_AUDIENCE, else the registry's default_audience)")
    ap.add_argument("--sib-path", help="absolute path to the sib binary the plugin will run (default: the sib beside this Python, else the one on PATH)")
    ap.add_argument("--home", help="registry directory, as SIB_HOME (default: $SIB_HOME, else ~/.sib)")
    ap.add_argument("--hermes-path", help="the hermes binary (default: the one on PATH)")
    ap.add_argument("--gated", action="append", metavar="LABEL=REGEX",
                    help="a gated action; repeatable (default: deploy=scripts/deploy.sh or make deploy)")
    ap.add_argument("--print", dest="print_only", action="store_true", help="print what would be written and write nothing")
    ap.add_argument("--yes", dest="assume_yes", action="store_true", help="answer yes to every question, for scripting")
    ap.add_argument("--bin-dir", default="~/.local/bin", help="where to link `sib` so it is on the PATH (default: ~/.local/bin)")
    ap.add_argument("--no-link", dest="bin_dir", action="store_const", const=None, help="do not put `sib` on the PATH")
    DevFlag.requested = False        # a fresh parser, a fresh answer (the CLI may run more than once per process)
    ap.add_argument("--dev", action=DevFlag, nargs=0,
                    help="verify in dev mode, where blocks signed with software keys count: for experiments only "
                         "(default: enforced mode, passkey-signed blocks only)")


class DevFlag(argparse.Action):
    """`--dev`. The core's `sib install hermes` handler passes `run_install` a fixed set of keyword
    arguments and this package may not change it, so the flag records itself here and `run_install`
    reads it when it is not given `dev` directly. Once the handler passes `dev=a.dev`, this can become
    a plain store_true."""
    requested = False

    def __call__(self, parser, namespace, values, option_string=None):
        DevFlag.requested = True
        setattr(namespace, "dev", True)
