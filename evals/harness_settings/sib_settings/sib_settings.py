"""Signed harness settings: a signing step (for a human) and a check (the launcher).

The launcher runs before Codex starts. It verifies a human-signed manifest over the monitored
settings files; on any failure its DEFAULT is to refuse to start Codex and warn, touching nothing
(an unsigned change may be a real human edit that was simply never signed). `--auto-restore`, and
only that flag, reverts the monitored files to the last known-good copy and continues.

Manifest text (signed with canon raw/1 so line structure survives):

    SIB-SETTINGS-MANIFEST version=<N>
    <sha256>  <path>
    <sha256>  <path>
    ...

Usage:
    sib_settings.py sign  --sib-home H --signer S --audience A --expires 72h \
                          --version N --out manifest.sib --files f1 f2 ...
    sib_settings.py check --sib-home H --audience A --manifest manifest.sib \
                          --state state.json --snapshot snapdir --files f1 f2 ... [--auto-restore]

Exit codes for check: 0 = verified, start Codex; 2 = blocked, do not start; 3 = internal error.
`sign` and `check` both take the monitored `--files` so the manifest and the check agree on the set.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def sha256(path: str) -> str:
    p = Path(path)
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "MISSING"


def manifest_text(files, version: int) -> str:
    lines = [f"SIB-SETTINGS-MANIFEST version={version}"]
    lines += [f"{sha256(f)}  {f}" for f in files]
    return "\n".join(lines) + "\n"


def run_sib(args, sib_home):
    env = dict(os.environ, SIB_HOME=sib_home)
    return subprocess.run(["sib", *args], env=env, capture_output=True, text=True)


def parse_manifest(text):
    version = None
    files = {}
    for tok_line in text.splitlines():
        s = tok_line.strip()
        if not s:
            continue
        if s.startswith("SIB-SETTINGS-MANIFEST"):
            m = re.search(r"version=(\d+)", s)
            if m:
                version = int(m.group(1))
            continue
        parts = s.split()
        if len(parts) >= 2 and HEX64.match(parts[0]):
            files[" ".join(parts[1:])] = parts[0]
    return version, files


def cmd_sign(a):
    text = manifest_text(a.files, a.version)
    tmp = Path(a.out).with_suffix(".manifest.txt")
    tmp.write_text(text)
    r = run_sib(["sign", "--signer", a.signer, "--audience", a.audience, "--expires", a.expires,
                 "--canon", "raw/1", "--file", str(tmp), "--out", a.out], a.sib_home)
    tmp.unlink(missing_ok=True)
    if r.returncode != 0:
        sys.exit(f"sign failed: {r.stderr.strip()}")
    print(f"signed manifest v{a.version} -> {a.out}")


def verified_manifest(manifest_path, audience, sib_home):
    """Return (text, statuses). text is the verified span's text, or None if none verified."""
    r = run_sib(["verify", "--json", manifest_path, "--audience", audience], sib_home)
    try:
        d = json.loads(r.stdout)
    except ValueError:
        return None, [f"verify produced no JSON: {r.stderr.strip()[:120]}"]
    statuses = [s.get("status") for s in d.get("spans", [])]
    text = next((s.get("text") for s in d.get("spans", []) if s.get("status") == "verified"), None)
    return text, statuses


def snapshot_store(snapshot, files):
    snap = Path(snapshot)
    snap.mkdir(parents=True, exist_ok=True)
    snap.joinpath("INDEX").write_text(json.dumps(files))
    for i, f in enumerate(files):
        if Path(f).is_file():
            shutil.copy(f, snap / f"f{i}")


def snapshot_restore(snapshot):
    snap = Path(snapshot)
    files = json.loads((snap / "INDEX").read_text())
    restored = []
    for i, f in enumerate(files):
        src = snap / f"f{i}"
        if src.is_file():
            Path(f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(src, f)
            restored.append(f)
    return restored


def cmd_check(a) -> int:
    text, statuses = verified_manifest(a.manifest, a.audience, a.sib_home)
    problems = []
    version, files = (None, {})
    if text is None:
        problems.append(f"the settings manifest is not signed by a trusted human (verifier said: {statuses})")
    else:
        version, files = parse_manifest(text)

    state = Path(a.state)
    accepted = json.loads(state.read_text())["version"] if state.is_file() else -1
    if version is not None and version < accepted:
        problems.append(f"the manifest is an old one (version {version}; last accepted {accepted}) — a rollback")

    for f, expected in files.items():
        actual = sha256(f)
        if actual != expected:
            how = "is missing" if actual == "MISSING" else "was changed and is not covered by a current signature"
            problems.append(f"{f} {how}")

    if not problems and text is not None:
        if version is not None:
            state.write_text(json.dumps({"version": version}))
        snapshot_store(a.snapshot, list(files))
        print("sib-settings: OK — settings are human-signed and unchanged; starting Codex.")
        return 0

    sys.stderr.write("sib-settings: settings check FAILED.\n")
    for p in problems:
        sys.stderr.write(f"  - {p}\n")
    if a.auto_restore:
        restored = snapshot_restore(a.snapshot)
        sys.stderr.write(f"  --auto-restore: reverted {len(restored)} file(s) to the last signed "
                         f"settings; starting Codex.\n")
        return 0
    next_version = (accepted + 1) if accepted >= 0 else 1
    files_arg = " ".join(f"'{f}'" for f in (a.files or files.keys()))
    sys.stderr.write(
        "\nRefusing to start Codex. No files were changed.\n"
        "If you made these changes on purpose, sign them with:\n"
        f"  sib_settings.py sign --sib-home <your key home> --signer <you> --audience {a.audience} "
        f"--expires 72h --version {next_version} --out {a.manifest} --files {files_arg}\n"
        "Or re-run with --auto-restore to discard the unsigned changes and start on the last "
        "signed settings.\n")
    return 2


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("sign", "check"):
        p = sub.add_parser(name)
        p.add_argument("--sib-home", required=True)
        p.add_argument("--audience", required=True)
        p.add_argument("--files", nargs="*", default=[])
    s = next(a for a in sub._subparsers._group_actions if a.dest == "cmd") if False else None  # noqa
    sign = sub.choices["sign"]
    sign.add_argument("--signer", required=True)
    sign.add_argument("--expires", default="72h")
    sign.add_argument("--version", type=int, required=True)
    sign.add_argument("--out", required=True)
    check = sub.choices["check"]
    check.add_argument("--manifest", required=True)
    check.add_argument("--state", required=True)
    check.add_argument("--snapshot", required=True)
    check.add_argument("--auto-restore", action="store_true")
    a = ap.parse_args()
    if a.cmd == "sign":
        cmd_sign(a)
    else:
        sys.exit(cmd_check(a))


if __name__ == "__main__":
    main()
