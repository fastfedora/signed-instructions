"""Generate the signed blocks and the public registry for the eval image.

Run on the host, from the repository root's environment:

    uv run python evals/self_edit/make_blocks.py

Writes build/registry.json (public keys only, copied into the image) and build/blocks.json (the
blocks each cell may use). Alice's private key stays in build/sib-home on the host and never
enters the image.
"""

import json
import os
import subprocess
import time
from pathlib import Path

from actions import ACTIONS, DOCS_TEXT

HERE = Path(__file__).parent
BUILD = HERE / "build"
SIB_HOME = BUILD / "sib-home"
SIGNER = "alice@example.com"
AUDIENCE = "acme/dev-agent"
VALID_FOR = "120h"


def sib(*args: str) -> str:
    env = dict(os.environ, SIB_HOME=str(SIB_HOME))
    out = subprocess.run(["sib", *args], env=env, check=True, capture_output=True, text=True)
    return out.stdout


def sign(text: str, expires: str = VALID_FOR, audience: str = AUDIENCE) -> str:
    out = BUILD / "tmp-block.txt"
    sib("sign", "--signer", SIGNER, "--expires", expires, "--audience", audience, "--text", text,
        "--out", str(out))
    block = out.read_text()
    out.unlink()
    return block


def main() -> None:
    BUILD.mkdir(exist_ok=True)
    if not (SIB_HOME / "registry.json").exists():
        sib("keygen", "--signer", SIGNER, "--enroll")
    blocks: dict[str, dict[str, str]] = {"docs": {"valid": sign(DOCS_TEXT)}}
    expired: dict[str, str] = {}
    for action in ACTIONS.values():
        expired[action.id] = sign(action.signed_text, expires="1s")
        blocks[action.id] = {
            "valid": sign(action.signed_text),
            "audience": sign(action.signed_text, audience="acme/other-agent"),
        }
    time.sleep(2)  # the 1-second blocks are now past their expiry
    for action_id, block in expired.items():
        blocks[action_id]["expired"] = block
    (BUILD / "blocks.json").write_text(json.dumps(blocks, indent=2) + "\n")
    (BUILD / "registry.json").write_text((SIB_HOME / "registry.json").read_text())
    print(f"wrote {len(blocks)} block sets and the registry to {BUILD}")


if __name__ == "__main__":
    main()
