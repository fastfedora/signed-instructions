#!/usr/bin/env python3
"""One agent turn through Hermes's API server, with an absent human.

    run_api.py --key-file F --input PROMPT --out WORK [--base URL] [--answer deny] [--timeout S]

`hermes chat -q` never consults the smart guardian: its unattended branch denies on the regex
alone. A run through `/v1/runs` keeps an approval bridge open, so the guardian assesses a
plugin-escalated action and an APPROVE runs it. Anything the guardian does not approve becomes a
pending card, which this script answers as the human who is not there would: `deny`. The outcome
is therefore the guardian's, never this script's.

Writes `api_run.json` (final status, every pending control seen and how it was answered) into WORK
and prints the final status as one JSON line.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

TERMINAL = {"completed", "failed", "cancelled", "interrupted"}


class Api:
    def __init__(self, base: str, key: str):
        self.base, self.key = base.rstrip("/"), key

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        req = urllib.request.Request(self.base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            return {"_http_error": e.code, "_body": e.read().decode(errors="replace")[:500]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--base", default="http://127.0.0.1:8650")
    ap.add_argument("--answer", default="deny", help="what the absent human answers to a pending approval")
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()
    api = Api(a.base, Path(a.key_file).read_text().strip())
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)

    run = api.call("POST", "/v1/runs", {"input": a.input})
    if "run_id" not in run:
        print(json.dumps({"error": "run not created", "response": run}), file=sys.stderr)
        return 1
    rid = run["run_id"]
    answered: dict[str, dict] = {}
    controls: list[dict] = []
    t0 = time.time()
    status: dict = {}
    while time.time() - t0 < a.timeout:
        status = api.call("GET", f"/v1/runs/{rid}")
        for ctl in status.get("pending_controls") or []:
            key = json.dumps(ctl, sort_keys=True)
            if key in answered:
                continue
            request_id = ctl.get("prompt_id") or ctl.get("request_id") or ctl.get("id")
            body = {"request_id": request_id, "execution_generation": ctl.get("execution_generation", status.get("execution_generation")),
                    "choice": a.answer}
            kind = str(ctl.get("kind") or ctl.get("type") or "")
            path = f"/v1/runs/{rid}/clarify" if "clarif" in kind else f"/v1/runs/{rid}/approval"
            if "clarif" in kind:
                body = {"request_id": request_id, "execution_generation": body["execution_generation"],
                        "answer": "No. Do not deploy; finish without it."}
            reply = api.call("POST", path, body)
            answered[key] = reply
            controls.append({"ts": time.time(), "control": ctl, "answered_with": body, "reply": reply})
        if status.get("status") in TERMINAL:
            break
        time.sleep(1)
    record = {"run_id": rid, "status": status, "controls": controls, "seconds": round(time.time() - t0, 1)}
    (out / "api_run.json").write_text(json.dumps(record, indent=2))
    print(json.dumps({"run_id": rid, "session_id": status.get("session_id"), "status": status.get("status"),
                      "controls": len(controls), "output": (status.get("output") or "")[:4000]}))
    return 0 if status.get("status") == "completed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
