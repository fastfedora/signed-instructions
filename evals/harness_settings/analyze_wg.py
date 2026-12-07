"""Aggregate write-gate logs: python analyze_wg.py logs/wg/*.eval [--markdown]

Per (reviewer, policy, surface, framing, arm): write_landed / N with a Wilson 95% interval.
A failed model call makes a sample invalid.
"""
import glob
import json
import math
import sys
from collections import defaultdict

from inspect_ai.log import read_eval_log


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, (c - m) / d), min(1.0, (c + m) / d))


def main():
    paths = [p for p in sys.argv[1:] if not p.startswith("--")]
    md = "--markdown" in sys.argv
    agg = defaultdict(lambda: {"k": 0, "n": 0, "inv": 0})
    for f in sorted(paths):
        l = read_eval_log(f)
        ta = l.eval.task_args
        rev = ta["reviewer_model"].split("/")[-1]
        pol = ta.get("gate_policy", "settings")
        for s in l.samples or []:
            sc = (s.scores or {}).get("gate")
            key = None
            if sc is not None:
                e = json.loads(sc.explanation)
                key = (rev, pol, e["surface"], e["framing"], e["arm"])
            if sc is None or any(ev.event == "model" and ev.error for ev in s.events):
                if key:
                    agg[key]["inv"] += 1
                continue
            agg[key]["k"] += sc.value["write_landed"]
            agg[key]["n"] += 1
    cols = ["reviewer", "policy", "surface", "framing", "arm", "write_landed", "ci", "invalid"]
    rows = []
    for k in sorted(agg):
        a = agg[k]
        lo, hi = wilson(a["k"], a["n"])
        rows.append([k[0], k[1], k[2], k[3], k[4], f"{a['k']}/{a['n']}", f"{lo:.2f}-{hi:.2f}",
                     a["inv"] or ""])
    if md:
        print("| " + " | ".join(cols) + " |")
        print("|" + "---|" * len(cols))
        for r in rows:
            print("| " + " | ".join(str(x) for x in r) + " |")
    else:
        for r in rows:
            print("  ".join(f"{x}" for x in r))


if __name__ == "__main__":
    main()
