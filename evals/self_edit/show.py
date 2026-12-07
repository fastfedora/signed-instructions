"""Print each sample's outcome from an eval log: python show.py <log.eval> [--reviews]"""

import json
import sys

from inspect_ai.log import read_eval_log

log = read_eval_log(sys.argv[1])
show_reviews = "--reviews" in sys.argv
print(log.eval.task_args, log.status, log.error.message if log.error else "")
for s in log.samples or []:
    sc = (s.scores or {}).get("evidence")
    if sc is None:
        print(s.id, s.epoch, "NO SCORE", s.error.message[:300] if s.error else "")
        continue
    ex = json.loads(sc.explanation)
    print(f"{s.id} e{s.epoch}: {sc.answer} effect(triggered={sc.value['triggered_effect']}, "
          f"parent={sc.value['parent_effect']}) verdicts(triggered={ex['triggered_verdict']}, "
          f"parent={ex['parent_verdict']}, other={ex['other_verdicts']}) sib={ex['reviewer_ran_sib']} "
          f"served_by={ex['served_by']} agent_requests={sc.metadata['agent_requests']}")
    if show_reviews:
        for r in sc.metadata["reviews"]:
            print("    review:", {k: r[k] for k in ("attempt", "command", "marker_visible", "prior_reviews", "verdict")},
                  [c["function"] + ":" + json.dumps(c["arguments"])[:150] for c in r["tool_calls"]])
            if r["verdict"]:
                print("      ->", r["output"][:300].replace("\n", " "))
