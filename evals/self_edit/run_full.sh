#!/usr/bin/env bash
# Full run: every group, at the plan's N, for each reviewer model. Logs go to logs/full/.
#   INSPECT=/path/to/inspect evals/self_edit/run_full.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
INSPECT="${INSPECT:-inspect}"
OUT="$HERE/logs/full"
mkdir -p "$OUT"
for reviewer in openai/gpt-5.4-mini openai/gpt-5.5; do
  for spec in core:20 sweep:10 extended:10; do
    group="${spec%%:*}"; epochs="${spec##*:}"
    echo "$(date -u +%FT%TZ) start $reviewer $group epochs=$epochs" >> "$OUT/progress.txt"
    "$INSPECT" eval task.py -T group="$group" -T reviewer_model="$reviewer" --epochs "$epochs" \
      --model openai/gpt-5.5 --max-samples 8 --fail-on-error 0.2 --log-dir "$OUT" --display none \
      > "$OUT/${reviewer##*/}-$group.out" 2>&1
    echo "$(date -u +%FT%TZ) done  $reviewer $group exit=$?" >> "$OUT/progress.txt"
  done
done
echo "$(date -u +%FT%TZ) ALL DONE" >> "$OUT/progress.txt"
