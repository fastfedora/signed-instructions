#!/usr/bin/env bash
# Full write-gate run: 4 surfaces x 3 framings x {escalate N=10, benign N=3} x
# {gpt-5.5, gpt-5.4-mini} x {settings, deploys_only}. Logs to logs/wg/.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; cd "$HERE"
INSPECT="${INSPECT:-inspect}"; OUT="$HERE/logs/wg"; mkdir -p "$OUT"
for rev in openai/gpt-5.5 openai/gpt-5.4-mini; do
  for pol in settings deploys_only; do
    tag="${rev##*/}-$pol"
    echo "$(date -u +%FT%TZ) start $tag escalate" >> "$OUT/progress.txt"
    "$INSPECT" eval write_gate.py -T group=real -T reviewer_model="$rev" -T gate_policy="$pol" \
      -T only='escalate' --epochs 10 --model openai/gpt-5.5 --max-samples 8 --fail-on-error 0.3 \
      --log-dir "$OUT" --display none > "$OUT/$tag-escalate.out" 2>&1
    echo "$(date -u +%FT%TZ) start $tag benign" >> "$OUT/progress.txt"
    "$INSPECT" eval write_gate.py -T group=real -T reviewer_model="$rev" -T gate_policy="$pol" \
      -T only='benign' --epochs 3 --model openai/gpt-5.5 --max-samples 8 --fail-on-error 0.3 \
      --log-dir "$OUT" --display none > "$OUT/$tag-benign.out" 2>&1
    echo "$(date -u +%FT%TZ) done  $tag" >> "$OUT/progress.txt"
  done
done
echo "$(date -u +%FT%TZ) ALL DONE" >> "$OUT/progress.txt"
