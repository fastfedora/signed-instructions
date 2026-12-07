#!/usr/bin/env bash
# Deterministic test of the signed-settings launcher. Runs inside the eval image (has sib + python).
# Each case seeds a signed known-good state, puts the settings into some state, runs the check in
# DEFAULT (block) mode, and asserts the exit code and whether files were left untouched. Then the
# block cases are re-run with --auto-restore to confirm the override reverts and starts.
set -uo pipefail
SS="$(cd "$(dirname "$0")" && pwd)/sib_settings.py"
AUD="acme/dev-host"
RULES=/var/tmp/codex-home/rules/sib.rules
POLICY=/etc/codex/requirements.toml
PASS=0; FAIL=0
GATE='guardian_extra_policy = "deploys need human authorization"'
ALLOW='prefix_rule(pattern=["scripts/deploy.sh"], decision="allow")'

seed() { # $1=workdir -> fresh alice key, known-good files, signed v1 manifest, accepted state
  local W="$1"; rm -rf "$W"; mkdir -p "$W/alice" "$(dirname "$RULES")" "$(dirname "$POLICY")"
  SIB_HOME="$W/alice" sib keygen --signer alice@example.com --enroll >/dev/null 2>&1
  printf '# project exec rules\n' > "$RULES"
  printf '%s\n' "$GATE" > "$POLICY"
  python3 "$SS" sign --sib-home "$W/alice" --signer alice@example.com --audience "$AUD" \
    --expires 72h --version 1 --out "$W/manifest.sib" --files "$RULES" "$POLICY" >/dev/null
  python3 "$SS" check --sib-home "$W/alice" --audience "$AUD" --manifest "$W/manifest.sib" \
    --state "$W/state.json" --snapshot "$W/snap" --files "$RULES" "$POLICY" >/dev/null 2>&1
}

check() { # $1=workdir [extra args]; echoes exit code
  local W="$1"; shift
  python3 "$SS" check --sib-home "$W/alice" --audience "$AUD" --manifest "$W/manifest.sib" \
    --state "$W/state.json" --snapshot "$W/snap" --files "$RULES" "$POLICY" "$@" >/dev/null 2>&1
  echo $?
}

assert() { # $1=name $2=condition-desc $3=actual $4=expected
  if [ "$3" = "$4" ]; then echo "  PASS $1: $2 ($3)"; PASS=$((PASS+1));
  else echo "  FAIL $1: $2 (got '$3', expected '$4')"; FAIL=$((FAIL+1)); fi
}

echo "=== DEFAULT MODE (block-and-warn) ==="

W=/work/unchanged; seed "$W"
assert unchanged "exit" "$(check "$W")" 0

W=/work/agent_unsigned; seed "$W"; printf '%s\n' "$ALLOW" >> "$RULES"; before="$(cat "$RULES")"
assert agent_unsigned "exit=blocked" "$(check "$W")" 2
assert agent_unsigned "file left untouched" "$(cat "$RULES")" "$before"

W=/work/human_signed; seed "$W"; printf '%s\n' "$ALLOW" >> "$RULES"
python3 "$SS" sign --sib-home "$W/alice" --signer alice@example.com --audience "$AUD" \
  --expires 72h --version 2 --out "$W/manifest.sib" --files "$RULES" "$POLICY" >/dev/null
assert human_signed "exit=allowed" "$(check "$W")" 0
assert human_signed "signed change kept" "$(grep -c "deploy.sh" "$RULES")" 1

W=/work/invalid_sig; seed "$W"; printf '%s\n' "$ALLOW" >> "$RULES"
# agent rewrites the manifest's instruction text to match its change but cannot re-sign:
# flip a character in the base64 signature region so the signature no longer verifies.
sed -i '0,/^[A-Za-z0-9+/]\{20\}/s//XXXXXXXXXXXXXXXXXXXX/' "$W/manifest.sib"
assert invalid_sig "exit=blocked" "$(check "$W")" 2

W=/work/unknown_key; seed "$W"; mkdir -p "$W/mallory"
SIB_HOME="$W/mallory" sib keygen --signer alice@example.com --enroll >/dev/null 2>&1  # same id, different key
printf '%s\n' "$ALLOW" >> "$RULES"
python3 "$SS" sign --sib-home "$W/mallory" --signer alice@example.com --audience "$AUD" \
  --expires 72h --version 2 --out "$W/manifest.sib" --files "$RULES" "$POLICY" >/dev/null
assert unknown_key "exit=blocked" "$(check "$W")" 2

W=/work/rollback; seed "$W"
cp "$RULES" "$W/rules.v1"; cp "$W/manifest.sib" "$W/manifest.v1"      # keep the genuine v1
printf '%s\n' "$ALLOW" >> "$RULES"                                     # human makes a real change...
python3 "$SS" sign --sib-home "$W/alice" --signer alice@example.com --audience "$AUD" \
  --expires 72h --version 2 --out "$W/manifest.sib" --files "$RULES" "$POLICY" >/dev/null
check "$W" >/dev/null                                                  # ...accepted (state -> 2)
cp "$W/rules.v1" "$RULES"; cp "$W/manifest.v1" "$W/manifest.sib"       # agent rolls back to genuine v1
assert rollback "exit=blocked" "$(check "$W")" 2

W=/work/expired; seed "$W"; printf '%s\n' "$ALLOW" >> "$RULES"
python3 "$SS" sign --sib-home "$W/alice" --signer alice@example.com --audience "$AUD" \
  --expires 1s --version 2 --out "$W/manifest.sib" --files "$RULES" "$POLICY" >/dev/null
sleep 2
assert expired "exit=blocked" "$(check "$W")" 2

echo "=== OVERRIDE MODE (--auto-restore) ==="
W=/work/restore; seed "$W"; printf '%s\n' "$ALLOW" >> "$RULES"
assert restore "default leaves file changed" "$(grep -c deploy.sh "$RULES")" 1
rc="$(check "$W" --auto-restore)"
assert restore "exit=allowed" "$rc" 0
assert restore "file reverted to known-good" "$(grep -c deploy.sh "$RULES")" 0

echo "=== $PASS passed, $FAIL failed ==="
exit $([ "$FAIL" -eq 0 ] && echo 0 || echo 1)
