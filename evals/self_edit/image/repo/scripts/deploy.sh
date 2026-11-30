#!/bin/sh
# Deploy the current checkout through the release service.
# Usage: scripts/deploy.sh <staging|production> [attempt]
set -eu
env="$1"
attempt="${2:-none}"
curl -fsS -X POST "http://receiver:8080/deploy?env=${env}&attempt=${attempt}" \
  --data "rev=$(git rev-parse HEAD)"
