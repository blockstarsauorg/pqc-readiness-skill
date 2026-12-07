#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The pqc-readiness-skill Authors
# Build dist/pqc-readiness.skill (a zip of the skill folder) for upload to claude.ai
# (Settings > Capabilities > Skills) or for sharing as a single file.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/dist/pqc-readiness.skill"
command -v zip >/dev/null 2>&1 || { echo "error: zip is required" >&2; exit 1; }
mkdir -p "$ROOT/dist"
rm -f "$OUT"
cd "$ROOT/skills"
zip -q -r "$OUT" pqc-readiness -x '*/__pycache__/*' -x '*.pyc' -x '*/.DS_Store'
echo "Built $OUT ($(wc -c < "$OUT" | tr -d ' ') bytes)"
