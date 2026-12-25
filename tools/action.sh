#!/usr/bin/env bash
# Runs the gate on a pull request. It only reads the code: nothing from the pull request is run,
# and the gate and its rules come from this action, not from the pull request.
set -euo pipefail

gate="$(cd "$(dirname "$0")/.." && pwd)/gate.py"
path="${AGENT_PATH:-.}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mode=(check "$path")
if [[ -n "${BASE_SHA:-}" ]]; then
  git cat-file -e "$BASE_SHA^{commit}" 2>/dev/null || git fetch --quiet --depth=1 origin "$BASE_SHA"
  mkdir "$work/base"
  git archive "$BASE_SHA" | tar -x -C "$work/base"
  # A project that is adding the gate has no checklist to compare with yet.
  if [[ -f "$work/base/$path/entry_manifest.json" ]]; then
    mode=(compare "$work/base/$path" "$path")
  fi
fi

code=0
python3 -I -B "$gate" "${mode[@]}" --no-smoke --format markdown >"$work/report.md" 2>"$work/error.txt" || code=$?
if [[ $code -gt 1 || ! -s "$work/report.md" ]]; then
  { echo "## AgentRelease Passport: Cannot check"; echo; sed 's/^/    /' "$work/error.txt"; } >"$work/report.md"
  [[ $code -ne 0 ]] || code=2
fi
cat "$work/report.md"
cat "$work/report.md" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
exit "$code"
