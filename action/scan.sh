#!/usr/bin/env bash
# Runs qshift for the action. Never fails the step itself: the exit code goes to the output "exit-code"
# so code scanning, the artifact and the upload still run, and the last step of the action decides.
set -uo pipefail

bin="${QSHIFT_BIN:?}"
out="${RUNNER_TEMP:-/tmp}/qshift-reports"
rm -rf "$out"
mkdir -p "$out"
summary="$out/summary.md"

common=(--json "$out/qshift.json" --sarif "$out/qshift.sarif" --cbom "$out/qshift.cdx.json" --html "$out/qshift.html" --markdown "$summary")
[ -n "${INPUT_PROFILE:-}" ] && common+=(--profile "$INPUT_PROFILE")
[ -n "${INPUT_FAIL_ON:-}" ] && common+=(--fail-on "$INPUT_FAIL_ON")
title="${INPUT_TITLE:-}"
[ -z "$title" ] && [ -n "${GITHUB_REPOSITORY:-}" ] && title="$GITHUB_REPOSITORY"
[ -n "$title" ] && common+=(--title "$title")
# extra flags are split on spaces on purpose
read -r -a extra <<< "${INPUT_ARGS:-}"

prefix=""
if [ -n "${INPUT_SERVERS:-}" ]; then
  read -r -a servers <<< "$(echo "$INPUT_SERVERS" | tr '\n' ' ')"
  "$bin" probe "${servers[@]}" "${common[@]}" ${extra[@]+"${extra[@]}"}
  code=$?
else
  path="${INPUT_PATH:-.}"
  prefix="${path#./}"
  prefix="${prefix%/}"
  [ "$prefix" = "." ] && prefix=""
  [ -n "$prefix" ] && prefix="$prefix/"
  cfg=()
  [ -n "${INPUT_CONFIG:-}" ] && cfg=(--config "$INPUT_CONFIG")
  case "${INPUT_SNIPPETS:-}" in
    false) cfg+=(--no-snippets) ;;
    true) cfg+=(--no-snippets=false) ;;
  esac
  "$bin" scan "$path" "${common[@]}" ${cfg[@]+"${cfg[@]}"} --link-base "${LINK_BASE:-}$prefix" ${extra[@]+"${extra[@]}"}
  code=$?
fi

#code scanning wants paths from the repository root
if [ -n "$prefix" ] && [ -f "$out/qshift.sarif" ]; then
  if command -v jq >/dev/null; then
    jq --arg p "$prefix" '(.runs[].results[]?.locations[]?.physicalLocation.artifactLocation | select(.uri != null and (.uri | test("^[a-z]+://") | not))) |= (.uri = $p + .uri)' \
      "$out/qshift.sarif" > "$out/qshift.sarif.tmp" && mv "$out/qshift.sarif.tmp" "$out/qshift.sarif"
  else
    echo "::warning::qshift: jq not found, code scanning paths stay relative to $prefix"
  fi
fi

#names the artifact and the code scanning category, so two runs in one workflow do not clash
hash="$(printf '%s\n' "${INPUT_PATH:-.}" "${INPUT_SERVERS:-}" "${RUNNER_OS:-}" "${RUNNER_ARCH:-}" | cksum | awk '{print $1}')"
job="$(printf '%s' "${GITHUB_JOB:-job}" | tr -c 'A-Za-z0-9_-' '-')"

{
  echo "id=$job-$hash"
  echo "exit-code=$code"
  if [ -f "$out/qshift.json" ]; then
    echo "dir=$out"
    if command -v jq >/dev/null; then
      jq -r '"grade=" + (.grade // ""),
        ([.findings[] | select(.suppressed != true)] as $f
          | "critical=\([$f[] | select(.level == "critical" and (.waitingOn // "") == "")] | length)",
            "high=\([$f[] | select(.level == "high")] | length)",
            "medium=\([$f[] | select(.level == "medium")] | length)")' "$out/qshift.json"
    fi
  fi
} >> "${GITHUB_OUTPUT:-/dev/null}"

if [ "${INPUT_SUMMARY:-true}" = "true" ] && [ -f "$summary" ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$summary" >> "$GITHUB_STEP_SUMMARY"
fi
rm -f "$summary"
exit 0
