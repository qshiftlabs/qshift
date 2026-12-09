#!/usr/bin/env bash
# Pull request comment of the action. Scans the base commit of the pull request with the same settings,
# compares it with the scan of this run and keeps one comment on the pull request: written when the
# pull request adds quantum-vulnerable, weak or below-profile findings, rewritten on every push, and
# changed to a short all-clear when a later push no longer adds any. Never fails the job.
set -uo pipefail

bin="${QSHIFT_BIN:?}"
head_json="${QSHIFT_JSON:?}"
work="${RUNNER_TEMP:-/tmp}/qshift-pr"
base_dir="$work/base"
marker="<!-- qshift-pr-comment -->"
api="${GITHUB_API_URL:-https://api.github.com}/repos/${GITHUB_REPOSITORY:?}/issues/${PR_NUMBER:?}/comments"

warn() { echo "::warning::qshift: $*"; }
done_() {
  git -C "${GITHUB_WORKSPACE:-.}" worktree remove --force "$base_dir" >/dev/null 2>&1
  rm -rf "$work"
  exit 0
}

command -v jq >/dev/null || { warn "jq not found, no pull request comment"; exit 0; }
[ -n "${BASE_SHA:-}" ] || { warn "no base commit, no pull request comment"; exit 0; }
rm -rf "$work"
mkdir -p "$work"

ws="${GITHUB_WORKSPACE:-.}"
if ! git -C "$ws" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null; then
  git -C "$ws" fetch --quiet --no-tags --depth=1 origin "$BASE_SHA" 2>/dev/null || { warn "could not fetch the base commit $BASE_SHA, no pull request comment"; done_; }
fi
git -C "$ws" worktree add --quiet --detach "$base_dir" "$BASE_SHA" 2>/dev/null || { warn "could not check out the base commit, no pull request comment"; done_; }

#the base gets the same flags as the scan of this run; the config file comes from the base commit
path="${INPUT_PATH:-.}"
flags=()
[ -n "${INPUT_PROFILE:-}" ] && flags+=(--profile "$INPUT_PROFILE")
if [ -n "${INPUT_CONFIG:-}" ]; then
  #a config file the pull request adds is not on the base: scan the base without one
  if [ -f "$base_dir/$INPUT_CONFIG" ]; then flags+=(--config "$base_dir/$INPUT_CONFIG"); else flags+=(--no-config); fi
fi
case "${INPUT_SNIPPETS:-}" in
  false) flags+=(--no-snippets) ;;
  true) flags+=(--no-snippets=false) ;;
esac
read -r -a extra <<< "${INPUT_ARGS:-}"
"$bin" scan "$base_dir/$path" --format json ${flags[@]+"${flags[@]}"} ${extra[@]+"${extra[@]}"} > "$work/base.json" 2>"$work/base.err"
if [ ! -s "$work/base.json" ]; then
  warn "scan of the base commit failed: $(tail -1 "$work/base.err"), no pull request comment"
  done_
fi

prefix="${path#./}"
prefix="${prefix%/}"
[ "$prefix" = "." ] && prefix=""
[ -n "$prefix" ] && prefix="$prefix/"
"$bin" diff "$work/base.json" "$head_json" --format markdown --link-base "${LINK_BASE:-}$prefix" > "$work/comment.md" || { warn "could not compare with the base commit"; done_; }
"$bin" diff "$work/base.json" "$head_json" --format json > "$work/diff.json" || done_
added="$(jq '[.added[] | select(.level == "critical" or .level == "high" or .level == "medium")] | length' "$work/diff.json")"

auth=(-H "Authorization: Bearer ${GH_TOKEN:?}" -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28")
existing=""
for page in 1 2 3 4 5; do
  list="$(curl -fsS "${auth[@]}" "$api?per_page=100&page=$page")" || { warn "could not read the pull request comments"; done_; }
  existing="$(echo "$list" | jq -r --arg m "$marker" '[.[] | select(.body | startswith($m))][0].id // empty')"
  [ -n "$existing" ] && break
  [ "$(echo "$list" | jq length)" -lt 100 ] && break
done

if [ "$added" -eq 0 ] && [ -z "$existing" ]; then
  echo "qshift: the pull request adds no finding, no comment"
  done_
fi
body="$(jq -Rs '{body: .}' "$work/comment.md")"
if [ -n "$existing" ]; then
  code="$(curl -sS -o "$work/resp.json" -w '%{http_code}' -X PATCH "${auth[@]}" "${api%/issues/*}/issues/comments/$existing" -d "$body")"
else
  code="$(curl -sS -o "$work/resp.json" -w '%{http_code}' -X POST "${auth[@]}" "$api" -d "$body")"
fi
case "$code" in
  200|201) echo "qshift: pull request comment $( [ -n "$existing" ] && echo updated || echo written ) ($added new)" ;;
  403|404) warn "no permission to comment on the pull request (the job needs permissions pull-requests: write; pull requests from forks get a read-only token)" ;;
  *) warn "pull request comment failed with HTTP $code: $(jq -r '.message // empty' "$work/resp.json" 2>/dev/null)" ;;
esac
done_
