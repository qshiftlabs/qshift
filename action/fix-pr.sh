#!/usr/bin/env bash
# Rewrites weak TLS lines in the server configs of the repository (qshift fix) and opens or updates
# one pull request with them on its own branch. Needs contents: write and pull-requests: write.
set -euo pipefail

: "${QSHIFT_BIN:?}"
dir="${INPUT_PATH:-.}"
branch="${INPUT_FIX_BRANCH:-qshift/fix-tls-configs}"
out="${RUNNER_TEMP:-/tmp}/qshift-fix.json"

args=(fix "$dir" --write --format json)
if [ -n "${INPUT_CONFIG:-}" ]; then
  args+=(--config "$INPUT_CONFIG")
fi
if [ "${INPUT_FIX_OPENSSL35:-false}" = "true" ]; then
  args+=(--openssl35)
fi
base="${GITHUB_REF_NAME:-}"
if [ -z "$base" ]; then
  echo "::warning::qshift fix: no branch to open the pull request against"
  exit 0
fi

#the branch is replaced on every run, so it must be one this action made: never the branch the run is on,
#never the default branch, and an existing one only when its newest commit came from this action
default=$(git remote show origin 2>/dev/null | sed -n 's/.*HEAD branch: //p')
if [ "$branch" = "$base" ] || [ "$branch" = "$default" ] || [ "$branch" = "main" ] || [ "$branch" = "master" ]; then
  echo "::warning::qshift fix: fix-branch is $branch, a branch people work on; this action replaces its branch on every run, so it stopped. Use a branch of its own, like qshift/fix-tls-configs."
  exit 0
fi
if git ls-remote --exit-code --heads origin "$branch" >/dev/null 2>&1; then
  git fetch -q --depth=1 origin "refs/heads/$branch" 2>/dev/null || true
  tip=$(git log -1 --format='%ae %s' FETCH_HEAD 2>/dev/null || true)
  case "$tip" in
    "41898282+github-actions[bot]@users.noreply.github.com Turn off old TLS"*) ;;
    *)
      echo "::warning::qshift fix: the branch $branch already exists and its newest commit was not made by this action; it was left alone. Delete it, or set fix-branch to another name."
      exit 0
      ;;
  esac
fi

"$QSHIFT_BIN" "${args[@]}" >"$out"

n=$(jq '.changes | length' "$out")
if [ "$n" = "0" ]; then
  echo "qshift fix: nothing to change automatically"
  exit 0
fi


#the changed files only, relative to the repository root
mapfile -t files < <(jq -r '.changes[].path' "$out" | sort -u | while read -r p; do
  if [ "$dir" = "." ]; then echo "$p"; else echo "${dir%/}/$p"; fi
done)

#later steps of the job see the checkout as it was
start=$(git rev-parse --abbrev-ref HEAD)
if [ "$start" = "HEAD" ]; then start=$(git rev-parse HEAD); fi
trap 'git checkout -q "$start"' EXIT

git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git checkout -q -B "$branch"
git add -- "${files[@]}"
git commit -q -m "Turn off old TLS and offer post-quantum key exchange in server configs" -m "Changed by qshift fix: $n lines in ${#files[@]} files. Each change was kept only after a rescan of the file showed its finding gone and nothing new."
#the branch belongs to this action; every run replaces it with the current fixes
git push -q --force origin "HEAD:refs/heads/$branch"

body="${RUNNER_TEMP:-/tmp}/qshift-fix-body.md"
{
  echo "qshift found weak TLS settings in server configs and changed these lines:"
  echo
  echo "| File | Line | Finding | Before | After |"
  echo "|---|---|---|---|---|"
  jq -r --arg d "$dir" '.changes[] | "| \(if $d == "." then .path else ($d | rtrimstr("/")) + "/" + .path end) | \(.line) | \(.ruleId) | `\(.before | sub("^\\s+"; "") | gsub("\\|"; "\\|"))` | `\(.after | sub("^\\s+"; "") | gsub("\\|"; "\\|"))` |"' "$out"
  echo
  echo "Each change was kept only after a fresh scan of the file showed the finding gone and nothing new."
  if [ "$(jq '.manual | length' "$out")" != "0" ]; then
    echo
    echo "Not changed, please fix by hand (\`qshift explain RULE-ID\` says how):"
    echo
    jq -r '.manual[] | "- \(.path):\(.line) \(.ruleId): \(.reason)"' "$out"
  fi
  echo
  echo "### Before merging"
  echo
  jq -r '.checklist[] | "- [ ] \(.)"' "$out"
} >"$body"

export GH_TOKEN="${INPUT_TOKEN:?}"
title="Turn off old TLS and offer post-quantum key exchange in server configs"
url=$(gh pr list --head "$branch" --state open --json url --jq '.[0].url' 2>/dev/null || true)
if [ -n "$url" ]; then
  gh pr edit "$url" --body-file "$body" >/dev/null
  echo "qshift fix: updated $url"
elif url=$(gh pr create --base "$base" --head "$branch" --title "$title" --body-file "$body" 2>&1); then
  echo "qshift fix: opened $url"
else
  echo "::warning::qshift fix: the branch $branch is pushed, but the pull request could not be opened ($url). Allow it under Settings, Actions, General: Allow GitHub Actions to create and approve pull requests."
  exit 0
fi
echo "url=$url" >>"${GITHUB_OUTPUT:-/dev/null}"
