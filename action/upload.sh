#!/usr/bin/env bash
# Sends the JSON result to the qshift website with the workspace upload key.
set -euo pipefail

#Outside GitHub set QSHIFT_REPO (owner/name) and QSHIFT_COMMIT, or run it where
#QSHIFT_DIR (default .) is a git checkout with an origin remote.
: "${QSHIFT_UPLOAD_KEY:?set QSHIFT_UPLOAD_KEY to the upload key (qsk_...)}"
: "${QSHIFT_UPLOAD_URL:?set QSHIFT_UPLOAD_URL, e.g. https://qshiftlabs.com/api/v1/scans}"
: "${QSHIFT_JSON:?set QSHIFT_JSON to the qshift scan --format json result}"
dir="${QSHIFT_DIR:-.}"

#owner/name from a remote URL: https://host/owner/name(.git), ssh://git@host[:port]/owner/name, git@host:owner/name
repo_from_url() {
  local u="${1%/}" path
  u="${u%.git}"
  case "$u" in
    *://*)
      path="${u#*://}"
      path="${path#*/}"
      ;;
    *@*:* | [!/]*:*)
      path="${u#*:}"
      ;;
    *) return 1 ;;
  esac
  path="${path#/}"
  case "$path" in
    */*) ;;
    *) return 1 ;;
  esac
  #keep the last two parts (GitLab subgroups and the like keep owner/name only)
  local name="${path##*/}" rest="${path%/*}"
  local owner="${rest##*/}"
  [ -n "$owner" ] && [ -n "$name" ] || return 1
  printf '%s/%s' "$owner" "$name"
}

repo="${QSHIFT_REPO:-${GITHUB_REPOSITORY:-}}"
if [ -z "$repo" ]; then
  origin="$(git -C "$dir" remote get-url origin 2>/dev/null || true)"
  if [ -n "$origin" ]; then
    repo="$(repo_from_url "$origin" || true)"
  fi
fi
if [ -z "$repo" ]; then
  echo "::error::qshift upload: no repository name. Set QSHIFT_REPO=owner/name (or GITHUB_REPOSITORY), or run it in a git checkout with an origin remote (QSHIFT_DIR)." >&2
  exit 1
fi
commit="${QSHIFT_COMMIT:-${GITHUB_SHA:-}}"
if [ -z "$commit" ]; then
  commit="$(git -C "$dir" rev-parse -q --verify HEAD 2>/dev/null || true)"
fi
branch="${QSHIFT_BRANCH:-${GITHUB_HEAD_REF:-${GITHUB_REF_NAME:-}}}"
if [ -z "$branch" ]; then
  branch="$(git -C "$dir" symbolic-ref --short -q HEAD 2>/dev/null || true)"
fi

#QSHIFT_UPLOAD_DRY_RUN=1 prints the names it would send and stops before the upload
if [ -n "${QSHIFT_UPLOAD_DRY_RUN:-}" ]; then
  printf 'repo=%s commit=%s branch=%s\n' "$repo" "$commit" "$branch"
  exit 0
fi

urlencode() {
  local LC_ALL=C s="$1" out="" c i
  for ((i = 0; i < ${#s}; i++)); do
    c="${s:i:1}"
    case "$c" in
      [A-Za-z0-9._~-]) out+="$c" ;;
      *) out+="$(printf '%%%02X' "'$c")" ;;
    esac
  done
  printf '%s' "$out"
}

#server text goes into the log on one line, with no workflow command in it
clean() {
  head -c 300 "$1" | tr -d '\000-\037\177' | tr -s ':'
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
#the key goes to curl in a file, not on its command line where other processes could read it
umask 077
printf 'Authorization: Bearer %s\n' "$(printf '%s' "$QSHIFT_UPLOAD_KEY" | tr -d '\r\n')" > "$work/auth"
resp="$work/resp"

sep='?'
case "$QSHIFT_UPLOAD_URL" in *\?*) sep='&' ;; esac
url="$QSHIFT_UPLOAD_URL${sep}repo=$(urlencode "$repo")&commit=$(urlencode "$commit")&branch=$(urlencode "$branch")"

status="$(curl -sS --retry 2 -o "$resp" -w '%{http_code}' -X POST \
  -H "@$work/auth" -H "Content-Type: application/json" \
  --data-binary "@$QSHIFT_JSON" "$url")" || status=000
site="${QSHIFT_UPLOAD_URL%%/api/*}"
if [ "$status" != "200" ] && [ "$status" != "201" ]; then
  echo "::error::qshift upload to $site failed (HTTP $status): $(clean "$resp")"
  exit 1
fi
echo "Uploaded to $site: $(clean "$resp")"
code="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("checkCode", ""))' "$resp" 2>/dev/null | tr -cd 'A-Za-z0-9-' || true)"
if [ -n "$code" ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  echo "Check code: **$code** (self-reported), check it at $site/verify" >> "$GITHUB_STEP_SUMMARY"
fi
