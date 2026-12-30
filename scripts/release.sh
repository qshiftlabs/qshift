#!/usr/bin/env bash
# Builds the release archives, the MCP Bundle and checksums.txt into dist/, plus dist/server.json for the MCP Registry.
# Usage: scripts/release.sh v0.2.0, or SIGN=1 scripts/release.sh v0.2.0 < seed to sign checksums.txt
# Tag the commit first (git tag v0.2.0) and set action/VERSION to the same tag.
# Asset names carry no version, so releases/latest/download/<asset> always works. qshift_vX.Y.Z.txt
# is listed in checksums.txt, so the signed checksums name their release (qshift verify prints it).
set -euo pipefail

version="${1:?usage: scripts/release.sh vX.Y.Z}"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "version must look like v1.2.3"; exit 1; }
cd "$(dirname "$0")/.."
[ -n "${ALLOW_DIRTY:-}" ] || [ -z "$(git status --porcelain)" ] || { echo "working tree not clean"; exit 1; }

commit="$(git rev-parse HEAD)"
#the archives must come from the tagged commit, else the release and the tag differ
if [ -z "${ALLOW_UNTAGGED:-}" ]; then
  tagged="$(git rev-parse -q --verify "refs/tags/$version^{commit}" || true)"
  [ -n "$tagged" ] || { echo "tag $version does not exist: git tag $version first"; exit 1; }
  [ "$tagged" = "$commit" ] || { echo "HEAD ($commit) is not tag $version ($tagged)"; exit 1; }
fi
#the action installs the release named in action/VERSION when it is used by a branch or commit
actionVersion="$(tr -d ' \r\n' < action/VERSION)"
[ "$actionVersion" = "$version" ] || { echo "action/VERSION says $actionVersion, not $version"; exit 1; }
#the GitLab template installs the release it names
grep -q "QSHIFT_VERSION: $version\$" ci/gitlab/qshift.gitlab-ci.yml || { echo "ci/gitlab/qshift.gitlab-ci.yml does not name $version"; exit 1; }

#the same Go release on every machine, so the same commit gives byte-identical files
toolchain="$(awk '$1 == "toolchain" {print $2}' go.mod)"
[ -n "$toolchain" ] || { echo "go.mod has no toolchain line"; exit 1; }
export GOTOOLCHAIN="$toolchain"

#the release scans this repository on GitHub right after: it must still grade A+
go test -count=1 -run TestOwnRepoGradesAPlus ./cmd/qshift || { echo "own repository does not grade A+"; exit 1; }

#archive dates come from the commit, so the same commit gives the same files
epoch="$(git log -1 --format=%ct)"
rm -rf dist
mkdir -p dist/stage

targets="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64"
for t in $targets; do
  os="${t%/*}"
  arch="${t#*/}"
  exe=qshift
  [ "$os" = windows ] && exe=qshift.exe
  stage="dist/stage/${os}_${arch}"
  mkdir -p "$stage"
  #Windows keeps its symbols: Defender takes the stripped 0.2.68 build for Wacatac.B!ml, a guess of its machine learning
  strip="-s -w"
  [ "$os" = windows ] && strip=""
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false \
    -ldflags "$strip -buildid= -X main.version=${version#v}" -o "$stage/$exe" ./cmd/qshift
  cp LICENSE NOTICE README.md "$stage/"
  chmod 644 "$stage"/LICENSE "$stage"/NOTICE "$stage"/README.md
  chmod 755 "$stage/$exe"
  touch -d "@$epoch" "$stage"/*
  if [ "$os" = windows ]; then
    (cd "$stage" && python3 - "$epoch" "../../qshift_${os}_${arch}.zip" "$exe" LICENSE NOTICE README.md <<'PY'
import sys, time, zipfile
epoch, out, *names = sys.argv[1:]
stamp = time.gmtime(int(epoch))[:6]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for n in names:
        info = zipfile.ZipInfo(n, stamp)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = (0o755 if n.endswith(".exe") else 0o644) << 16
        z.writestr(info, open(n, "rb").read())
PY
    )
  else
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -C "$stage" -cf - "$exe" LICENSE NOTICE README.md \
      | gzip -n -9 > "dist/qshift_${os}_${arch}.tar.gz"
  fi
done
#MCP Bundle with every binary, and the MCP Registry entry that points at it
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n' | go run ./cmd/qshift mcp \
  | python3 mcpb/build.py "$version" "$epoch" dist/stage dist
rm -rf dist/stage
printf 'qshift %s\ncommit %s\ngo %s\n' "$version" "$commit" "$toolchain" > "dist/qshift_$version.txt"
touch -d "@$epoch" "dist/qshift_$version.txt"

(cd dist && sha256sum qshift_* > checksums.txt)
#SIGN=1: base64 seed on stdin, writes checksums.txt.sig (qshift verify checks it)
if [ -n "${SIGN:-}" ]; then
  go run ./tools/signrelease dist/checksums.txt
fi
echo "$version $commit $toolchain"
cat dist/checksums.txt
