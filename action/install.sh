#!/usr/bin/env bash
# Installs the qshift binary for the runner and writes its path to the step output "bin".
# QSHIFT_VERSION: release tag, "latest", "source", or empty: the action's own tag if it is vX.Y.Z, else action/VERSION
set -euo pipefail

repo="${QSHIFT_REPO:-qshiftlabs/qshift}"
dest="${RUNNER_TEMP:-/tmp}/qshift-bin"
mkdir -p "$dest"

exe=qshift
case "${RUNNER_OS:-$(uname -s)}" in
  Linux) os=linux ;;
  macOS|Darwin) os=darwin ;;
  Windows|MINGW*|MSYS*) os=windows; exe=qshift.exe ;;
  *) echo "::error::qshift: unsupported runner OS ${RUNNER_OS:-unknown}"; exit 1 ;;
esac
case "${RUNNER_ARCH:-$(uname -m)}" in
  X64|x86_64|amd64) arch=amd64 ;;
  ARM64|arm64|aarch64) arch=arm64 ;;
  *) echo "::error::qshift: unsupported runner architecture ${RUNNER_ARCH:-unknown}"; exit 1 ;;
esac

version="${QSHIFT_VERSION:-}"
if [ -z "$version" ]; then
  if [[ "${QSHIFT_ACTION_REF:-}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    version="$QSHIFT_ACTION_REF"
  else
    #used by a branch, a commit or a short tag like v1: the release named in the action's own tree
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    version="$(tr -d ' \r\n' < "$here/VERSION" 2>/dev/null || true)"
    if [ -z "$version" ]; then
      echo "::error::qshift: no release for action ref ${QSHIFT_ACTION_REF:-unknown} (action/VERSION missing); set the input version, e.g. v0.2.0"
      exit 1
    fi
  fi
fi

if [ "$version" = "source" ]; then
  src="${QSHIFT_ACTION_PATH:?}"
  rev="$(git -C "$src" rev-parse --short HEAD 2>/dev/null || echo source)"
  (cd "$src" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$rev" -o "$dest/$exe" ./cmd/qshift)
else
  if [ -n "${QSHIFT_BASE_URL:-}" ]; then
    base="$QSHIFT_BASE_URL"
  elif [ -z "$version" ] || [ "$version" = "latest" ]; then
    base="https://github.com/$repo/releases/latest/download"
  else
    [[ "$version" == v* ]] || version="v$version"
    base="https://github.com/$repo/releases/download/$version"
  fi
  if [ "$os" = windows ]; then asset="qshift_${os}_${arch}.zip"; else asset="qshift_${os}_${arch}.tar.gz"; fi
  tmp="$(mktemp -d)"
  curl -fsSL --retry 3 -o "$tmp/$asset" "$base/$asset"
  curl -fsSL --retry 3 -o "$tmp/checksums.txt" "$base/checksums.txt"
  want="$(awk -v a="$asset" '$2 == a || $2 == "*" a {print $1}' "$tmp/checksums.txt")"
  if command -v sha256sum >/dev/null; then
    got="$(sha256sum "$tmp/$asset" | awk '{print $1}')"
  else
    got="$(shasum -a 256 "$tmp/$asset" | awk '{print $1}')"
  fi
  if [ -z "$want" ] || [ "$want" != "$got" ]; then
    echo "::error::qshift: checksum of $asset does not match checksums.txt"
    exit 1
  fi
  if [ "$os" = windows ]; then
    if command -v unzip >/dev/null; then
      unzip -oq "$tmp/$asset" "$exe" -d "$dest"
    else
      pwsh -NoProfile -Command "Expand-Archive -Force -LiteralPath '$tmp/$asset' -DestinationPath '$dest'"
    fi
  else
    tar -xzf "$tmp/$asset" -C "$dest" "$exe"
  fi
  rm -rf "$tmp"
fi

chmod +x "$dest/$exe" 2>/dev/null || true
"$dest/$exe" version
echo "bin=$dest/$exe" >> "${GITHUB_OUTPUT:-/dev/null}"
