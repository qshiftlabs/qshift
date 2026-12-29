#!/usr/bin/env bash
# Writes the Homebrew formula, the Scoop manifest and the winget manifests of a release from its checksums.txt.
# Usage: packaging/render.sh v0.2.68 path/to/checksums.txt out-folder
set -euo pipefail
tag=$1 sums=$2 out=$3
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "bad tag: $tag" >&2; exit 1; }
ver=${tag#v}
base=https://github.com/qshiftlabs/qshift/releases/download/$tag
sum() {
  local s
  s=$(tr -d '\r' < "$sums" | awk -v f="$1" '$2 == f { print $1 }')
  [[ "$s" =~ ^[0-9a-f]{64}$ ]] || { echo "no checksum for $1" >&2; exit 1; }
  echo "$s"
}
darwin_amd64=$(sum qshift_darwin_amd64.tar.gz) darwin_arm64=$(sum qshift_darwin_arm64.tar.gz)
linux_amd64=$(sum qshift_linux_amd64.tar.gz) linux_arm64=$(sum qshift_linux_arm64.tar.gz)
windows_amd64=$(sum qshift_windows_amd64.zip) windows_arm64=$(sum qshift_windows_arm64.zip)
grep -q "qshift_$tag.txt" "$sums" || { echo "$sums is not the checksums.txt of $tag" >&2; exit 1; }
desc="Find quantum-vulnerable and weak cryptography in code, keys and servers"
mkdir -p "$out/homebrew/Formula" "$out/scoop/bucket" "$out/winget"

cat > "$out/homebrew/Formula/qshift.rb" <<EOF
class Qshift < Formula
  desc "$desc"
  homepage "https://qshiftlabs.com"
  version "$ver"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "$base/qshift_darwin_arm64.tar.gz"
      sha256 "$darwin_arm64"
    end
    on_intel do
      url "$base/qshift_darwin_amd64.tar.gz"
      sha256 "$darwin_amd64"
    end
  end

  on_linux do
    on_arm do
      url "$base/qshift_linux_arm64.tar.gz"
      sha256 "$linux_arm64"
    end
    on_intel do
      url "$base/qshift_linux_amd64.tar.gz"
      sha256 "$linux_amd64"
    end
  end

  def install
    bin.install "qshift"
  end

  test do
    (testpath/"a.py").write "import hashlib\nh = hashlib.md5(b'x')\n"
    assert_match "py-hashlib-md5", shell_output("#{bin}/qshift scan #{testpath} --format json")
  end
end
EOF

cat > "$out/scoop/bucket/qshift.json" <<EOF
{
    "version": "$ver",
    "description": "$desc",
    "homepage": "https://qshiftlabs.com",
    "license": "Apache-2.0",
    "architecture": {
        "64bit": {
            "url": "$base/qshift_windows_amd64.zip",
            "hash": "$windows_amd64"
        },
        "arm64": {
            "url": "$base/qshift_windows_arm64.zip",
            "hash": "$windows_arm64"
        }
    },
    "bin": "qshift.exe",
    "checkver": {
        "github": "https://github.com/qshiftlabs/qshift"
    },
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/qshiftlabs/qshift/releases/download/v\$version/qshift_windows_amd64.zip"
            },
            "arm64": {
                "url": "https://github.com/qshiftlabs/qshift/releases/download/v\$version/qshift_windows_arm64.zip"
            }
        },
        "hash": {
            "url": "\$baseurl/checksums.txt"
        }
    }
}
EOF

id=QShiftLabs.qshift schema=1.10.0
head() { printf '# yaml-language-server: $schema=https://aka.ms/winget-manifest.%s.%s.schema.json\n\nPackageIdentifier: %s\nPackageVersion: %s\n' "$1" "$schema" "$id" "$ver"; }
{ head version; printf 'DefaultLocale: en-US\nManifestType: version\nManifestVersion: %s\n' "$schema"; } > "$out/winget/$id.yaml"
{ head defaultLocale; cat <<EOF
PackageLocale: en-US
Publisher: QShift Labs
PublisherUrl: https://qshiftlabs.com
PackageName: qshift
PackageUrl: https://github.com/qshiftlabs/qshift
License: Apache-2.0
LicenseUrl: https://github.com/qshiftlabs/qshift/blob/$tag/LICENSE
ShortDescription: $desc
Tags:
- cbom
- cryptography
- post-quantum
- pqc
- scanner
- security
ReleaseNotesUrl: https://github.com/qshiftlabs/qshift/releases/tag/$tag
ManifestType: defaultLocale
ManifestVersion: $schema
EOF
} > "$out/winget/$id.locale.en-US.yaml"
{ head installer; cat <<EOF
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
- RelativeFilePath: qshift.exe
  PortableCommandAlias: qshift
Commands:
- qshift
Installers:
- Architecture: x64
  InstallerUrl: $base/qshift_windows_amd64.zip
  InstallerSha256: ${windows_amd64^^}
- Architecture: arm64
  InstallerUrl: $base/qshift_windows_arm64.zip
  InstallerSha256: ${windows_arm64^^}
ManifestType: installer
ManifestVersion: $schema
EOF
} > "$out/winget/$id.installer.yaml"
echo "wrote $out for $tag"
