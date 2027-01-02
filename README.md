# qshift

[![PQC readiness](https://qshiftlabs.com/badge/hello-fr2t2/qshiftlabs/qshift.svg)](https://qshiftlabs.com/v/hello-fr2t2/qshiftlabs/qshift) [![Post-quantum key exchange of qshiftlabs.com](https://qshiftlabs.com/badge/qshiftlabs.com.svg)](https://qshiftlabs.com/badge/qshiftlabs.com)

Post-quantum readiness scanner by QShift Labs. `qshift` finds quantum-vulnerable and weak cryptography in your code, shows what to replace it with, and grades it against CNSA 2.0.

**[Website](https://qshiftlabs.com)** | **[Free server check](https://qshiftlabs.com/check)** | **[Scan in the browser](https://qshiftlabs.com/scan)** | **[250+ open-source projects tracked](https://qshiftlabs.com/open-source)** | **[Top 1000 websites](https://qshiftlabs.com/top-sites)** | **[Install](#install)** | **[GitHub Action](#github-action)**

<p align="center"><img src="docs/images/scan.png" alt="qshift scan output: each finding with its file and line, the rule, the code and the fix, then the grade and the next step" width="820"></p>

## What you get

<table>
<tr>
<td width="50%" valign="top"><img src="docs/images/report.png" alt="HTML report with the grade, what to fix first and the findings by kind"><br><b>A one-file HTML report</b> (<code>--html</code>) with the grade, the next steps and every finding, to send to a customer or an auditor. Also JSON, SARIF for GitHub code scanning, and a CycloneDX CBOM.</td>
<td width="50%" valign="top"><img src="docs/images/fix.png" alt="qshift fix showing the change of an nginx ssl_protocols line"><br><b><code>qshift fix</code></b> rewrites weak TLS lines in nginx, Apache and HAProxy configs. It shows the change first and writes only with <code>--write</code>; the GitHub Action can open it as a pull request.</td>
</tr>
<tr>
<td width="50%" valign="top"><a href="https://qshiftlabs.com/open-source"><img src="docs/images/open-source.png" alt="Open-source tracker: grades of 250+ well-known projects by group"></a><br><b><a href="https://qshiftlabs.com/open-source">Open-source tracker</a></b>: 250+ well-known projects (Bitcoin Core, OpenSSH, curl, PostgreSQL, Vault...) scanned every week, each finding linked to its line.</td>
<td width="50%" valign="top"><a href="https://qshiftlabs.com/top-sites"><img src="docs/images/top-sites.png" alt="Top websites page: share ready on both counts, with a grid of the four groups"></a><br><b><a href="https://qshiftlabs.com/top-sites">Top 1000 websites</a></b>, checked every month: who already uses post-quantum key exchange, and who still accepts settings that are weak today.</td>
</tr>
</table>

Early development. Today it scans Python (cryptography with its ML-KEM and ML-DSA, PyCryptodome, hashlib, PyNaCl, Tink, rsa, liboqs-python, ecdsa, python-jose, joserfc, Authlib, jwcrypto, fastecdsa, SPAKE2), JavaScript/TypeScript (node:crypto, Web Crypto, crypto-js, jose, node-forge, tweetnacl, @noble, libsignal, hash-wasm, OPAQUE), Java/Kotlin (JCA, Bouncy Castle with its certificate and CMS signers, Tink, Guava and Commons Codec hashes, XML signatures, jose4j, Nimbus JOSE, JSch, Jasypt, bitcoinj, web3j, Sparrow drongo, cryptography-kotlin, KotlinCrypto, Krypto, libsignal), Go (standard library, golang.org/x/crypto, Cloudflare CIRCL, Tink, go-ethereum crypto, btcec, BLS12-381, libp2p keys and libp2p Noise, ristretto255, OPAQUE and OPRF), C# (System.Security.Cryptography, SignedXml, NBitcoin, Nethereum, IdentityServer and OpenIddict development keys, ASP.NET Core data protection), C/C++ (OpenSSL, wolfSSL, Mbed TLS and TF-PSA-Crypto including LMS, libsodium, Libgcrypt, GLib checksums, Windows CNG, liboqs, mlkem-native, OpenSSH's own key functions, the Korean HAETAE, AIMer, SMAUG-T and SEED, BoringSSL's ML-KEM, ML-DSA, X-Wing and SLH-DSA, Crypto++, Botan, Nettle, Qt), Rust (RustCrypto, ring, aws-lc-rs, rustls, openssl, native-tls, jsonwebtoken, oqs, pqcrypto, secp256k1, FROST, ristretto255, OPAQUE, SPAKE2, sodiumoxide), PHP (openssl, phpseclib, sodium, mcrypt, curl and stream TLS, php-jwt, lcobucci/jwt), Ruby (OpenSSL, Digest, RbNaCl, ed25519, jwt), Swift (CryptoKit, swift-crypto, Security, CommonCrypto, CryptoSwift, Swift-Sodium, URLSession and Network TLS, JWTKit), Erlang/Elixir (OTP crypto, public_key and ssl, erlang:md5, jose and Joken), Dart/Flutter (pointycastle, cryptography, webcrypto, package:crypto, encrypt, dart_jsonwebtoken), Lua (OpenResty ngx, lua-resty-openssl, lua-resty-string, lua-resty-rsa, luaossl, lua-openssl, OpenSSL through the LuaJIT FFI, JWT algorithm lists) and Zig (std.crypto) source code (also JSON Web Tokens accepted without a signature, `alg: none`, and keys, tokens, passwords and IVs made with a non-cryptographic random generator such as `Math.random`, Python `random`, `java.util.Random`, `System.Random`, `math/rand`, `rand()`, Erlang `rand:uniform`, Dart `Random()`, Lua `math.random`, `$RANDOM` or `Get-Random`; salts and nonces made that way are listed as notes, since many only have to be unique), server config files (nginx, Apache, HAProxy, Caddy, lighttpd, Traefik, Envoy, OpenSSH, OpenSSL, Postfix, Dovecot, WireGuard, OpenVPN, strongSwan, Libreswan, Cisco IOS and ASA VPN settings, Juniper Junos, Fortinet FortiGate, Palo Alto Networks PAN-OS, F5 BIG-IP and MikroTik RouterOS, Kerberos, PostgreSQL, Java security settings, .NET web.config, Spring Boot application.properties and application.yml, iOS and macOS Info.plist), Kubernetes manifests (cert-manager, ingress-nginx, Traefik, Istio, TLS Secrets, EncryptionConfiguration), Terraform (tls_private_key, AWS KMS and ACM, Google Cloud KMS, Azure Key Vault keys, load balancer TLS policies), Solidity signature checks (ecrecover, OpenZeppelin ECDSA, SignatureChecker and P256), key generation commands in shell and PowerShell scripts, Dockerfiles, Makefiles and CI workflows (openssl, ssh-keygen, gpg, New-SelfSignedCertificate, .NET RSA and ECDsa), dependency manifests and lock files, certificate and key files (PEM, DER, OpenSSH, and JSON Web Key files such as jwks.json), and live TLS and SSH servers, and writes text, JSON, SARIF 2.1.0, a CycloneDX 1.6/1.7 CBOM and a self-contained HTML report.

## Usage

```
qshift scan [path]                 # scan a folder (default .): source code, server configs, dependencies, certificate and key files
qshift scan app.tar                # a container image saved with docker save or podman save (.tar or .tar.gz)
  --format text|json|sarif|cbom|markdown # stdout format
  --json out.json --sarif out.sarif --cbom cbom.json
  --markdown summary.md --link-base URL # short summary for CI, file places linked to URL + path
  --codequality gl-code-quality-report.json # GitLab Code Quality report: findings in merge requests (see GitLab CI)
  --cbom-version 1.6|1.7           # CycloneDX version of the CBOM (default 1.6); 1.7 adds algorithmFamily and ellipticCurve
  --subject-type product|deployment|service|system --subject-id ID --subject-name NAME --subject-version V
                                   # CBOM: what it describes, in your words (see below)
  --cbom-findings-only             # CBOM: list only the findings, not the cryptography that is fine to keep (see below)
  --inventory                      # JSON: also list the cryptography that is fine to keep, without code lines (for the upload)
  --html report.html --title "Name" # one-file report to send to a customer or auditor (prints to PDF)
  --profile cnsa2|nist|eu|sa       # grading profile (default cnsa2)
  --fail-on critical|high|medium   # exit 1 for CI
  --fail-on-partial                # exit 1 when code in a language without rules was found or files could not be read
  --write-baseline FILE            # record today's findings (commit the file)
  --baseline FILE                  # findings in FILE do not count for --fail-on: CI fails only on new ones
  --rules ./my-rules               # extra YAML rules, e.g. for your company's own crypto library (docs/rules.md)
  --no-gitignore                   # also scan what .gitignore excludes (build output, bundles, caches)
  --staged                         # only the files staged for the next commit (git), for a pre-commit hook
  --tests                          # also scan test and example code (the folders and files below); its findings are shown, marked "test or example code", but not graded
  --no-default-ignores             # also scan test and fixture folders and files (*_test.go, test_*.py, *.spec.ts, *_spec.lua, Ruby, Lua and JavaScript files in spec/, t/ folders (Perl and OpenResty tests), folders whose name starts with test or ends in tests, -test or _test, regress, examples, samples, e2e, benchmark folders (benches, benchmark, benchmarks), test vector folders (vectors, cryptography_vectors; a folder with mostly code and no generator scripts is scanned), fuzz targets and corpora (fuzz, oss-fuzz, fuzz_targets, corpus), bundled release copies such as curl-8.23.0 and bundled crypto library copies such as bitcoin's src/secp256k1, Rust items under #[cfg(test)] and the module files a #[cfg(test)] mod declares, ...), vendor, third_party, node_modules
  --no-dependencies                # skip dependency manifests and lock files
  --no-snippets                    # leave the lines of code out of every report and upload
  --config file.yml | --no-config  # default: .qshift.yml or .qshift.yaml in the scanned folder
qshift probe TARGET...             # live servers: host[:port] or tls://host:port (TLS, 443), ssh://host[:port],
                                   # mail through STARTTLS: smtp://, imap://, pop3://host[:port] (also host:25, :587, :143, :110)
                                   # postgres://, ldap://, ftp://host[:port] switch to TLS the same way (also :5432, :389, :21);
                                   # ldaps:// and ftps:// start with TLS (636, 990)
                                   # an HTTPS server that advertises HTTP/3 (Alt-Svc h3) also gets one QUIC handshake,
                                   # flagged when QUIC picks a classic group while TCP picks a post-quantum one
  --timeout 8s --sni name          # plus the output, --profile and --fail-on flags of scan
  --nmap scan.xml                  # also every open TLS, mail, PostgreSQL, LDAP, FTP and SSH port of an nmap scan (nmap -sV -oX scan.xml ...)
qshift explain RULE-ID             # what a finding means and how to fix it
qshift fix [path] [--write]        # rewrite weak TLS lines in server configs (shows the change; --write changes the files)
qshift diff OLD.json NEW.json      # what is new, what is fixed, better or worse (--fail-on LEVEL for new findings)
qshift logs access.log [more.gz]   # which TLS groups the clients got (nginx $ssl_curve): post-quantum share, classic clients (see Access logs)
qshift rules list [--language python]
qshift rules test --rules ./my-rules # run the examples in your own rule files (docs/rules.md)
qshift serve --listen 127.0.0.1:8080 # plain HTTP service the website's free server check calls; put TLS in front of it
  --ports 443,8443,22 --max 4      # needs QSHIFT_PROBE_TOKEN; GET /v1/probe?target=HOST&profile=cnsa2
  --timeout 6s --allow-private     # per connection; --allow-private also checks private addresses (test servers only)
                                   # GET /v1/hosts?hosts=a.example,b.example: one browser-like handshake each on 443 (up to 20)
  --operator URL --contact MAIL    # shown on the info page at /, for owners who see the checker in their logs
                                   # header X-Qshift-Deny: addresses and ranges (comma separated) the request must not reach, refused after DNS
qshift verify FILE|URL [--key file] [--offline] # check a signed statement from qshiftlabs.com (see Signed statements)
qshift verify checksums.txt.sig    # check a release download (see Install)
qshift version
```

Exit codes: 0 no finding at or above `--fail-on`, 1 findings at or above it (or a partial scan with `--fail-on-partial`), 2 error.

Every folder scan says what it did not look at, so a clean result over code qshift cannot read is not taken for "no cryptography": the files found and analyzed, code files in languages without rules yet (Perl, Haskell, Vyper, Move and others, by count), files that could not be read, and the folders and test files left out on purpose. It is the `Coverage` lines of the text report, the coverage part of the Markdown summary and the HTML report, `coverage` in the JSON and in the SARIF run properties, and `compositions` with aggregate `incomplete` in the CBOM when code went unread. When most of the code is in a language without rules, the first next step says the grade covers only the files that were read.

The CBOM is an inventory, so it also lists the cryptography that is fine to keep: AES, ChaCha20-Poly1305 and XChaCha20-Poly1305, HMAC, SHA-2, SHA-3, BLAKE2, PBKDF2, scrypt, Argon2, HKDF, TLS 1.2 and 1.3 and their cipher suites, and the cipher, key derivation and MAC that protect password protected key files (PKCS#8, PKCS#12). These entries have no `qshift:level`: they are not findings, so they do not change the grade, `--fail-on`, a baseline, `qshift fix` or any other output (text, JSON, SARIF, HTML, Markdown, uploads). They come from separate inventory rules (ids starting with `inv-`) that run only when a CBOM is written. `--cbom-findings-only` leaves them out and gives the CBOM of the findings alone, as earlier versions wrote it.

A CBOM also says at which stage it was made (`metadata.lifecycles`: `pre-build` for source code, `post-build` for a container image, `discovery` for servers that were checked). What it describes only you know, so you can name it: `--subject-type product --subject-id pkg:github/acme/app@1.2 --subject-name "Acme App" --subject-version 1.2`. A product takes a package URL, a deployment, service or system a tag URI such as `tag:acme.com,2027:app`. The PKI Consortium's [CBOM profiles](https://github.com/pkic/cbom) ask for both. They also ask which interfaces the product has and how complete that list is, which no scanner can know: their `scanner_to_profile.py` takes the qshift CBOM and a short file with your answers.

## Dashboard and Team plan

The scanner and the GitHub Action are free and open source. The dashboard at [qshiftlabs.com](https://qshiftlabs.com) is free too: grades and history per repository, the server check, the badge and a readiness page for your customers.

If customers send you security questionnaires, the Team plan ($49 a month per workspace) adds a customer pack (readiness report, migration plan, CBOM and draft answers in one download), up to 10 people, and a daily check of up to 10 servers with an alert when something gets worse. For a single request there is a one-time report: the customer pack for 12 months for one payment of $99. See [pricing](https://qshiftlabs.com/pricing).

## Upload results to qshiftlabs.com

The dashboard on qshiftlabs.com keeps the grade and findings of every scan over time. To send a result from your own machine or any CI:

1. Sign in, open Settings in the dashboard and create an upload key (`qsk_...`). It is shown once; keep it in a secret or an environment variable, here `QSHIFT_KEY`.
2. Scan and upload the JSON result:

```
qshift scan . --format json --inventory > qshift.json
curl -fsS -H "Authorization: Bearer $QSHIFT_KEY" -H "Content-Type: application/json" --data-binary @qshift.json "https://qshiftlabs.com/api/v1/scans?repo=OWNER/NAME&commit=$(git rev-parse HEAD)"
```

Query parameters: `repo` (required: letters, digits, `.`, `_`, `-` and `/`, up to 120 characters, for example `OWNER/NAME`), `commit` and `branch` (both optional, shown on the dashboard). The answer is JSON with the grade, the finding counts and a check code. Add `--no-snippets` to the scan to send no lines of code (see [Keeping code off the website](#keeping-code-off-the-website)). The website grades the result again itself. `--inventory` (qshift 0.2.45 or newer) adds the cryptography that is fine to keep, without code lines, so the CBOM in the customer pack lists it too; the GitHub Action sends it by itself.

`action/upload.sh` does the same with the key kept off the command line: `QSHIFT_UPLOAD_KEY=... QSHIFT_UPLOAD_URL=https://qshiftlabs.com/api/v1/scans QSHIFT_JSON=qshift.json bash action/upload.sh`. It takes the repository from `QSHIFT_REPO`, else `GITHUB_REPOSITORY`, else the `origin` remote of the scanned folder (`QSHIFT_DIR`, default `.`), the commit from `QSHIFT_COMMIT`, else `GITHUB_SHA`, else `git rev-parse HEAD`, and the branch from `QSHIFT_BRANCH`, else the GitHub variables, else the checked out branch. Without a repository name it stops instead of uploading.

A result uploaded this way is **self-reported**: the website only sees the JSON it receives. For a **verified** result, use the reusable workflow in [Verified scans](#verified-scans).

## Install

With a package manager or as a container image:

```
brew install qshiftlabs/tap/qshift                                  # macOS and Linux
scoop bucket add qshiftlabs https://github.com/qshiftlabs/scoop-bucket    # Windows, then:
scoop install qshift
docker run --rm -v "$PWD:/src" ghcr.io/qshiftlabs/qshift scan .           # Linux amd64 and arm64
```

Or download the archive for your system from the releases page, check it against `checksums.txt`, and put `qshift` on your PATH:

```
curl -fsSLO https://github.com/qshiftlabs/qshift/releases/latest/download/qshift_linux_amd64.tar.gz
curl -fsSLO https://github.com/qshiftlabs/qshift/releases/latest/download/checksums.txt
sha256sum --ignore-missing -c checksums.txt
tar -xzf qshift_linux_amd64.tar.gz qshift
```

Archives: `linux`, `darwin` (macOS) and `windows` (zip), each `amd64` and `arm64`. With Go 1.27 or newer: `go install github.com/qshiftlabs/qshift/cmd/qshift@latest`.

`checksums.txt` only shows that the download is the file the release page lists. `checksums.txt.sig` is `checksums.txt` signed with the QShift Labs ML-DSA-87 key (the same key as the [signed statements](#signed-statements)), so it also shows that QShift Labs built the release. A qshift you already have checks a new download with it, archives in the same folder:

```
curl -fsSLO https://github.com/qshiftlabs/qshift/releases/latest/download/checksums.txt.sig
qshift verify checksums.txt.sig
```

It prints the release the signature names (from v0.2.0 on, `checksums.txt` lists `qshift_vX.Y.Z.txt`) and warns when that release is older than the qshift you run, so an old signed release passed off as the latest stands out. Exit code 0 = signature valid and every download found matches, 1 = signature valid but no download found next to it, 2 = not valid or a download does not match.

## GitHub Action

```yaml
name: qshift
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # for code scanning
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: qshiftlabs/qshift@v0.2.74
        with:
          fail-on: high          # fail on weak crypto; critical also fails on RSA/ECC
```

The action installs the release that matches its tag (used by a branch or commit, the release named in `action/VERSION` of that commit), checks the download against the `checksums.txt` of the same release, scans the repository, writes the grade and findings to the job summary, sends the SARIF to GitHub code scanning, and keeps the JSON, SARIF, CBOM and HTML report as a workflow artifact. The checksum catches a broken download, not a changed release: the action does not check `checksums.txt.sig`. To pin the exact files, pin the action by commit SHA and set `version` to a release you checked with `qshift verify`. A failing `fail-on` check fails the job only after all of that is done; a failed upload to qshiftlabs.com also fails the job.

The artifact is named `qshift-reports-JOB-HASH` and the code scanning category `qshift-JOB-HASH` (the job id and a short hash of `path`, `servers` and the runner), so several runs in one workflow keep their own; set `artifact-name` and `sarif-category` to choose them, for example in a matrix that scans the same folder twice.

| Input | Default | |
|---|---|---|
| `path` | `.` | folder to scan |
| `servers` | | live servers to check instead of `path`, separated by spaces or new lines (`host[:port]`, `tls://`, `ssh://`, `smtp://`, `imap://`, `pop3://`, `postgres://`, `ldap://`, `ftp://`) |
| `profile` | `cnsa2` (or the config file) | or `nist`, `eu`, `sa` |
| `fail-on` | | `critical`, `high` or `medium` |
| `upload-sarif` | `true` | code scanning; private repositories need GitHub Advanced Security, the step only warns without it |
| `reports` | `true` | keep the reports as an artifact |
| `summary` | `true` | job summary |
| `title` | repository name | name on the HTML report |
| `config` | `.qshift.yml` in `path` | config file, relative to the workspace |
| `snippets` | config file, else `true` | `false` leaves the lines of code out of the reports, code scanning and the upload |
| `args` | | more flags, e.g. `--rules .qshift/rules` |
| `artifact-name` | `qshift-reports-JOB-HASH` | name of the reports artifact |
| `sarif-category` | `qshift-JOB-HASH` | code scanning category |
| `version` | the action's tag, else `action/VERSION` | a release tag, `latest`, or `source` to build the action's commit with Go |
| `fix-pr` | `false` | `true` rewrites weak TLS lines in the repository's server configs with `qshift fix` and opens one pull request (see Fixing server configs); needs `contents: write` and `pull-requests: write`; skipped on pull request runs |
| `fix-openssl35` | `false` | `true` keeps group lists and puts X25519MLKEM768 first; only when every server runs OpenSSL 3.5 or newer |
| `fix-branch` | `qshift/fix-tls-configs` | branch of that pull request, replaced on every run |
| `pr-comment` | `true` | on `pull_request` runs, scans the base commit too and keeps one comment on the pull request when it adds quantum-vulnerable, weak or below-profile findings (code or dependencies) the base branch does not have; rewritten on every push, turned into an all-clear when a later push adds none, nothing written otherwise. Needs `pull-requests: write`; with a read-only token (pull requests from forks) it only warns |
| `token` | `github.token` | token used for the fix pull request and the pull request comment |
| `upload-key` | | `qsk_...` key of your qshiftlabs.com workspace, from a secret; sends the JSON result there |
| `upload-url` | `https://qshiftlabs.com/api/v1/scans` | upload address of the qshift website |

Outputs: `grade`, `critical`, `high`, `medium`, `reports-dir`, `fix-pr-url`.

### Keeping code off the website

Uploaded results normally carry the line of code each finding is in, so the dashboard can show it. To send no code at all, scan with `--no-snippets` (Action input `snippets: false`, or `snippets: false` in `.qshift.yml`): findings keep the rule, file, line and fix, and live server findings keep the server's answer, which is not code. A workspace can also turn code lines off under Settings > Code lines: the website then drops them from every upload and deletes the ones it already holds.

### Verified scans

A result uploaded with the Action above, or from any other place, is **self-reported**: the website only sees the JSON it receives, and the owner could have changed it. For a **verified** result, call the reusable workflow from your own workflow instead:

```yaml
jobs:
  qshift:
    permissions:
      contents: read
      id-token: write
    uses: qshiftlabs/qshift/.github/workflows/verified-scan.yml@v0.2.74
    secrets:
      upload-key: ${{ secrets.QSHIFT_KEY }}
```

GitHub runs it as a job of its own on a GitHub-hosted machine: only its steps run there, it installs the qshift release of the same tag, scans the commit and uploads the result with GitHub's signed token for that job. The website checks the token (issuer, audience, expiry, GitHub's signature), that it names this workflow called by a release tag, a GitHub-hosted machine and a push, manual or scheduled run on a branch, and that it was not used before. Repository, commit and branch then come from the token. Your code never leaves GitHub. The grade is the same either way; the badge, the verify page and the signed statement say `verified` or `self-reported`. Inputs: `profile`, `snippets` (default `false`), `site`.

## GitLab CI

Add to `.gitlab-ci.yml`:

```yaml
include:
  - remote: https://raw.githubusercontent.com/qshiftlabs/qshift/v0.2.74/ci/gitlab/qshift.gitlab-ci.yml
```

The `qshift` job runs in merge requests and on the default branch. Its findings show in the merge request's Code Quality report, on every GitLab plan; new findings are told from old ones by `--codequality`'s fingerprints, which do not move with line numbers. The HTML, JSON, SARIF, CBOM and Markdown reports are kept as job artifacts. Change the job with variables: `QSHIFT_FAIL_ON` (critical, high or medium), `QSHIFT_PATH`, `QSHIFT_PROFILE`, `QSHIFT_VERSION`, `QSHIFT_ARGS`. Outside the template, `qshift scan --codequality FILE` writes the same report.

## Signed statements

Every result uploaded to qshiftlabs.com is signed: a JSON statement with the repository, commit, date, profile, grade and finding counts, in a [DSSE](https://github.com/secure-systems-lab/dsse) envelope signed with ML-DSA-87 (FIPS 204). It is valid for 90 days from the scan. Turn the badge on and it links to a public verify page with the grade, the earlier scans and the statement; without the badge, the owner downloads the statement from the repository page and sends it to whoever asks.

Anyone can check one without trusting the website:

```
qshift verify https://qshiftlabs.com/v/WORKSPACE/OWNER/REPO.json
qshift verify statement.json
```

The QShift Labs public key is built into qshift (`internal/attest/keys/qshiftlabs.pub`, key id `6eefe568d586337a`) and served at `/.well-known/qshift-keys.json`. The owner can cancel a statement on the repository page (for example after sending it to the wrong person, or when the scan missed something). The site then lists it in a signed list of cancelled statements at `/.well-known/qshift-revoked.json`, the verify page says so and the badge turns grey. `qshift verify` reads that list from the site named in the statement and accepts it only when it was signed in the last 24 hours, so an old copy cannot hide a cancellation; `--offline` skips this check.

Exit code 0 = valid and current, 1 = valid but expired, 2 = not valid, cancelled, or the list could not be read. `--key FILE` checks against another key instead, such as the test key in `testdata/attest/test-key.pub` that the test servers sign with.

## Levels

| Level | Meaning |
|---|---|
| critical | broken by a large quantum computer (RSA, ECDSA, ECDH, EdDSA, DH, DSA) |
| high | weak today (MD5, SHA-1, DES, 3DES, RC4, TLS 1.0/1.1) |
| medium | post-quantum or acceptable, but not a CNSA 2.0 parameter set |
| info | worth knowing, not a problem by itself |
| ok | CNSA 2.0 algorithm |

## Grade and profiles

Every run ends with a grade and what to fix next:

| Grade | When |
|---|---|
| F | weak settings on a live server (old TLS, SHA-1 certificate, weak SSH settings) |
| D | weak findings (MD5, SHA-1, DES, old TLS, keys under 2048 bits) |
| C | quantum-vulnerable public-key crypto (RSA, ECC, Diffie-Hellman) |
| B | more than three medium findings |
| A | one to three medium findings |
| A+ | none of the above: everything that can be fixed is at the strength of the profile |

Quantum-vulnerable findings are split in the summary (text, Markdown and HTML report) three ways: certainly key exchange or encryption, RSA, ECC or DH that may be key exchange or a signature (the scanner cannot tell from the call; check how the code uses it), and signatures. The first two come first, because traffic recorded today can be decrypted once a quantum computer exists; signatures can follow, since they can be forged only once a quantum computer exists and nothing recorded today becomes readable through them. The website's "Protect data in transit" and "Move signatures" sections use the same rule.

The summary also counts the places to change: "To fix: 10 findings in 4 places", with the places that hold the most findings. A place is the function a source finding is written in (in Go also a package-level list or map of algorithms, in Lua a table at the left margin), a config file as a whole (also go.mod and Cargo.toml settings), the commands of a shell script outside its functions together, a server, or the line of a dependency or certificate, so three key generations in one helper count as one change. Source findings name their function in every report (`util/tls/tls.go:302 in generate`, the `function` field in JSON). Two functions with the same name in one file are told apart by their class (`DH.generate`, `RSA.generate`), and overloads in one class by the line they start on: `Signer.sign (line 40)`. The function is read from the lines around the finding, like the rules themselves: Go, Python, JavaScript and TypeScript, Java, Kotlin, C#, C and C++, Rust, PHP, Ruby, Swift, Dart, Solidity, Lua, Erlang, Elixir and shell functions; other files count by line. The grade does not change.

Suppressed findings do not count. `--profile cnsa2` (default) follows NSA CNSA 2.0: only ML-KEM-1024 and ML-DSA-87 are ok. `--profile nist` follows NIST FIPS 203, 204 and 205: every NIST standardized ML-KEM, ML-DSA and SLH-DSA parameter set, and the hybrid groups built on ML-KEM, are ok. `--profile eu` follows the ECCG Agreed Cryptographic Mechanisms 3.0 (December 2026), the list EU certification uses: ML-KEM-768 or -1024 (the ACM says in a hybrid with a classical key exchange, as X25519MLKEM768 does), ML-DSA-65 or -87, SLH-DSA, LMS, XMSS and FrodoKEM-976 or -1344 are ok; ML-KEM-512 and ML-DSA-44 stay below the profile. `--profile sa` follows the Saudi NCA National Cryptographic Standards NCS-2:2026: ML-KEM-768 or -1024, FrodoKEM-976 or -1344, ML-DSA-65 or -87, SLH-DSA, LMS and XMSS are ok, and of the hybrids only those whose classical half is P-384 or stronger (SecP384r1MLKEM1024) plus the SSH key exchanges the standard lists (mlkem768x25519-sha256, mlkem768nistp256-sha256, mlkem1024nistp384-sha384); X25519MLKEM768 in TLS stays below the profile, because NCS-2 removed P-256 and Curve25519 from its accepted curves. The website applies the same rules to uploaded results; `testdata/grade/cases.json` is run by the tests of both.

## Server config files

`qshift scan` checks the TLS, SSH, VPN, Kerberos, database and OpenSSL settings in config files, so a server's settings are reviewed before it goes live (`qshift probe` checks it after). Files read: `*.conf`, `*.cnf`, `*.cfg`, `*.vhost`, `*.properties`, `*.ovpn`, `sshd_config`, `ssh_config`, `Caddyfile`, Postfix `main.cf` / `master.cf`, `java.security`, .NET `web.config`, `app.config`, `Web.*.config` and `*.exe.config`, Traefik settings in `*.toml`, `MinimumTLSVersion` in `Info.plist`, every file in `sites-available`, `sites-enabled`, `conf.d`, `sshd_config.d` and similar folders, and templates of them (`.j2`, `.tmpl`, `.erb`, ...). Rules are in `rules/conf/` and match by directive, so one file type can hold any server's syntax.

| Rule | Finds |
|---|---|
| `conf-tls-old` | SSL 3.0, TLS 1.0 or 1.1 allowed: nginx `ssl_protocols`, Apache `SSLProtocol`, HAProxy `ssl-min-ver` / `force-tlsv10`, Caddy `protocols`, Postfix, Dovecot |
| `conf-tls-weak-cipher` | RC4, DES, 3DES, NULL, export or MD5 suites that are not excluded with `!` |
| `conf-tls-dh-param-small` | HAProxy `tune.ssl.default-dh-param` below 2048 bits |
| `conf-spring-tls-old` | Spring Boot `server.ssl.enabled-protocols` with TLS 1.0 or 1.1 in `application.properties` |
| `conf-groups-no-pq` | an explicit TLS group list without ML-KEM (nginx `ssl_ecdh_curve`, Apache `SSLOpenSSLConfCmd Groups`, HAProxy and Caddy `curves`, OpenSSL `Groups =`, PostgreSQL `ssl_groups` / `ssl_ecdh_curve`, OpenVPN `tls-groups`): it switches off the hybrid default of OpenSSL 3.5+ |
| `conf-lighttpd-*`, `conf-traefik-*` | the same checks for lighttpd (`ssl.openssl.ssl-conf-cmd`, `ssl.cipher-list`) and Traefik in TOML |
| `conf-cisco-*` | VPN settings in a saved Cisco IOS or ASA configuration (`.cfg`, `.conf`): DES, 3DES, MD5, SHA-1, Diffie-Hellman groups 1, 2 and 5, classic key exchange without ML-KEM (`pqc mlkem768`) or a post-quantum preshared key, SSH version 1, MD5 or DES for SNMPv3 and NTP |
| `conf-junos-*` | VPN and SSH settings in a saved Juniper Junos configuration (`.conf`, `.cfg`, with braces or as `set` lines): DES, 3DES, MD5, SHA-1, Diffie-Hellman groups 1, 2 and 5 and the proposal sets that use them, key exchange without a post-quantum preshared key (`ppk-profile`), SSH `key-exchange` without ML-KEM or sntrup761, MD5 or DES for SNMPv3 and NTP |
| `conf-fortios-*` | a saved Fortinet FortiGate configuration (`.conf`, `.cfg`): IPsec proposals and `dhgrp`, key exchange without `addke1` or `ppk`, ML-KEM-512/768 (medium), ML-KEM-1024 (ok) or a draft method in `addke1` to `addke7`, old TLS versions, `strong-crypto disable`, SSH version 1, SSH key exchange, SNMPv3 with MD5 or DES |
| `conf-panos-*` | a Palo Alto Networks configuration, exported as XML or saved as `set` commands: the same checks for the IKE and IPsec crypto profiles, and TLS versions in SSL/TLS service and decryption profiles. In XML the crypto profiles are judged only when a gateway or tunnel names one. 3DES or RC4 switched on for TLS |
| `conf-f5-*` | F5 BIG-IP `bigip.conf` and `.scf` files: cipher rules whose `dh-groups` have no ML-KEM group (critical), X25519MLKEM768 (medium) or P384MLKEM1024 (ok), SSL profiles with a cipher string only or with `no-tlsv1.3`, weak suites, and IPsec settings |
| `conf-mikrotik-*` | MikroTik RouterOS exports and scripts (`.rsc`): the same IPsec checks (`ppk=psk` counts as post-quantum), 3DES for SSH, Blowfish or MD5 for OpenVPN, SNMPv3 with MD5 or DES, certificates with an RSA or elliptic-curve `key-size`. |
| `conf-groups-pq-below-cnsa2`, `conf-groups-pq-cnsa2` | X25519MLKEM768 (medium) or SecP384r1MLKEM1024 / MLKEM1024 (ok) in the list |
| `conf-groups-pq-removed` | a group list that removes its ML-KEM group with `-`, such as OpenSSL 3.5+ `Groups = DEFAULT:-X25519MLKEM768`: classic groups only (critical); `c-openssl-groups-pq-removed` is the same in `SSL_CTX_set1_groups_list` calls |
| `conf-ssh-*` | `KexAlgorithms` that replaces the defaults without ML-KEM or sntrup761, SHA-1 key exchange, weak ciphers, MD5 or SHA-1 MACs, `ssh-rsa` / `ssh-dss` signatures; lists starting with `+` or `^` add to the defaults and `-` lists remove, as in OpenSSH |
| `conf-openssl-*` | `MinProtocol` below TLS 1.2, `@SECLEVEL=0`, `default_md = sha1`, `default_bits` under 2048 |
| `conf-wireguard-no-psk` | a WireGuard `[Peer]` without a `PresharedKey`: its tunnel key comes from X25519 alone (critical) |
| `conf-openvpn-*` | `tls-version-min 1.0/1.1`, `tls-version-max 1.2`, Blowfish, DES, 3DES, RC2 or CAST5 in `cipher` / `data-ciphers`, `auth MD5` or `SHA1` (medium) |
| `conf-ipsec-*` | strongSwan and Libreswan proposals (`ike=`, `esp=`, `proposals =`) with MODP 768-1536, DES, 3DES, Blowfish or MD5 (high), SHA-1 (medium), and IKE key exchange without an ML-KEM additional exchange (critical) |
| `conf-krb5-*` | Kerberos `allow_weak_crypto = true`, DES, 3DES or RC4 in the enctype lists |
| `conf-java-*` | `jdk.tls.client.protocols`, `jdk.tls.server.protocols` or `https.protocols` with TLS 1.0/1.1 or TLS 1.2 only, `jdk.tls.namedGroups` without ML-KEM, `crypto.policy=limited` |
| `conf-postgres-*` | PostgreSQL `ssl_min_protocol_version` TLS 1.0/1.1, `ssl_max_protocol_version` TLS 1.2, `password_encryption = md5`, `md5` in `pg_hba.conf` |
| `conf-dotnet-*` | ASP.NET `machineKey` with MD5, SHA-1, DES or 3DES, WCF `algorithmSuite` with 3DES (high) or 128/192-bit AES (medium), the `DontEnableSchUseStrongCrypto` / `DontEnableSystemDefaultTlsVersions` switches |

Kubernetes manifests (`*.yaml` and `*.yml` with `apiVersion` and `kind`, Helm templates included) have their own rules in `rules/k8s/`:

| Rule | Finds |
|---|---|
| `k8s-cert-manager-key` | a cert-manager `Certificate` with `privateKey.algorithm` RSA, ECDSA or Ed25519 (with its `size`); a Certificate without `privateKey` gets cert-manager's default RSA 2048, which a line rule cannot see |
| `k8s-tls-old` | TLS 1.0 or 1.1 allowed: ingress-nginx `ssl-protocols` (ConfigMap or annotation), Traefik `TLSOption` `minVersion`, Istio `minProtocolVersion` |
| `k8s-tls-weak-cipher` | RC4, DES, 3DES, NULL, export or MD5 suites in ingress-nginx `ssl-ciphers` |
| `k8s-groups-*` | ingress-nginx `ssl-ecdh-curve` without ML-KEM (critical), with X25519MLKEM768 (medium) or with ML-KEM-1024 (ok) |
| `k8s-proxy-*` | Traefik `curvePreferences`, Envoy `ecdh_curves` and Istio `ecdhCurves` without ML-KEM (critical), with X25519MLKEM768 (medium) or with ML-KEM-1024 (ok); TLS 1.2 as the newest version; Envoy with TLS 1.0 or 1.1. Also in YAML files that are no Kubernetes manifest |
| `k8s-spring-tls-old` | Spring Boot `enabled-protocols` with TLS 1.0 or 1.1 in `application.yml` / `bootstrap.yml` (these two Spring files are read without `apiVersion` and `kind`) |
| `k8s-encryption-aescbc` | `EncryptionConfiguration` with the `aescbc` provider for stored Secrets, which the Kubernetes docs advise against (info) |

AWS CloudFormation and SAM templates (`.yaml`, `.yml`, `.json` and `.template` files with a `Type` that starts with `AWS::`) are read too:

| Rule | Finds |
|---|---|
| `cfn-kms-*` | `KeySpec` of an AWS KMS key: RSA, elliptic curves (critical), ML-DSA-44/65 or ML-KEM-512/768 (medium), ML-DSA-87 or ML-KEM-1024 (ok) |
| `cfn-acm-classic-key`, `cfn-acmpca-pq-*` | `KeyAlgorithm` of an ACM certificate or a private CA |
| `cfn-elb-policy-*` | `SslPolicy` of a load balancer without post-quantum key exchange (critical), with it (medium), or one of the CNSA2 policies (ok) |

A device configuration is judged tunnel by tunnel (Cisco, Juniper, Fortinet, Palo Alto, MikroTik): one tunnel with ML-KEM or a post-quantum preshared key does not hide the classic ones next to it.

Values of passwords, secrets and preshared keys on a reported line of a config file are shown as `***`. Saved device configurations (`.conf`, `.cfg`, `.rsc`, `.scf`, `.xml`) are read up to 16 MB, other files up to 2 MB.

JSON and YAML files that ask Google Cloud, Azure or AWS for a key are read too: request bodies, ARM templates, Bicep files, certificate policies, and Config Connector and AWS controller resources. Other JSON files are not.

| Rule | Finds |
|---|---|
| `json-gcp-kms-*`, `json-gcp-cas-classic` | `algorithm` of a Google Cloud KMS key: RSA, elliptic curves (critical), ML-DSA-44/65, SLH-DSA, ML-KEM-768 or X-Wing (medium), ML-DSA-87 or ML-KEM-1024 (ok); `keySpec` of a Certificate Authority Service CA |
| `json-azure-key-*` | `kty` or `keyType` RSA or EC of an Azure Key Vault key or certificate |
| `json-aws-*` | `KeySpec` of an AWS KMS key and `KeyAlgorithm` of a certificate outside CloudFormation, with the same levels as `cfn-*` |

Shell scripts (`.sh`, `.bash`, `.zsh`, scripts with a `sh` or `bash` shebang), Windows `.bat` and `.cmd` files, Dockerfiles, Makefiles, Jenkinsfiles and CI workflows (`.github/workflows/*.yml`, `action.yml`, `.circleci/`, `.gitlab-ci.yml`) are read for the commands that make keys, in `rules/shell/`:

| Rule | Finds |
|---|---|
| `shell-openssl-rsa` | `openssl genrsa`, `req -newkey rsa:N`, `genpkey -algorithm RSA` (with the key size; under 2048 bits is weak today) |
| `shell-openssl-ec` | `openssl ecparam -genkey`, `req -newkey ec`, `genpkey` EC, Ed25519, X25519 |
| `shell-openssl-dsa-dh` | `openssl gendsa`, `dsaparam`, `dhparam` |
| `shell-openssl-pq-below-cnsa2`, `shell-openssl-pq-cnsa2` | `genpkey` / `req` with ML-DSA-44/65 or ML-KEM-512/768 (medium), ML-DSA-87 or ML-KEM-1024 (ok) |
| `shell-ssh-keygen-classic`, `shell-ssh-keygen-dsa` | `ssh-keygen -t rsa\|ecdsa\|ed25519` (critical), `-t dsa` (high) |
| `shell-gpg-keygen-classic` | `gpg --quick-gen-key` with RSA, DSA or curve keys, `--default-new-key-algo`, `Key-Type:` lines of a batch file |

Certificates and keys stored base64 in a TLS Secret (`tls.crt`, `ca.crt`, `tls.key`) are graded like certificate files, at the line of the value.

The levels match the live probe, so a config and the server running it get the same verdict. Values filled in by a template engine (`{{ ssh_kex }}`) are not visible to the scan.

### Fixing server configs

`qshift fix` rewrites the lines behind `conf-tls-old`, `conf-tls-weak-cipher` and `conf-groups-no-pq` in nginx, Apache, HAProxy, Caddy, Dovecot, Postfix and OpenSSL configs: TLS 1.2 and 1.3 only, ECDHE with AES-GCM or ChaCha20, and a fixed key exchange group list without ML-KEM is removed (nginx `ssl_ecdh_curve auto`, other lines kept as a comment), so each server's OpenSSL picks its own groups: X25519MLKEM768 first from OpenSSL 3.5 on, classic groups before that. This is safe on every version: tested by starting the nginx 1.20, 1.24, 1.26, httpd 2.4.48, 2.4.57 and haproxy 2.4, 2.8 images (OpenSSL 1.1.1 and 3.0) and the current ones (3.5) with the rewritten configs. A list that names X25519MLKEM768 stops nginx and Apache on OpenSSL 1.1.1 or 3.0 from starting at all, so `--openssl35` (keep the list and put X25519MLKEM768 first) is only for servers that all run OpenSSL 3.5 or newer. Every change is kept only when a rescan of the file shows its finding gone and nothing new as bad as high. Lines filled from a template, suppressed lines and forms it does not know are left alone and listed to fix by hand. Without `--write` it only shows the changes; `--format json` gives them to scripts. `--write` outside a git repository (for example straight in /etc/nginx) is refused unless `--backup FOLDER` is given: it copies every file it will change there first, and that folder must be outside the one being fixed, so the server never loads the copies. It prints a checklist for before the deploy: run `nginx -t`, `apachectl configtest` or `haproxy -c` first; servers on an OpenSSL older than 3.5 keep classic key exchange until they are updated.

```
$ qshift fix deploy/
nginx/site.conf:5  conf-groups-no-pq
  - ssl_ecdh_curve X25519:prime256v1;
  + ssl_ecdh_curve auto;
```

With `--go` it also changes Go code that uses crypto/tls: a `MinVersion` below TLS 1.2 becomes `tls.VersionTLS12`, and `tls.X25519MLKEM768` goes first in a `CurvePreferences` list that has no post-quantum group, only where go.mod says Go 1.24 or newer (older versions do not have it). Tests, generated files, versions set under an `if` or `case` (somebody's setting) and files that also cap `MaxVersion` below TLS 1.2 are left alone. The GitHub Action does not use it.

In the GitHub Action, `fix-pr: true` does the same on the runner and opens one pull request on its own branch with a table of the changes and the checklist as boxes to tick; later runs update that pull request. Run it on `push` to the default branch or on a schedule:

```yaml
permissions:
  contents: write
  pull-requests: write
steps:
  - uses: actions/checkout@v5
  - uses: qshiftlabs/qshift@v0.2.74
    with:
      fix-pr: true
```

The repository must allow it under Settings, Actions, General: "Allow GitHub Actions to create and approve pull requests"; without it the branch is pushed and the step only warns. Inputs: `fix-openssl35: true` passes `--openssl35`.

## Access logs: who gets post-quantum key exchange

`qshift logs` reads a server's access log and counts the TLS group each connection got: how many are post-quantum (X25519MLKEM768 and the other hybrids), which classic groups the rest got, and which clients (browser and version, curl, Go, Python, Java, bots) are still classic. It answers "can we turn it on without breaking anyone?" with your own traffic. Reads several files, `.gz` files and `-` for stdin; `--format json`; nothing leaves your computer.

nginx logs the group with `$ssl_curve` (1.21.5 or newer) and the groups the client offered with `$ssl_curves`:

```nginx
log_format pq '$remote_addr [$time_local] "$request" $status "$http_user_agent" $ssl_protocol $ssl_curve $ssl_curves';
access_log /var/log/nginx/pq.log pq;
```

nginx writes groups its OpenSSL cannot name as hex ids (nginx 1.26 with OpenSSL 3.5 writes `0x11ec` for X25519MLKEM768); qshift reads both.

HAProxy 3.0 or newer: `%[ssl_fc_curve]` logs the group by name, and `%[ssl_fc_eclist_bin(1),hex]` the groups the client offered (needs `tune.ssl.capture-buffer-size 128` in `global`; GREASE values are left out):

```
log-format "%ci [%tr] %{+Q}r %ST %{+Q}[capture.req.hdr(0)] %sslv %[ssl_fc_curve] %[ssl_fc_eclist_bin(1),hex]"
http-request capture req.hdr(User-Agent) len 200
```

Caddy (2.11) logs the TLS version and cipher but not the group, so its logs cannot be counted yet. A change that adds a numeric `curve` field to the `tls` object of its JSON access log is open (caddyserver/caddy#8407); qshift already reads that field. Any other log works when its lines carry the group name or id.

## Dependencies

`qshift scan` reads dependency manifests and lock files and reports crypto libraries in versions without post-quantum support, with the version to move to:

| Ecosystem | Files |
|---|---|
| Python | `requirements*.txt`, `requirements/*.txt`, `constraints*.txt`, `pyproject.toml` (PEP 621, Poetry, uv), `Pipfile`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pdm.lock` |
| JavaScript | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` (v1 and berry), `pnpm-lock.yaml`, `bun.lock` |
| Java / Kotlin | `pom.xml` (with `${properties}`), `build.gradle`, `build.gradle.kts` (with version variables and `gradle.properties`), `*.versions.toml` |
| Go | `go.mod` |
| .NET | `*.csproj`, `*.fsproj`, `*.vbproj`, `Directory.Packages.props`, `Directory.Build.props`, `packages.config`, `packages.lock.json` |
| Rust | `Cargo.toml`, `Cargo.lock` |
| PHP | `composer.json`, `composer.lock` |
| C / C++ | `conanfile.txt`, `conanfile.py`, `vcpkg.json` |
| Erlang / Elixir (Hex) | `mix.exs`, `mix.lock`, `rebar.config`, `rebar.lock` |
| Dart / Flutter (pub) | `pubspec.yaml`, `pubspec.lock` |
| Lua / OpenResty (LuaRocks) | `*.rockspec`, `luarocks.lock` |
| Ruby | `Gemfile`, `gems.rb`, `*.gemspec`, `Gemfile.lock`, `gems.locked` |
| Swift / iOS | `Package.swift`, `Package.resolved`, `Podfile`, `Podfile.lock` |
| Linux packages (container images) | `var/lib/dpkg/status` and `status.d/` (Debian, Ubuntu, distroless), `lib/apk/db/installed` (Alpine) |

A lock file wins over the manifests in its folder and below, so the version reported is the one installed. With an npm lock file (npm 7 and newer) a finding for a package that only comes in through another one names your direct dependency that brings it, the one to update. A range such as `cryptography>=42` is reported when it still allows a version without post-quantum support (confidence medium); an unpinned name is not, because the newest release is installed. Versions with support are listed as `ok`, so the inventory and the CBOM show every crypto library.

Levels: `medium` for a version that cannot do the migration yet (for example `cryptography` before 48, Bouncy Castle before 1.79, OpenSSL before 3.5, rustls before 0.23.27, swift-crypto before 4.0), `high` for an abandoned library with known flaws (PyCrypto), `info` for libraries with only classic algorithms or meant for prototypes (node-forge, ring, libsodium, CryptoSwift, rbnacl, liboqs). `go.mod` also gets checks of its own: a `go` line before 1.24 keeps the hybrid ML-KEM key exchange of `crypto/tls` off for the programs built from the module (`go-mod-pq-tls-off`), and `godebug tlsmlkem=0` is reported like the same setting in code. A module on 1.24 or newer whose own code uses TLS gets an `info` note instead (`go-tls-hybrid-default`): `crypto/tls` offers the hybrid X25519MLKEM768 by default. It is listed, with `via` naming the default, but not graded, since the code does not choose it and the other side must support it too. Each library finding also says whether the code imports it (`usage` in JSON: `imported` or `not-imported`, looked up in the source files of that language). A library without post-quantum support that nothing imports came in with another package: it is reported as `info` and does not count for the grade; weak-today findings keep their level. A pinned OpenSSL or Mbed TLS version from a release branch that no longer gets security fixes is `high` (`dep-end-of-support`, for example OpenSSL 1.1.1 or 3.0); `qshift probe` reports the same for an OpenSSL version a web server names in its Server header (`tls-server-end-of-support`, `medium` for a distribution build such as `-fips`, which may still be patched). The library table is `internal/scan/deps/libraries.yaml`, the support dates `internal/support/support.go`.

### Container images

`qshift scan app.tar` takes an image saved with `docker save` or `podman save` (Docker or OCI archive, plain or gzipped, gzip layers). It unpacks the layers in order into a temporary folder, deleting what later layers delete, and scans the result like a folder: application code, configs (`/etc` included), certificate and key files, dependency manifests. The system folders (`/usr`, `/lib`, `/bin`, `/var`, the distribution's CA bundle and package signing keys) are not scanned file by file; the installed package list stands for them, so OpenSSL and OpenSSH are reported in the version the image ships (`dep-c-openssl`, `dep-os-openssh`: OpenSSH before 9.9 has no ML-KEM key exchange). `/usr/local` (without its libraries), `/usr/src` and `/var/www` are scanned. A distribution keeps its own security fixes in these builds, so they get no end-of-support finding. Symbolic links are not followed. Images with an rpm database (Red Hat, Fedora, SUSE) are scanned without their package list, and the output says so. A private key baked into an image is reported, since every container of that image shares it.

## Config file

`qshift scan` reads `.qshift.yml` (or `.qshift.yaml`) from the scanned folder; `--config` names another file and `--no-config` skips it. Flags given on the command line win over the file. Unknown keys are an error, so a typo never quietly weakens a scan.

```yaml
profile: cnsa2          # or nist, eu, sa
fail-on: high           # exit 1 at this level or worse
tests: false            # true also scans test and example code: shown, not graded
default-ignores: true   # false also scans test, vendor and similar folders
gitignore: true         # false also scans what .gitignore files exclude
snippets: true          # false leaves the lines of code out of every report and upload
rules: .qshift/rules    # extra rule files, relative to this file
baseline: .qshift-baseline.json  # findings recorded with --write-baseline; relative to this file

ignore:                 # not scanned at all
  - docs
  - /examples/legacy    # leading / = from the scanned folder only
  - "**/*.generated.cs"

suppress:               # kept in the report as accepted, with the reason
  - rule: py-hashlib-md5
    path: tools/checksum.py
    reason: checksum of a public download, not a security use
  - rule: conf-tls-old
    path: deploy/plant-proxy.conf
    reason: old barcode scanners at the plant, replaced in June 2027
    until: 2027-06-30   # after this day the finding counts again

levels:                 # another level for matching findings, with the reason
  - rule: dep-*
    path: legacy
    level: info
    reason: legacy tool, removed in Q3 2027
```

Patterns work as in `.gitignore`: a name without `/` matches at any depth, `**` spans folders, and a folder covers everything below it. `rule` is a rule id or a glob such as `dep-*`. Every `suppress` and `levels` entry needs a reason, and the reports show it (the HTML report under "Accepted by the team", SARIF as an external suppression). An entry that matches no finding prints a warning, so stale entries are noticed. A `suppress` entry with `until` (YYYY-MM-DD) holds through that day; after it the findings count again and the scan prints a warning naming the entry.

## Pre-commit hook

`qshift scan --staged --fail-on high` scans only the files staged for the next commit and fails when one of them has something weak today. With [pre-commit](https://pre-commit.com), add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/qshiftlabs/qshift
    rev: v0.2.74
    hooks:
      - id: qshift
```

Without pre-commit, put `qshift scan --staged --fail-on high` in `.git/hooks/pre-commit`.

## AI coding tools (MCP)

`qshift mcp` is a Model Context Protocol server on stdin and stdout, so an AI coding tool can scan the project it works on, explain a finding, check a server, look up deadlines and read a server's access logs. Tools: `scan` (a folder, one file or a saved container image; profile, test code, staged files), `explain` (a rule id), `probe` (up to 20 live servers), `deadlines` (post-quantum dates of governments, standards bodies and vendors, each with its source; also `qshift deadlines` on the command line) and `logs` (how many of a server's clients got post-quantum key exchange, from up to 20 local access logs; also `qshift logs`). Each tool declares an output schema and returns its result twice: as text for the model to read and as typed JSON (`structuredContent`: grade, counts by level and up to 100 findings with rule id, file and line for `scan` and `probe`). It writes no files (an image is unpacked to a temporary folder that is removed after the scan) and runs on your computer; nothing goes to us. Add it in the MCP settings of your tool:

```json
{"mcpServers": {"qshift": {"command": "qshift", "args": ["mcp"]}}}
```

Without installing anything, `https://qshiftlabs.com/mcp` is a hosted MCP server (Streamable HTTP, no key) with the free server check, the deadlines and the grades of the [tracked open-source projects](https://qshiftlabs.com/open-source); it cannot scan code. Configuration: `{"mcpServers": {"qshiftlabs": {"type": "http", "url": "https://qshiftlabs.com/mcp"}}}`.

Desktop apps that install MCP Bundles: download [`qshift_mcp.mcpb`](https://github.com/qshiftlabs/qshift/releases/latest/download/qshift_mcp.mcpb) and open it with the app. It holds qshift for Linux, macOS and Windows (amd64 and arm64) and needs no other install; it is listed in the signed `checksums.txt` like the archives.

Listed in the [official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.qshiftlabs/qshift) as `io.github.qshiftlabs/qshift`, and in the Glama MCP directory:

[![qshift MCP server](https://glama.ai/mcp/servers/qshiftlabs/qshift/badges/card.svg)](https://glama.ai/mcp/servers/qshiftlabs/qshift)

## Baseline: fail only on new findings

A project with many findings can still gate pull requests: record what is there today, commit the file, and let CI fail only when something new appears.

```
qshift scan . --write-baseline .qshift-baseline.json
qshift scan . --baseline .qshift-baseline.json --fail-on critical
```

A finding is known by its rule, its file and the line of code (spacing ignored), not by its line number, so it stays known when code above it moves; a changed line counts as new. Findings in the baseline still count for the grade and stay in every report, marked "in baseline" (SARIF `baselineState`). Write the file again when findings are fixed, so they cannot come back unnoticed. In the GitHub Action put `baseline:` in `.qshift.yml`, or pass `--baseline` in `args`.

## Suppressing a finding

Add a comment on the line or the line above:

```python
etag = hashlib.md5(body).hexdigest()  # qshift:ignore py-hashlib-md5 cache key only
```

Suppressed findings stay in the report with their reason, so a reviewer can see them. For a whole file or folder use `suppress` in the config file.

To accept a finding only for a while, add `until=YYYY-MM-DD` to the comment. It holds through that day; after it the finding counts again and the scan prints a warning with the file and line:

```nginx
ssl_protocols TLSv1.1 TLSv1.2;  # qshift:ignore conf-tls-old until=2027-06-30 old scanners at the plant
```

## Rules

Rules are YAML files in `rules/<language>/`, embedded in the binary. A rule fires when the file contains one of `requires_import` and a line matches one of `patterns` but none of `not_patterns`. Comment lines are skipped. `downgrade` lowers the level for a recognizable safe use: a `pattern` on the line (for example `usedforsecurity=False`) or a `function` pattern on the name of the Go function the line is in (a lookup key, checksum or ETag).

## Accuracy

On the weak cipher (CWE-327) and weak hash (CWE-328) test cases of the [OWASP Benchmark for Java 1.2](https://github.com/OWASP-Benchmark/BenchmarkJava), scored with its published answer key:

| Category | Vulnerable cases | Safe cases | Found | Missed | False alarms |
|---|---|---|---|---|---|
| Weak cipher | 130 | 116 | 130 | 0 | 0 |
| Weak hash | 129 | 107 | 129 | 0 | 0 |

That is 100% precision and 100% recall in both categories. The first run found 55% of the weak ciphers and 69% of the weak hashes with no false alarms; the misses were calls split over two lines and algorithm names read from a `.properties` file, which qshift now follows. The benchmark has no post-quantum cases: it measures how well qshift finds what is weak today, not the quantum-vulnerable findings. Run it yourself with `scripts/owasp-benchmark.sh` (needs Go, git and Python 3).

For the quantum-vulnerable findings there is no answer key, so we checked them by hand: 20 open-source projects in C, C#, Go, Java, JavaScript, Python and Rust (OpenSSH, SSH.NET, Bouncy Castle for C#, OpenIddict, Bitwarden server, Smallstep certificates, CIRCL, Gitea, Traefik, Vault, Keycloak, Spring Security, forge, jose, certbot, rustls, Vaultwarden and others), up to 8 random findings per project, 123 in all. The algorithm was right in all 123. 115 (93%) are real uses of RSA, ECC or Diffie-Hellman in the project's own code; the other 8 are in test code under folder names qshift does not know (`tap`, a test harness, a folder of test certificates). The first round found 81%: the misses were test and example folders (`regress`, `testhelpers`, `test-ca`, `examples`) and the classic half of hybrid schemes, which qshift now skips or reports as a note. This measures precision only: how many quantum-vulnerable uses qshift misses is not measured.

For recall there is now an answer key: the [QCI CBOM Benchmark](https://github.com/Quantum-Core-Institute-Inc/CBOM-Benchmark) 2.6.8, 410 known findings in Python, Java, Go, JavaScript/TypeScript, C and C# code, certificates, keys, configs and compiled files, scored from the CycloneDX CBOM a scanner writes. qshift 0.2.37 finds 356 of the 410 (87%) with no false alarms: 0 reports that match no finding, 0 on the files without crypto, and 0 post-quantum algorithms claimed where there are none. Most of what is left is by design:

| Group | Found |
|---|---|
| Direct uses (Tier 1) of quantum-vulnerable or broken crypto | 59 of 59 |
| Quantum-vulnerable public key (RSA, EC, DH, DSA, Ed25519, X25519), all tiers | 112 of 129 |
| Broken or weak (MD5, SHA-1, DES, 3DES, RC4, TEA, TLS 1.0/1.1, 3DES cipher suites), all tiers | 77 of 97 |
| Post-quantum (ML-KEM, ML-DSA, LMS, XMSS and hybrids) | 26 of 28 |
| Crypto that is fine to keep (AES, ChaCha20, HMAC, SHA-2, SHA-3, PBKDF2, TLS 1.2/1.3 suites), listed in the CBOM as inventory, not as findings | 141 of 144 |
| Compiled binaries and minified bundles (Tier 5), not scanned | 0 of 42 |

The first run (0.2.16, 141 of 410, 4 false alarms) showed what to fix, all in 0.2.17: Java ML-DSA was reported under the joint name "ML-KEM or ML-DSA", the OpenSSL name DES-CBC3-SHA as DES instead of 3DES, and weak cipher suites set in Go code (tls.Config CipherSuites) or with OpenSSL SSL_CTX_set_cipher_list in C were not reported at all. The CBOM now also lists the cipher suites of such a line under the TLS protocol. From 0.2.17 to 0.2.33 the count went from 153 to 161 through the rules for JWK key files, Kubernetes TLS secrets and Terraform key resources, and to 176 in 0.2.34: config lines that enable several key exchanges or TLS versions (an SSH `KexAlgorithms` list, an IKE proposal, `ssl_protocols TLSv1 TLSv1.1`) now give the CBOM one entry per algorithm instead of one group name, HAProxy `tune.ssl.default-dh-param 1024` and Spring Boot `enabled-protocols` are read, and LMS signatures from Mbed TLS count as post-quantum. 0.2.35 reaches 205: Java JKS and JCEKS keystores and truststores are opened for their certificates (private keys stay closed), certificates and public keys pasted into source files are read, LMS and XMSS keys and signatures (Java, Python, key files) count as post-quantum, Go `tls.X25519MLKEM768` and the other hybrid groups are graded, the CBOM lists hybrid key exchanges by name and names certificate signatures the JCA way (`SHA1withRSA`) so the hash shows, an algorithm or key size held in a constant of the same file is followed to the call that uses it, and renamed OpenSSH keys such as `deploy_id_ed25519` are read. A self-signed certificate with a SHA-1 signature is now listed as a note (`cert-sig-weak-hash-self`), since nothing checks a self-signed certificate's own signature. 0.2.36 reaches 232: hash and cipher functions passed around by name instead of called (`hashlib.md5` in a table, `MD5.Create` as a factory, `EVP_sha1` in a C struct, Go `crypto.SHA1` values), an algorithm passed through a small wrapper function or given as a parameter default in the same file, settings read from the environment with a weak default, hash setting constants such as `TOKEN_DIGEST = "sha1"`, key algorithms read from a Java `.properties` file, secp256k1 and brainpool key files, and copies of `sshd_config` under other names, whose classic host keys are listed as notes. 0.2.37 reaches 356: the CBOM now also lists the cryptography that is fine to keep, as inventory without a level (see Usage), which the benchmark counts; findings and grades did not change. Run it yourself: in the benchmark's `corpus/` folder run `qshift scan --format cbom . > qshift.cdx.json`, then `python tools/score.py qshift.cdx.json --exclude-custom`. For reference, the benchmark's own results table (testbench 2.6.7) lists QCI's own scanner at 79% found and 99.7% precision, a grep baseline at 67% and 62%, and cdxgen at 5% and 100%.

A second answer key with negative cases is [groundtruth-pqc](https://github.com/staraysiv/groundtruth-pqc) (commit `ad9c756`, 2026-12-19): 326 hand-labelled assets in small Python, Java, Go and C programs, sorted into direct uses, aliases (renamed imports), wrappers (crypto behind a helper) and runtime config, plus files that only mention crypto in comments or strings. It scores the CBOM per asset: same file, same algorithm family, line within one. qshift 0.2.65, the blind run before any change for this benchmark, scored 155 of 326 (48%) at 89% precision; 15 of its 20 false alarms had one cause, a finding named after its rule group ("ML-KEM-768/ML-DSA-65", "X25519/Ed25519") when the line itself shows which one it is. qshift 0.2.66 names the one algorithm the line shows, and has rules for BoringSSL's ML-KEM, ML-DSA, X-Wing and SLH-DSA functions, Bouncy Castle's lightweight ML-KEM, ML-DSA, digest and engine classes, liboqs-python, PyCryptodome hashes and Go `x/crypto/md4` and `blowfish`. With 0.2.67, which also follows Go import aliases and simple C defines and has rules for Go `x/crypto/ssh`, NaCl, CIRCL and Tink's ML-DSA, the scores are:

| Language | Precision | Recall | F1 |
|---|---|---|---|
| Python | 100% | 75% (51 of 68) | 86% |
| Java | 98% | 62% (49 of 79) | 76% |
| Go | 100% | 74% (52 of 70) | 85% |
| C | 97% | 62% (68 of 109) | 76% |

No false alarm on the negative cases, and the CBOM passes the benchmark's CycloneDX check. Most of what is missed is crypto that is fine to keep (AES, HMAC, SHA-2, key derivation) from libraries qshift has no inventory rules for yet (Mbed TLS, wolfCrypt, Spring Security), crypto reached through a wrapper or runtime config (a hash picked from a dispatch table, a key type read from the environment), and the X25519 half of hybrid key exchanges, which qshift lists as part of the hybrid. The table above is not a blind score: the naming fix and the new rules were made while looking at this corpus and its misses, so compare it with other tools with that in mind (0.2.65's blind F1 was 71% Python, 62% Java, 64% Go, 55% C). For reference, the benchmark's own leaderboard (v0.24) lists the best published F1 of the 13 scanners it runs, its regex baseline included, at 72% for Python, 67% Java, 66% Go and 59% C. Run it yourself: `qshift scan corpus --cbom qshift.cdx.json` in the benchmark folder, then `python3 -m scoring.gate qshift.cdx.json`.

A third one is [proofstein](https://github.com/proofstein/proofstein) (commit `1a2987c`, 2026-12-26): 393 planted uses in 17 small programs in 12 languages, sorted by how well they are hidden. Its maintainer also makes one of the tools it scores. The blind run of qshift 0.2.67 found 162 of 393 (41%) with no false alarm. After it qshift follows renamed imports in Java, Kotlin, C#, C++ and JavaScript (`import X as Y`, `using X = ...`, `import { createHash as h }`), finds PSA Crypto, Mbed TLS and Windows crypto calls in C files that include the library through a header of their own, and has rules for Android key store keys, Node and WebCrypto ML-KEM, ML-DSA and SLH-DSA, .NET SLH-DSA, LMS and XMSS from wolfCrypt and Botan, and Zig. That gives 221 of 393 (56%), again with no false alarm: 87% of the direct calls and 79% of the renamed imports. Most of what is left is on purpose: algorithm names in an application's own settings files (108), test keys, packages that are listed but never used, and `rand()` calls that make no key or token.

## Listed in

- [PQ Atlas](https://github.com/alpha-omega-security/pq-atlas) (OpenSSF Alpha-Omega), under Verification tools
- [Awesome PQC](https://github.com/AppliedPQC/awesome-pqc) (AppliedPQC)
- [Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.qshiftlabs/qshift) as `io.github.qshiftlabs/qshift`
- [Glama MCP directory](https://glama.ai/mcp/servers/qshiftlabs/qshift)
- [GitHub Marketplace](https://github.com/marketplace/actions/qshift-pqc-scan) as qshift PQC scan

## Build

```
go build ./cmd/qshift
go test ./...
```

Live TLS/SSH test servers for the probe are in `testdata/targets`.

Release archives: set `action/VERSION` to the new tag, commit, `git tag v0.2.0`, then `scripts/release.sh v0.2.0` builds every system into `dist/` with `qshift_v0.2.0.txt` and `checksums.txt` (`SIGN=1 scripts/release.sh v0.2.0 < seed` also writes `checksums.txt.sig`). It refuses a dirty tree, a HEAD that is not the tag, and an `action/VERSION` that names another release. It builds with the Go release in the `toolchain` line of `go.mod`, and archive contents and dates come from the commit, so the same commit gives byte-identical files. Upload everything in `dist/` to the release.

## License

Apache-2.0, see LICENSE.
