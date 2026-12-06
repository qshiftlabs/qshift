import { verifiedWorkflowTag } from "./github";

/** prompts the home page offers to paste into an AI coding tool; {url} is the llms.txt address */
export const aiPrompts = [
  { label: "Scan my code", text: "Check this repository for cryptography that quantum computers will break, using qshift, and tell me what to fix first. How to use qshift: {url}" },
  { label: "Check my server", text: "Use qshift to check whether example.com is ready for post-quantum TLS and explain the result. How to use qshift: {url}" },
  { label: "Fix it", text: "Run qshift on this repository and fix what is weak today, one change at a time, and ask me before changing anything other systems depend on. How to use qshift: {url}" },
];

/** instructions for AI coding tools, served as /llms.txt (llmstxt.org format) */
export function llmsTxt(appUrl: string): string {
  const site = appUrl.replace(/\/$/, "");
  const v = verifiedWorkflowTag;
  return `# qshift

> qshift is a free, open-source command line scanner (Apache-2.0) that finds cryptography a quantum computer will break (RSA, elliptic curves, Diffie-Hellman) and cryptography that is weak today (MD5, SHA-1, DES, RC4, old TLS, short keys) in source code, dependencies, certificates, keys, server config files and live TLS and SSH servers. It grades the result from A+ to F against NSA CNSA 2.0 (default), NIST IR 8547 or the EU ECCG ACM 3.0 list, and names the replacement for every finding. Made by QShift Labs (${site}).

This file tells an AI coding tool how to use qshift for its user. Everything below runs on the user's computer; nothing is sent anywhere unless the user asks for an upload.

## Install

Check first: \`qshift version\`. If it is missing, download the latest release for the user's system from GitHub and put the binary on the PATH (or run it from where it was unpacked):

- Linux / macOS: https://github.com/qshiftlabs/qshift/releases/latest/download/qshift_OS_ARCH.tar.gz with OS = linux or darwin, ARCH = amd64 or arm64; unpack with \`tar -xzf FILE qshift\`
- Windows: https://github.com/qshiftlabs/qshift/releases/latest/download/qshift_windows_ARCH.zip (qshift.exe inside)
- With Go 1.27 or newer: \`go install github.com/qshiftlabs/qshift/cmd/qshift@latest\`
- Check a download: \`checksums.txt\` from the same release (sha256), or \`qshift verify checksums.txt.sig\` with a qshift already installed

## Scan a project

\`\`\`
qshift scan .                  # text report with a grade and a fix for each finding
qshift scan . --format json    # the same as JSON: findings[] with ruleId, level, algorithm, purpose, location.path, location.line, fix
qshift scan . --profile nist   # or eu; default cnsa2
qshift scan . --staged         # only files staged for the next commit
qshift explain RULE-ID         # what a finding means and how to fix it, with an example
\`\`\`

Exit code 0 = done, 1 = findings at or above --fail-on, 2 = error. Test and example folders, vendor and node_modules are skipped by default (--tests shows test and example code without grading it).

## Read the result and decide what to do first

- high = weak today, without any quantum computer: fix these first.
- critical = quantum-vulnerable. "key exchange" findings come before "signature" ones: data recorded today can be decrypted once a quantum computer exists, while a signature can only be forged from then on.
- "waiting on" = nobody can fix it yet (for example certificates from public certificate authorities); not in the grade, nothing to change.
- medium = post-quantum or strong already, but below the chosen profile (for example ML-KEM-768 under CNSA 2.0, which wants ML-KEM-1024).
- info and ok = notes and good uses; nothing to do.

## How to fix

- Follow the \`fix\` text of each finding; \`qshift explain RULE-ID\` has a longer example.
- Key exchange: hybrid ML-KEM (X25519MLKEM768 in TLS, mlkem768x25519-sha256 in OpenSSH); usually a library or config upgrade, not new code.
- Signatures: ML-DSA (ML-DSA-87 for CNSA 2.0) where both sides support it; otherwise keep RSA or ECDSA and make keys easy to replace.
- Hashes and ciphers: SHA-384 or SHA-512, AES-256-GCM.
- Changing an algorithm can break other systems that talk to this code (clients, stored data, tokens, certificates). Ask the user before changing anything another system depends on, and run the tests after each change.
- A finding that is fine where it is (for example MD5 as a cache key) is kept out of the grade with a comment on its line: \`qshift:ignore RULE-ID reason\`.
- Run \`qshift scan .\` again afterwards and report the new grade.

## Check a live server

\`\`\`
qshift probe example.com            # TLS on 443
qshift probe ssh://example.com      # SSH
qshift probe smtp://mail.example.com  # mail through STARTTLS; also imap://, pop3://
\`\`\`

Without installing anything, the user can also open ${site}/check and enter the host name.

## Keep it connected (MCP)

\`qshift mcp\` is a Model Context Protocol server on stdin and stdout with the tools scan, explain and probe. It writes no files. Configuration: \`{"mcpServers": {"qshift": {"command": "qshift", "args": ["mcp"]}}}\`

## Run it on every push (GitHub Action)

\`\`\`yaml
- uses: actions/checkout@v5
- uses: qshiftlabs/qshift@${v}
  with:
    fail-on: high
\`\`\`

## Grades of open-source projects

The tracker at ${site}/open-source scans well-known open-source projects every week. \`${site}/api/v1/projects/OWNER/REPO\` answers one project as JSON (grade, counts, scan date, page, badge); \`${site}/api/v1/projects\` lists all. By coin: \`${site}/api/v1/coins/BTC\` (symbol or CoinGecko id; \`${site}/api/v1/coins?ids=BTC,ETH\` for several). Badges: \`${site}/open-source/OWNER/REPO/badge.svg\` and \`${site}/coins/BTC/badge.svg\` (\`?style=icon\` for a small grade icon). Free, no key; details at ${site}/api. Common questions: ${site}/faq. Post-quantum deadlines by country and vendor, each with its source: ${site}/deadlines, as JSON at \`${site}/api/v1/deadlines\` (\`?place=EU,DE\`, \`&kind=requirement\`, \`&from=2027-01-01&to=2030\`). A server check as JSON: \`${site}/api/v1/check?target=example.com\` (also ssh:// and mail servers; up to 10 new checks an hour). Top websites statistics: \`${site}/api/v1/top-sites\`. How big a TLS handshake gets with post-quantum keys: ${site}/tools/handshake-size.

## Do not

- Do not upload results to ${site} unless the user asks for it (it needs their API key and sends the findings, file paths and code lines).
- Do not call qshift certified, a certification, "quantum safe" or proof of compliance: it is a scanner that reports what it finds in the code it was given.

## Links

- [README and all flags](https://github.com/qshiftlabs/qshift#readme)
- [Releases](https://github.com/qshiftlabs/qshift/releases)
- [Free server check](${site}/check)
- [Open-source tracker: grades of well-known open-source projects](${site}/open-source)
`;
}
