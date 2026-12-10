# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem in qshift, the GitHub Action or qshiftlabs.com.

Report it privately instead, in one of two ways:

- On GitHub: **Security > Report a vulnerability** in this repository (private vulnerability reporting).
- By mail: hello@qshiftlabs.com, subject starting with `SECURITY`.

Include what you found, how to reproduce it, and the version (`qshift version`) or the page it concerns.

What happens next:

- We confirm we got the report within 3 working days.
- We tell you whether we see it as a vulnerability and what we plan to do, usually within 10 working days.
- We fix it in a new release and credit you in the release notes, unless you prefer not to be named.
- Please give us 90 days, or until a fix is released if that is sooner, before you publish details.

## Supported versions

Only the latest release gets security fixes. Releases are signed; see the README for how to verify a download.

## In scope

- The `qshift` command line tool and its rules
- The GitHub Action (`action.yml`, `action/`) and the reusable verified-scan workflow
- Release signing and the signed statements behind the readiness badges
- qshiftlabs.com and its API

A missed detection or a false alarm in a scan is not a security problem: please open a normal issue for those.
