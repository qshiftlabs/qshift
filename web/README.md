# qshift web

The QShift Labs website: public pages, sign-in (GitHub, Google, email link), the customer dashboard, the admin area, the scan upload API and README badges. One Cloudflare Worker (Hono, server-rendered HTML) with a D1 database.

## Run locally

```
npm install
npm run dev          # http://<host>:8787, local D1 in $HOME/qshift-wrangler
npm run check        # type check and tests (run inside the Workers runtime)
```

`ENVIRONMENT=dev` (wrangler.jsonc) sends no mail: sign-in links appear on the page and at `/dev/mail`. Addresses in `ADMIN_EMAILS` get the admin area at `/admin`. `APP_URL` must be the address the browser uses, because forms are accepted only from that origin.

`node scripts/demo.mjs <APP_URL> <dir>` signs in demo users and uploads every `<repo>.json` in `<dir>` (output of `qshift scan --json`).

## Secrets

Set with `wrangler secret put` (or `.dev.vars` locally, not committed): `SIGNING_KEY`, `RESEND_API_KEY`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `PROBE_TOKEN`. A sign-in button only shows when its provider is configured.

`SIGNING_KEY` is a base64 32-byte seed for the ML-DSA-87 key that signs statements and the cancelled list (`head -c 32 /dev/urandom | base64`). Keep a copy offline: a new seed means a new key. After a rotation put the old public key (from `/.well-known/qshift-keys.json`) in `PAST_PUBLIC_KEYS`, comma separated, so statements it signed still check out until they expire. Outside dev, uploads are refused while `SIGNING_KEY` is missing.

The free server check (`/check`) needs `PROBE_URL` (https:// address of a `qshift serve`) and the secret `PROBE_TOKEN` (the same value as that service's `QSHIFT_PROBE_TOKEN`). Without them, or with a plain http:// address outside dev, the page says checks are not switched on. Results are kept in the `checks` table, reused for an hour per target and profile, at most 10 checks an hour per visitor (IPv6 counted by /64) and 300 in all.

## Team plan

Team is $49 a month per workspace, sold through Paddle Billing (merchant of record). It adds up to 10 people (owner invites by mail, the address joins when it signs in) and a daily check of up to 10 servers with alert mails.

Settings (vars or secrets): `PADDLE_ENV` (`sandbox` or `live`, sandbox when missing), `PADDLE_CLIENT_TOKEN` (public, for Paddle.js), `PADDLE_PRICE_ID` (the monthly $49 price), and the secrets `PADDLE_API_KEY` (customer portal sessions) and `PADDLE_WEBHOOK_SECRET`. Without `PADDLE_PRICE_ID` or `PADDLE_CLIENT_TOKEN` there is no upgrade button and pricing says to write to us. In Paddle, add a notification destination `APP_URL/api/paddle/webhook` for `subscription.created`, `subscription.activated`, `subscription.updated`, `subscription.canceled` and `subscription.past_due`, approve the site's domain, and set a default payment link. A workspace is Team while its subscription is active, trialing or past due; after that it is Free again: members and servers stay, new invites and the daily checks stop.

The hourly cron checks Team servers not checked for 20 hours, one after the other, oldest first, at most 60 per run and for about 10 minutes, so each server is checked once a day; then it sends at most one alert mail a day per workspace to all its members. Servers it did not reach stay first in line for the next run.

## Deploy

Production is Cloudflare Workers with D1, in its own Cloudflare account, deployed with wrangler from the build server, not from a developer machine. Once:

1. `wrangler login` (or `CLOUDFLARE_API_TOKEN` with Workers and D1 edit rights) on the build server.
2. `wrangler d1 create qshift` and put the `database_id` it prints into `wrangler.jsonc`.
3. Check the `vars` in `wrangler.jsonc`: `APP_URL` is the public address (https://, no trailing slash), `ENVIRONMENT` is `production`, `ADMIN_EMAILS` lists the team, `MAIL_FROM` is a sender verified at Resend. Never deploy with `ENVIRONMENT=dev`: it shows sign-in links on the page.
4. Set each secret above with `wrangler secret put NAME`. GitHub and Google OAuth apps need the callback `APP_URL/auth/github/callback` and `APP_URL/auth/google/callback`.
5. `PROBE_URL`: add it under `vars`, or as a secret.

Each release: `npm ci && npm run check && npm run deploy`. That copies the fonts into `public/fonts` (not in git), runs `wrangler d1 migrations apply qshift --remote` and then `wrangler deploy`. Migrations only add, so apply them before the new code goes live.

An hourly cron (`triggers` in `wrangler.jsonc`) checks the servers of Team workspaces; at 03:17 UTC the same run also deletes expired sessions, sign-in links after 2 days, server checks after 30 days, mail log after 180 days, server check history after 90 days and audit log after 2 years.

## Upload API

```
qshift scan . --format json > qshift.json
curl -fsS -X POST "$APP_URL/api/v1/scans?repo=NAME&commit=SHA&branch=BRANCH" \
  -H "Authorization: Bearer qsk_..." --data-binary @qshift.json
```

Upload keys are made on the Settings page; only their SHA-256 hash is stored. The answer is `{scanId, grade, profile, counts, url}`.

## Grades

`src/lib/grade.ts` repeats the scanner's grader (`internal/grade`): F for high findings on live servers, D for other weak findings, C for quantum-vulnerable public-key crypto, B for more than three medium findings, else A. Uploads are graded again here with the `profile` they carry (cnsa2 or nist), not trusted. `../testdata/grade/cases.json` is run by both test suites; change both implementations together.
