import { Hono } from "hono";
import type { AppEnv } from "../env";
import { isDev } from "../env";
import { handleEvent, verifySignature, type PaddleEvent } from "../lib/billing";
import { sha256 } from "../lib/crypto";
import { GitHubTokenError, useTokenOnce, verifyGitHubToken, verifyTrackerToken } from "../lib/github";
import { sendTrackerAlerts, setWeekly, stopFollow } from "../lib/follow";
import { maxCardBytes, storeCategoryCard, storeTrackerCard, storeTrackerResult } from "../lib/tracker";
import { maxBodyBytes, missingRepo, storeScan, UploadError, uploadsPerKeyPerHour, type UploadMeta } from "../lib/ingest";

/** reads the body but stops at max bytes, also when the client sends no Content-Length */
async function readLimitedBytes(req: Request, max: number): Promise<Uint8Array | null> {
  const reader = req.body?.getReader();
  if (!reader) return new Uint8Array();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel();
      return null;
    }
    parts.push(value);
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    all.set(p, at);
    at += p.byteLength;
  }
  return all;
}

async function readLimited(req: Request, max: number): Promise<string | null> {
  const b = await readLimitedBytes(req, max);
  return b === null ? null : new TextDecoder().decode(b);
}

export const apiRoutes = new Hono<AppEnv>();

//weekly results of public projects from the tracker workflow of this repo, sent with its GitHub token instead of a key
apiRoutes.post("/v1/tracker", async (c) => {
  const token = c.req.header("X-QShift-GitHub-Token");
  if (!token) return c.json({ error: "X-QShift-GitHub-Token is missing" }, 401);
  try {
    const run = await verifyTrackerToken(c.env, token.trim());
    if (!(await useTokenOnce(c.env, run))) return c.json({ error: "this GitHub token was already used" }, 400);
  } catch (e) {
    if (e instanceof GitHubTokenError) return c.json({ error: e.message }, e.status === 503 ? 503 : 401);
    throw e;
  }
  const text = await readLimited(c.req.raw, maxBodyBytes);
  if (text === null) return c.json({ error: `result is larger than ${maxBodyBytes / 1048576} MB` }, 413);
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return c.json({ error: "body is not valid JSON" }, 400);
  }
  try {
    const r = await storeTrackerResult(c.env, c.req.query("project") ?? "", c.req.query("commit") ?? "", body);
    if (r.alerts) c.executionCtx.waitUntil(sendTrackerAlerts(c.env));
    return c.json({ grade: r.grade }, 201);
  } catch (e) {
    if (e instanceof UploadError) return c.json({ error: e.message }, 400);
    throw e;
  }
});

//link preview image of a tracked project, drawn by the same workflow for the commit it scanned
apiRoutes.post("/v1/tracker/card", async (c) => {
  const token = c.req.header("X-QShift-GitHub-Token");
  if (!token) return c.json({ error: "X-QShift-GitHub-Token is missing" }, 401);
  try {
    const run = await verifyTrackerToken(c.env, token.trim());
    if (!(await useTokenOnce(c.env, run))) return c.json({ error: "this GitHub token was already used" }, 400);
  } catch (e) {
    if (e instanceof GitHubTokenError) return c.json({ error: e.message }, e.status === 503 ? 503 : 401);
    throw e;
  }
  const png = await readLimitedBytes(c.req.raw, maxCardBytes);
  if (png === null) return c.json({ error: `image is larger than ${maxCardBytes / 1024} KB` }, 413);
  try {
    const category = c.req.query("category");
    if (category) {
      await storeCategoryCard(c.env, category, png);
      return c.json({ ok: true }, 201);
    }
    await storeTrackerCard(c.env, c.req.query("project") ?? "", c.req.query("commit") ?? "", png);
    return c.json({ ok: true }, 201);
  } catch (e) {
    if (e instanceof UploadError) return c.json({ error: e.message }, 400);
    throw e;
  }
});

//one-click stop from the mail client (RFC 8058): no form origin, so it lives under /api
apiRoutes.post("/v1/follow/:id/stop", async (c) => {
  await stopFollow(c.env, c.req.param("id"));
  return c.body(null, 200);
});

apiRoutes.post("/v1/follow/:id/weekly-stop", async (c) => {
  await setWeekly(c.env, c.req.param("id"), false);
  return c.body(null, 200);
});

//Paddle Billing: subscription events for the Team plan, signed with PADDLE_WEBHOOK_SECRET
apiRoutes.post("/paddle/webhook", async (c) => {
  if (!c.env.PADDLE_WEBHOOK_SECRET) return c.json({ error: "billing is not set up" }, 503);
  const body = await readLimited(c.req.raw, 256 * 1024);
  if (body === null) return c.json({ error: "body too large" }, 413);
  if (!(await verifySignature(c.env.PADDLE_WEBHOOK_SECRET, c.req.header("Paddle-Signature") ?? "", body))) return c.json({ error: "bad signature" }, 401);
  let ev: PaddleEvent;
  try {
    ev = JSON.parse(body) as PaddleEvent;
    if (!ev || typeof ev !== "object") throw new Error();
  } catch {
    return c.json({ error: "body is not a JSON object" }, 400);
  }
  return c.json({ ok: true, result: await handleEvent(c.env, ev) });
});

// POST /api/v1/scans?repo=NAME&commit=SHA&branch=NAME, Authorization: Bearer qsk_..., body = qshift scan --format json
apiRoutes.post("/v1/scans", async (c) => {
  const auth = c.req.header("Authorization") ?? "";
  const key = /^Bearer (qsk_[A-Za-z0-9_-]{20,})$/.exec(auth)?.[1];
  if (!key) return c.json({ error: "missing upload key: send Authorization: Bearer qsk_..." }, 401);
  const row = await c.env.DB.prepare(
    `SELECT k.id, k.workspace_id, w.slug, w.disabled FROM upload_keys k JOIN workspaces w ON w.id = k.workspace_id
     WHERE k.key_hash = ? AND k.revoked_at IS NULL`,
  )
    .bind(await sha256(key))
    .first<{ id: string; workspace_id: string; slug: string; disabled: number }>();
  if (!row) return c.json({ error: "unknown or revoked upload key" }, 401);
  if (row.disabled) return c.json({ error: "this workspace is paused, contact support" }, 403);
  //a live site must sign every result; without the key it would hand out unsigned grades
  if (!c.env.SIGNING_KEY && !isDev(c.env)) {
    console.error("SIGNING_KEY is not set");
    return c.json({ error: "uploads are switched off on this server for now; try again later" }, 503);
  }

  const recent = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM scans WHERE key_id = ? AND created_at > ?").bind(row.id, Date.now() - 3600000).first<{ n: number }>();
  if ((recent?.n ?? 0) >= uploadsPerKeyPerHour) {
    c.header("Retry-After", "600");
    return c.json({ error: `this key sent ${uploadsPerKeyPerHour} results in the last hour; try again later` }, 429);
  }

  //the verified workflow names the repository through its GitHub token instead
  const ghToken = c.req.header("X-QShift-GitHub-Token");
  if (!ghToken && !c.req.query("repo")) return c.json({ error: missingRepo }, 400);

  const len = Number(c.req.header("Content-Length") ?? "0");
  if (len > maxBodyBytes) return c.json({ error: `result is larger than ${maxBodyBytes / 1048576} MB` }, 413);
  const text = await readLimited(c.req.raw, maxBodyBytes);
  if (text === null) return c.json({ error: `result is larger than ${maxBodyBytes / 1048576} MB` }, 413);
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return c.json({ error: "body is not valid JSON: upload the output of qshift scan --format json" }, 400);
  }

  let meta: UploadMeta = { repo: c.req.query("repo") ?? "", commit: c.req.query("commit") ?? "", branch: c.req.query("branch") ?? "", keyId: row.id };
  //sent by the verified scan workflow: repository, commit and branch then come from GitHub, not from the query
  if (ghToken) {
    try {
      const run = await verifyGitHubToken(c.env, ghToken.trim());
      if (!(await useTokenOnce(c.env, run))) return c.json({ error: "this GitHub token was already used for an upload" }, 400);
      meta = { repo: run.repository, commit: run.sha, branch: run.branch, keyId: row.id, assurance: "verified", sourceUrl: run.sourceUrl, runUrl: run.runUrl };
    } catch (e) {
      if (e instanceof GitHubTokenError) return c.json({ error: `not verified: ${e.message}` }, e.status);
      throw e;
    }
  }

  try {
    const res = await storeScan(c.env, row.workspace_id, meta, body);
    await c.env.DB.prepare("UPDATE upload_keys SET last_used_at = ? WHERE id = ?").bind(Date.now(), row.id).run();
    const site = c.env.APP_URL.replace(/\/$/, "");
    const out = {
      scanId: res.scanId,
      grade: res.grade,
      assurance: meta.assurance ?? "self-reported",
      profile: res.profile,
      counts: res.counts,
      url: `${site}/app/repos/${res.repoId}`,
      ...(res.checkCode ? { checkCode: res.checkCode, checkUrl: `${site}/verify?code=${res.checkCode}` } : {}),
    };
    if (res.duplicateOf) {
      const min = Math.max(1, Math.round((Date.now() - res.duplicateOf.createdAt) / 60000));
      return c.json({ ...out, duplicate: true, note: `the same result for this repository and commit arrived ${min} min ago; that scan is kept and no new one was stored` }, 200);
    }
    return c.json(out, 201);
  } catch (e) {
    if (e instanceof UploadError) return c.json({ error: e.message }, e.status);
    throw e;
  }
});

apiRoutes.all("*", (c) => c.json({ error: "not found" }, 404));
