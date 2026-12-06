import { Hono } from "hono";
import { html } from "hono/html";
import type { AppEnv } from "../env";
import { isDev } from "../env";
import { ago, page, brand, themeToggle, fmtDate, siteUrl } from "../views/layout";
import { llmsTxt } from "../lib/llms";
import { badgeDays, dayMs } from "../lib/admin";
import { asAssurance, publicKeys, revocationList, verifyEnvelope } from "../lib/attest";
import { codePage, verifyPage, type CodeScan, type VerifyScan } from "../views/verify";
import { checkoutConfig } from "../lib/billing";
import { CheckError, loadCheck, runCheck } from "../lib/check";
import { parseProfile } from "../lib/grade";
import { parseCheckCode } from "../lib/crypto";
import { checkPage, checkResultPage } from "../views/check";
import { followActionPage, homePage, messagePage, pricingPage, type HomeLive } from "../views/public";
import { emailRe } from "./auth";
import { contactPage, privacyPage, refundsPage, termsPage } from "../views/legal";
import { confirmFollow, followOf, setWeekly, startFollow, stopFollow } from "../lib/follow";
import { categoryBySlug, categoryPages, hasCategoryCard, loadCategoryCard, loadCategorySummary, loadTrackedProject, loadTracker, loadTrackerCard, projectOf, trackedProjects } from "../lib/tracker";
import { gradeCounts, projectJson, trackedProjectPage, trackerCategoryPage, trackerFindingsPage, trackerJson, trackerPage } from "../views/tracker";
import { apiPage } from "../views/badges";
import { faqPage } from "../views/faq";
import { handshakePage } from "../views/handshake";
import { daysLeft, deadlines, deadlinesPage, whenText } from "../views/deadlines";
import { coinJson, coinOf, coins, maxCoinsPerCall } from "../lib/coins";
import { badgeSvg, gradeColor, greyBadge, iconSvg, trackerBadge } from "../lib/badge";
import { edgeCacheSeconds } from "../lib/edgecache";
import { loadSurvey } from "../lib/survey";
import { surveyJson, surveyPage } from "../views/survey";
import { checkJson, deadlinesJson } from "../lib/api";

const monthText = (m: string) => whenText(m);
//only an explicit ?profile= regrades; without it the check keeps the profile it was run with
const profileQuery = (q: string | undefined) => (q ? (parseProfile(q) ?? undefined) : undefined);

/** live figures for the home page */
export function homeLive(entries: Awaited<ReturnType<typeof loadTracker>>, survey: Awaited<ReturnType<typeof loadSurvey>>, now = Date.now()): HomeLive {
  const g = gradeCounts(entries);
  const today = new Date(now).toISOString().slice(0, 10);
  const next = deadlines.find((d) => d.date.length === 10 && d.date > today && d.kind !== "vendor goal");
  return {
    projects: { total: entries.length, graded: g.graded, ready: g.ready, weak: g.weak },
    sites: survey.latest
      ? { month: monthText(survey.latest.month), checked: survey.latest.s.all.checked, pq: survey.latest.s.all.pq, done: true }
      : survey.running
        ? { month: monthText(survey.running.month), checked: survey.partial?.all.checked ?? 0, pq: survey.partial?.all.pq ?? 0, done: false }
        : null,
    next: next ? { when: whenText(next.date), place: next.jurisdiction, days: daysLeft(next.date, now) } : null,
    deadlines: { count: deadlines.length, places: new Set(deadlines.filter((d) => d.kind !== "vendor goal").map((d) => d.jurisdiction)).size },
  };
}

export const publicRoutes = new Hono<AppEnv>();


publicRoutes.get("/", async (c) => {
  //the live row is extra: when the database is slow or down the page still opens without it
  const live = await Promise.all([loadTracker(c.env), loadSurvey(c.env)])
    .then(([entries, survey]) => homeLive(entries, survey))
    .catch((e) => {
      console.log(`home - live row skipped: ${e instanceof Error ? e.message : e}`);
      return undefined;
    });
  return c.html(homePage(live));
});
publicRoutes.get("/pricing", (c) => c.html(pricingPage(!!checkoutConfig(c.env))));
publicRoutes.get("/contact", (c) => c.html(contactPage()));
publicRoutes.get("/imprint", (c) => c.redirect("/contact", 301));
publicRoutes.get("/privacy", (c) => c.html(privacyPage()));
publicRoutes.get("/terms", (c) => c.html(termsPage()));
publicRoutes.get("/refunds", (c) => c.html(refundsPage()));
publicRoutes.get("/open-source", async (c) => {
  const [entries, card] = await Promise.all([loadTracker(c.env), hasCategoryCard(c.env, "all")]);
  return c.html(trackerPage(entries, await loadCategorySummary(c.env, entries), card));
});

const cardResponse = (png: Uint8Array, version: string) =>
  new Response(png.buffer as ArrayBuffer, { headers: { "Content-Type": "image/png", "Cache-Control": "public, max-age=3600", ETag: `"${version.slice(0, 16)}"` } });

publicRoutes.get("/open-source/card.png", async (c) => {
  const card = await loadCategoryCard(c.env, "all");
  return card ? cardResponse(card.png, card.commit_sha) : c.notFound();
});

publicRoutes.get("/open-source/:slug/card.png", async (c) => {
  const cp = categoryBySlug(c.req.param("slug"));
  const card = cp ? await loadCategoryCard(c.env, cp.id) : null;
  return card ? cardResponse(card.png, card.commit_sha) : c.notFound();
});
publicRoutes.get("/open-source.json", async (c) => {
  c.header("Access-Control-Allow-Origin", "*");
  return c.json(trackerJson(await loadTracker(c.env), c.env.APP_URL));
});
publicRoutes.get("/top-sites", async (c) => c.html(surveyPage(await loadSurvey(c.env))));
publicRoutes.get("/top-sites.json", async (c) => {
  c.header("Access-Control-Allow-Origin", "*");
  return c.json(surveyJson(await loadSurvey(c.env), c.env.APP_URL));
});
//following a project: confirm and stop pages show a button, so mail scanners that open links change nothing
publicRoutes.post("/open-source/:owner/:repo/follow", async (c) => {
  const form = await c.req.parseBody();
  const repo = `${c.req.param("owner")}/${c.req.param("repo")}`;
  const email = String(form.email ?? "").trim().toLowerCase();
  if (String(form.website ?? "")) return c.html(messagePage("Check your mail", "If the address is right, a mail with a confirm link is on its way."));
  if (!emailRe.test(email)) return c.html(messagePage("Check the address", "That email address does not look right.", { href: `/open-source/${repo}`, label: "Back to the project" }), 400);
  const r = await startFollow(c.env, repo, email, c.req.header("CF-Connecting-IP"), Date.now(), String(form.weekly ?? "") === "1");
  if (!r) return c.notFound();
  const back = { href: `/open-source/${r.project.repo}`, label: `Back to ${r.project.name}` };
  if (r.status === "limited") return c.html(messagePage("Too many requests", "Too many follow requests just now. Please try again in an hour.", back), 429);
  //an address that already follows gets the same answer, so the page does not tell who follows what
  return c.html(messagePage("Check your mail", `If ${email} does not follow ${r.project.name} yet, a confirm link is on its way. Nothing is sent before you confirm.`, back));
});

publicRoutes.get("/open-source/follow/:id", async (c) => {
  const f = await followOf(c.env, c.req.param("id"));
  if (!f) return c.html(messagePage("Link not valid", "This link is not valid any more. Ask again on the project page.", { href: "/open-source", label: "Open-source tracker" }), 404);
  return c.html(followActionPage(`Follow ${f.project.name}`, `Get a mail when the post-quantum readiness grade of ${f.project.name} changes.`, `/open-source/follow/${c.req.param("id")}`, "Confirm"));
});

publicRoutes.post("/open-source/follow/:id", async (c) => {
  const p = await confirmFollow(c.env, c.req.param("id"));
  if (!p) return c.html(messagePage("Link not valid", "This link is not valid any more. Ask again on the project page.", { href: "/open-source", label: "Open-source tracker" }), 404);
  const f = await followOf(c.env, c.req.param("id"));
  return c.html(
    messagePage("Following", `You will get a mail when the grade of ${p.name} changes${f?.weekly ? ", and a short summary in weeks when something in it changed" : ""}. Every mail has a link to stop them.`, { href: `/open-source/${p.repo}`, label: `Back to ${p.name}` }),
  );
});

publicRoutes.get("/open-source/follow/:id/weekly", async (c) => {
  const f = await followOf(c.env, c.req.param("id"));
  if (!f) return c.html(messagePage("Stopped", "This address no longer gets mails for this project."));
  return c.html(followActionPage("Stop the weekly summary", "No more weekly summaries for this address. Mails when a followed project changes grade stay on.", `/open-source/follow/${c.req.param("id")}/weekly`, "Stop the summary"));
});

publicRoutes.post("/open-source/follow/:id/weekly", async (c) => {
  await setWeekly(c.env, c.req.param("id"), false);
  return c.html(messagePage("Stopped", "No more weekly summaries. Mails when a followed project changes grade stay on.", { href: "/open-source", label: "Open-source tracker" }));
});

publicRoutes.get("/open-source/follow/:id/stop", async (c) => {
  const f = await followOf(c.env, c.req.param("id"));
  if (!f) return c.html(messagePage("Stopped", "This address no longer gets mails for this project."));
  return c.html(followActionPage(`Stop mails about ${f.project.name}`, `No more mails when ${f.project.name} changes grade.`, `/open-source/follow/${c.req.param("id")}/stop`, "Stop the mails"));
});

publicRoutes.post("/open-source/follow/:id/stop", async (c) => {
  const p = await stopFollow(c.env, c.req.param("id"));
  return c.html(messagePage("Stopped", p ? `No more mails about ${p.name}.` : "This address no longer gets mails for this project.", { href: "/open-source", label: "Open-source tracker" }));
});

publicRoutes.get("/open-source/findings", async (c) => {
  const [entries, card] = await Promise.all([loadTracker(c.env), hasCategoryCard(c.env, "all")]);
  const cats = await Promise.all(
    categoryPages.map(async (cp) => {
      const list = entries.filter((e) => e.category === cp.id);
      return { cp, entries: list, sum: await loadCategorySummary(c.env, list) };
    }),
  );
  return c.html(trackerFindingsPage(entries, await loadCategorySummary(c.env, entries), cats, card));
});

publicRoutes.get("/open-source/:slug", async (c) => {
  const cp = categoryBySlug(c.req.param("slug"));
  if (!cp) return c.notFound();
  const entries = (await loadTracker(c.env)).filter((e) => e.category === cp.id);
  const [sum, card] = await Promise.all([loadCategorySummary(c.env, entries), hasCategoryCard(c.env, cp.id)]);
  return c.html(trackerCategoryPage(cp, entries, sum, card));
});

publicRoutes.get("/open-source/:owner/:repo/card.png", async (c) => {
  const card = await loadTrackerCard(c.env, `${c.req.param("owner")}/${c.req.param("repo")}`);
  if (!card) return c.notFound();
  return c.body(card.png.buffer as ArrayBuffer, 200, { "Content-Type": "image/png", "Cache-Control": "public, max-age=3600", ETag: `"${card.commit_sha.slice(0, 16)}"` });
});

//badges and data of tracker projects for other sites: free, no key, the same for every caller
publicRoutes.get("/open-source/:owner/:repo/badge.svg", async (c) => {
  const repo = `${c.req.param("owner")}/${c.req.param("repo")}`;
  const p = projectOf(repo);
  if (!p) return c.notFound();
  const b = trackerBadge((await loadTracker(c.env)).find((e) => e.repo === p.repo));
  c.header("Content-Type", "image/svg+xml; charset=utf-8");
  c.header("Cache-Control", `public, max-age=${edgeCacheSeconds}`);
  c.header("Access-Control-Allow-Origin", "*");
  return c.body(c.req.query("style") === "icon" ? iconSvg(b.short, b.color, b.title) : badgeSvg("PQC readiness", b.value, b.color, b.title));
});

publicRoutes.get("/api/v1/projects", async (c) => {
  c.header("Access-Control-Allow-Origin", "*");
  const cat = (c.req.query("category") ?? "").toLowerCase();
  const cp = cat ? categoryPages.find((x) => x.id === cat || x.slug === cat) : undefined;
  if (cat && !cp) return c.json({ error: "unknown category", categories: categoryPages.map((x) => x.id), docs: `${siteUrl}/api` }, 400);
  const all = await loadTracker(c.env);
  return c.json({ docs: `${siteUrl}/api`, ...trackerJson(cp ? all.filter((e) => e.category === cp.id) : all, c.env.APP_URL) });
});

publicRoutes.get("/api/v1/deadlines", (c) => {
  c.header("Access-Control-Allow-Origin", "*");
  const q = c.req.query();
  return c.json({ docs: `${siteUrl}/api`, ...deadlinesJson({ place: q.place, kind: q.kind, from: q.from, to: q.to }, c.env.APP_URL) });
});

publicRoutes.get("/api/v1/top-sites", async (c) => {
  c.header("Access-Control-Allow-Origin", "*");
  return c.json({ docs: `${siteUrl}/api`, ...surveyJson(await loadSurvey(c.env), c.env.APP_URL) });
});

//server check as JSON: runs it, or gives the result of the last hour; same limits as the page
publicRoutes.get("/api/v1/check", async (c) => {
  c.header("Cache-Control", "no-store");
  //a new check runs only from scripts and CI, never from another site's page in a visitor's browser
  const origin = c.req.header("Origin");
  const site = c.req.header("Sec-Fetch-Site");
  if ((origin && origin !== new URL(c.env.APP_URL).origin) || site === "cross-site" || site === "same-site")
    return c.json({ error: "start a check from a script, CI or the check page; reading a finished check (/api/v1/checks/ID) works from any page", docs: `${siteUrl}/api` }, 403);
  const target = (c.req.query("target") ?? "").slice(0, 300);
  if (!target) return c.json({ error: "add ?target=example.com", docs: `${siteUrl}/api` }, 400);
  try {
    const id = await runCheck(c.env, target, c.req.query("profile") ?? "cnsa2", c.req.header("CF-Connecting-IP") ?? "local");
    const v = await loadCheck(c.env, id);
    if (!v) return c.json({ error: "the check did not finish, try again in a minute", docs: `${siteUrl}/api` }, 502);
    return c.json({ docs: `${siteUrl}/api`, ...checkJson(v, c.env.APP_URL) });
  } catch (e) {
    if (!(e instanceof CheckError)) throw e;
    return c.json({ error: e.message, docs: `${siteUrl}/api` }, e.status as 400);
  }
});

publicRoutes.get("/api/v1/checks/:id{[0-9a-f-]{36}}", async (c) => {
  c.header("Access-Control-Allow-Origin", "*");
  const v = await loadCheck(c.env, c.req.param("id"), profileQuery(c.req.query("profile")));
  if (!v) return c.json({ error: "no such check", docs: `${siteUrl}/api` }, 404);
  return c.json({ docs: `${siteUrl}/api`, ...checkJson(v, c.env.APP_URL) });
});

publicRoutes.get("/api/v1/projects/:owner/:repo", async (c) => {
  c.header("Access-Control-Allow-Origin", "*");
  const p = projectOf(`${c.req.param("owner")}/${c.req.param("repo")}`);
  const e = p && (await loadTracker(c.env)).find((x) => x.repo === p.repo);
  if (!e) return c.json({ error: "not tracked", list: `${siteUrl}/api/v1/projects`, docs: `${siteUrl}/api` }, 404);
  return c.json({ docs: `${siteUrl}/api`, ...projectJson(e, c.env.APP_URL), recentGrades: e.history });
});

//coins: the grade of a coin is the grade of its main node software
publicRoutes.get("/coins/:id/badge.svg", async (c) => {
  const coin = coinOf(c.req.param("id"));
  if (!coin) return c.notFound();
  const b = trackerBadge((await loadTracker(c.env)).find((e) => e.repo === coin.clients[0]), Date.now(), `${coin.name} (${coin.symbol})`);
  c.header("Content-Type", "image/svg+xml; charset=utf-8");
  c.header("Cache-Control", `public, max-age=${edgeCacheSeconds}`);
  c.header("Access-Control-Allow-Origin", "*");
  return c.body(c.req.query("style") === "icon" ? iconSvg(b.short, b.color, b.title) : badgeSvg("PQC readiness", b.value, b.color, b.title));
});

publicRoutes.get("/api/v1/coins", async (c) => {
  c.header("Access-Control-Allow-Origin", "*");
  const ids = (c.req.query("ids") ?? "").split(",").map((x) => x.trim()).filter(Boolean);
  if (ids.length > maxCoinsPerCall) return c.json({ error: `at most ${maxCoinsPerCall} ids per call` }, 400);
  const entries = await loadTracker(c.env);
  const picked = ids.length ? ids.map((id) => ({ id, coin: coinOf(id) })) : coins.map((coin) => ({ id: coin.symbol, coin }));
  return c.json({
    docs: `${siteUrl}/api`,
    coins: picked.filter((x) => x.coin).map((x) => coinJson(x.coin!, entries, c.env.APP_URL)),
    ...(picked.some((x) => !x.coin) ? { notTracked: picked.filter((x) => !x.coin).map((x) => x.id) } : {}),
  });
});

publicRoutes.get("/api/v1/coins/:id", async (c) => {
  c.header("Access-Control-Allow-Origin", "*");
  const coin = coinOf(c.req.param("id"));
  if (!coin) return c.json({ error: "not tracked", list: `${siteUrl}/api/v1/coins`, docs: `${siteUrl}/api` }, 404);
  return c.json({ docs: `${siteUrl}/api`, ...coinJson(coin, await loadTracker(c.env), c.env.APP_URL) });
});

publicRoutes.get("/api", async (c) => c.html(apiPage(await loadTracker(c.env))));
publicRoutes.get("/badges", (c) => c.redirect("/api", 301));
publicRoutes.get("/faq", (c) => c.html(faqPage()));
publicRoutes.get("/tools/handshake-size", (c) => c.html(handshakePage()));
publicRoutes.get("/deadlines", (c) => c.html(deadlinesPage()));

publicRoutes.get("/open-source/:owner/:repo", async (c) => {
  const d = await loadTrackedProject(c.env, `${c.req.param("owner")}/${c.req.param("repo")}`);
  if (!d) return c.notFound();
  return c.html(trackedProjectPage(d));
});

//free server check
publicRoutes.get("/check", (c) => c.html(checkPage()));

//Cloudflare puts its content signals in front of this
//instructions for AI coding tools (llmstxt.org)
publicRoutes.get("/llms.txt", (c) => {
  c.header("Cache-Control", "public, max-age=3600");
  return c.text(llmsTxt(siteUrl));
});

publicRoutes.get("/robots.txt", (c) =>
  c.text(`User-agent: *\nAllow: /\nDisallow: /app\nDisallow: /auth\nDisallow: /dev\nDisallow: /api/v1/check\n\nSitemap: ${siteUrl}/sitemap.xml\n`),
);

const sitemapPages = ["/", "/check", "/open-source", "/open-source/findings", "/api", "/faq", "/deadlines", "/tools/handshake-size", "/top-sites", "/verify", "/pricing", "/contact", "/privacy", "/terms", "/refunds"];

publicRoutes.get("/sitemap.xml", async (c) => {
  const badges = await c.env.DB.prepare(
    "SELECT w.slug, r.name FROM repos r JOIN workspaces w ON w.id = r.workspace_id WHERE r.public_badge = 1 AND w.disabled = 0 ORDER BY w.slug, r.name LIMIT 5000",
  ).all<{ slug: string; name: string }>();
  const paths = [...sitemapPages, ...categoryPages.map((c) => `/open-source/${c.slug}`), ...trackedProjects.map((p) => `/open-source/${p.repo}`), ...badges.results.map((b) => `/v/${b.slug}/${b.name}`)];
  const esc = (u: string) => u.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  const body = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${paths.map((p) => `<url><loc>${esc(siteUrl + p)}</loc></url>`).join("\n")}\n</urlset>\n`;
  return c.body(body, 200, { "Content-Type": "application/xml; charset=utf-8", "Cache-Control": "public, max-age=3600" });
});
publicRoutes.post("/check", async (c) => {
  const f = await c.req.parseBody();
  const target = typeof f.target === "string" ? f.target.slice(0, 300) : "";
  const profile = typeof f.profile === "string" ? f.profile : "";
  try {
    const id = await runCheck(c.env, target, profile, c.req.header("CF-Connecting-IP") ?? "local");
    return c.redirect(`/check/${id}`, 303);
  } catch (e) {
    if (!(e instanceof CheckError)) throw e;
    return c.html(checkPage({ value: target, error: e.message }), e.status as 400);
  }
});
publicRoutes.get("/check/:id{[0-9a-f-]{36}}", async (c) => {
  const v = await loadCheck(c.env, c.req.param("id"), profileQuery(c.req.query("profile")));
  if (!v) return c.notFound();
  c.header("X-Robots-Tag", "noindex");
  return c.html(checkResultPage(v, c.env.APP_URL.replace(/\/$/, "")));
});

//public keys that sign readiness statements
publicRoutes.get("/.well-known/qshift-keys.json", async (c) => {
  c.header("Cache-Control", "public, max-age=3600");
  return c.json({ issuer: "QShift Labs", keys: await publicKeys(c.env) });
});

//signed list of cancelled statements, read by qshift verify
publicRoutes.get("/.well-known/qshift-revoked.json", async (c) => {
  const list = await revocationList(c.env);
  if (!list) return c.notFound();
  c.header("Content-Type", "application/json; charset=utf-8");
  c.header("Cache-Control", "public, max-age=300");
  return c.body(list);
});

//check code page: a code stands for one signed scan, whether or not the repo has a public badge
publicRoutes.get("/verify", async (c) => {
  c.header("Cache-Control", "no-store");
  const raw = (c.req.query("code") ?? "").trim();
  if (!raw) return c.html(codePage());
  const code = parseCheckCode(raw);
  if (!code) return c.html(codePage({ value: raw.slice(0, 20), error: "A check code looks like QS-7F3K-9P2M: QS, then 8 letters and digits." }), 400);
  const scan = await c.env.DB.prepare(
    `SELECT s.id, s.grade, s.created_at, s.commit_sha, s.branch, s.statement, s.revoked_at, s.assurance, s.source_url, s.check_code, s.profile, s.files,
     s.excluded, s.level_changes, r.name AS repo, r.public_badge, w.slug,
     EXISTS (SELECT 1 FROM scans n WHERE n.repo_id = s.repo_id AND n.created_at > s.created_at) AS newer
     FROM scans s JOIN repos r ON r.id = s.repo_id JOIN workspaces w ON w.id = s.workspace_id
     WHERE s.check_code = ? AND w.disabled = 0`,
  )
    .bind(code)
    .first<CodeScan>();
  if (!scan?.statement) {
    const gone = await c.env.DB.prepare("SELECT revoked_at FROM deleted_statements WHERE check_code = ?").bind(code).first<{ revoked_at: number }>();
    if (gone) return c.html(codePage({ value: code, error: `Not valid: this grade was cancelled on ${fmtDate(gone.revoked_at)}, when its owner deleted it.` }), 410);
    return c.html(codePage({ value: code, error: "No grade has this code. Check it for typos, or ask the owner for the code again." }), 404);
  }
  return c.html(codePage({ value: code, scan, check: await verifyEnvelope(c.env, scan.statement) }));
});

//verify page and signed statement of the latest scan, only for repos with a public badge
publicRoutes.get("/v/:slug/:repo{.+}", async (c) => {
  const raw = c.req.param("repo");
  const wantJson = raw.endsWith(".json");
  const repo = wantJson ? raw.slice(0, -5) : raw;
  const scans = await c.env.DB.prepare(
    `SELECT s.id, s.grade, s.created_at, s.commit_sha, s.branch, s.statement, s.revoked_at, s.assurance, s.source_url, s.check_code FROM workspaces w JOIN repos r ON r.workspace_id = w.id
     JOIN scans s ON s.repo_id = r.id
     WHERE w.slug = ? AND r.name = ? AND r.public_badge = 1 AND w.disabled = 0
     ORDER BY s.created_at DESC LIMIT 12`,
  )
    .bind(c.req.param("slug"), repo)
    .all<VerifyScan>();
  const last = scans.results[0];
  if (!last) return c.notFound();
  if (wantJson) {
    if (!last.statement) return c.notFound();
    c.header("Content-Type", "application/json; charset=utf-8");
    c.header("Content-Disposition", `attachment; filename="qshift-statement-${repo.replace(/[^A-Za-z0-9._-]/g, "_")}.json"`);
    c.header("Cache-Control", "no-store");
    return c.body(last.statement);
  }
  const check = last.statement ? await verifyEnvelope(c.env, last.statement) : null;
  c.header("Cache-Control", "no-store");
  return c.html(verifyPage(c.env.APP_URL, c.req.param("slug"), repo, scans.results, check));
});


//public readiness badge, only for repos whose owner switched it on
publicRoutes.get("/badge/:slug/:repo{.+\\.svg}", async (c) => {
  const repo = c.req.param("repo").replace(/\.svg$/, "");
  const row = await c.env.DB.prepare(
    `SELECT s.grade, s.created_at, s.revoked_at, s.assurance FROM workspaces w JOIN repos r ON r.workspace_id = w.id
     JOIN scans s ON s.repo_id = r.id
     WHERE w.slug = ? AND r.name = ? AND r.public_badge = 1 AND w.disabled = 0
     ORDER BY s.created_at DESC LIMIT 1`,
  )
    .bind(c.req.param("slug"), repo)
    .first<{ grade: string; created_at: number; revoked_at: number | null; assurance: string }>();
  let value = "unknown";
  let color = greyBadge;
  if (row?.revoked_at) {
    value = "cancelled";
  } else if (row && Date.now() - row.created_at < badgeDays * dayMs) {
    //the same grade, but the badge says who ran the scan
    value = `${row.grade} ${asAssurance(row.assurance)}`;
    color = gradeColor[row.grade] ?? color;
  } else if (row) {
    value = "expired";
  }
  c.header("Content-Type", "image/svg+xml; charset=utf-8");
  c.header("Cache-Control", "public, max-age=300");
  return c.body(badgeSvg("PQC readiness", value, color));
});


//test server only: mails that would have been sent, and only to test addresses, so the page hands
//nobody a working sign-in link for a real person's account
publicRoutes.get("/dev/mail", async (c) => {
  if (!isDev(c.env)) return c.notFound();
  const rows = await c.env.DB.prepare(
    "SELECT to_addr, subject, body, status, created_at FROM mail_log WHERE lower(to_addr) LIKE '%@example.com' OR lower(to_addr) LIKE '%@qshift.test' ORDER BY created_at DESC LIMIT 30",
  ).all<{
    to_addr: string;
    subject: string;
    body: string;
    status: string;
    created_at: number;
  }>();
  return c.html(
    page(
      "Test mailbox",
      html`<main class="wrap devmail"><div class="auth-top">${brand()}${themeToggle()}</div><h1>Test mailbox</h1>
<p class="muted">Only on the test server. Mails are logged here instead of being sent. Only mails to addresses ending in @example.com or @qshift.test are shown.</p>
${rows.results.map((m) => html`<section class="panel"><b>${m.subject}</b><p class="muted">To ${m.to_addr}, ${ago(m.created_at)}, ${m.status}</p><pre>${m.body}</pre></section>`)}
</main>`,
      { bodyClass: "site", meta: { noindex: true } },
    ),
  );
});

