import { Hono, type Context } from "hono";
import type { AppEnv, User } from "../env";
import { badgeDays, customers, expiringBadges, failedMails, health, healthProblems, kpis, recentChecks, recentScans, scansPerDay, stuckSignups, subscribers } from "../lib/admin";
import { trackedProjects } from "../lib/tracker";
import { payingTeams, planLabel } from "../lib/billing";
import { csvCell } from "../lib/csv";
import { sendMail } from "../lib/mail";
import { audit } from "../lib/session";
import { statsSummary } from "../lib/stats";
import { isAddress, normalizeOptout } from "../lib/optout";
import { activityView, customersView, customerView, optoutsView, scansView, subscribersView, todayView, visitorsView, type CustomerDetail } from "../views/admin";
import { messagePage } from "../views/public";

export const adminRoutes = new Hono<AppEnv>();

adminRoutes.use("*", async (c, next) => {
  const user = c.get("user");
  if (!user) return c.redirect("/login");
  if (!user.is_admin) return c.html(messagePage("Not allowed", "This part of the site is for the QShift Labs team.", { href: "/app", label: "Open my dashboard" }), 403);
  await next();
});

const flashes: Record<string, string> = {
  tips: "Setup tips sent.",
  reminders: "Reminders sent.",
  paused: "Workspace paused.",
  resumed: "Workspace turned back on.",
  optout: "Added to the list.",
  optin: "Taken off the list.",
};

async function ctx(c: Context<AppEnv>) {
  const [stuck, expiring, failed, h] = await Promise.all([stuckSignups(c.env), expiringBadges(c.env), failedMails(c.env), health(c.env, trackedProjects.length)]);
  const problems = healthProblems(h);
  return {
    c: { user: c.get("user") as User, attention: (stuck.length ? 1 : 0) + (expiring.length ? 1 : 0) + (failed ? 1 : 0) + problems.length, flash: flashes[c.req.query("done") ?? ""] },
    stuck,
    expiring,
    failed,
    health: h,
    problems,
  };
}

adminRoutes.get("/", async (c) => {
  const x = await ctx(c);
  const [k, days, recent, paying, s] = await Promise.all([kpis(c.env), scansPerDay(c.env), customers(c.env, "", 5), payingTeams(c.env), statsSummary(c.env)]);
  return c.html(todayView(x.c, { k, stuck: x.stuck, expiring: x.expiring, failed: x.failed, days, recent, paying, health: x.health, problems: x.problems, stats: s }));
});

adminRoutes.get("/visitors", async (c) => {
  const [x, s] = await Promise.all([ctx(c), statsSummary(c.env)]);
  return c.html(visitorsView(x.c, s));
});

adminRoutes.get("/customers", async (c) => {
  const x = await ctx(c);
  const q = (c.req.query("q") ?? "").trim().slice(0, 80);
  return c.html(customersView(x.c, await customers(c.env, q, 200), q));
});

adminRoutes.get("/customers.csv", async (c) => {
  const rows = await customers(c.env, "", 100000);
  const lines = [["name", "owner_email", "paused", "plan", "grade", "repos", "badges", "last_scan", "created"].join(",")];
  for (const r of rows) {
    lines.push(
      [r.name, r.owner_email, r.disabled ? "yes" : "no", planLabel(r.plan, r.sub_status), r.grade ?? "", r.repos, r.badges, r.last_scan ? new Date(r.last_scan).toISOString() : "", new Date(r.created_at).toISOString()]
        .map(csvCell)
        .join(","),
    );
  }
  c.header("Content-Type", "text/csv; charset=utf-8");
  c.header("Content-Disposition", `attachment; filename="qshift-customers-${new Date().toISOString().slice(0, 10)}.csv"`);
  return c.body(lines.join("\r\n") + "\r\n");
});

adminRoutes.get("/customers/:id", async (c) => {
  const x = await ctx(c);
  const id = c.req.param("id");
  const ws = await c.env.DB.prepare("SELECT id, slug, name, disabled, created_at, plan, sub_status, next_billed_at, cancel_at FROM workspaces WHERE id = ?").bind(id).first<CustomerDetail["ws"]>();
  if (!ws) return c.notFound();
  const [members, repos, events, servers] = await Promise.all([
    c.env.DB.prepare("SELECT u.email, u.name, m.role, u.last_login_at FROM members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = ? ORDER BY m.created_at")
      .bind(id)
      .all<CustomerDetail["members"][number]>(),
    c.env.DB.prepare(
      `SELECT r.id, r.name, r.public_badge, s.grade, s.created_at AS last_scan, s.critical, s.high, s.check_code FROM repos r
       LEFT JOIN scans s ON s.id = (SELECT id FROM scans WHERE repo_id = r.id ORDER BY created_at DESC LIMIT 1)
       WHERE r.workspace_id = ? ORDER BY r.name`,
    )
      .bind(id)
      .all<CustomerDetail["repos"][number]>(),
    c.env.DB.prepare(
      `SELECT at, action, target, detail FROM audit_log
       WHERE target = ? OR target IN (SELECT id FROM repos WHERE workspace_id = ?) OR actor_user_id IN (SELECT user_id FROM members WHERE workspace_id = ?)
       ORDER BY at DESC LIMIT 30`,
    )
      .bind(id, id, id)
      .all<CustomerDetail["events"][number]>(),
    c.env.DB.prepare("SELECT target, profile, grade, error, last_checked_at FROM servers WHERE workspace_id = ? ORDER BY target").bind(id).all<CustomerDetail["servers"][number]>(),
  ]);
  return c.html(customerView(x.c, { ws, members: members.results, repos: repos.results, events: events.results, servers: servers.results }));
});

adminRoutes.post("/customers/:id/pause", async (c) => {
  const paused = String((await c.req.parseBody()).paused) === "1" ? 1 : 0;
  const r = await c.env.DB.prepare("UPDATE workspaces SET disabled = ? WHERE id = ?").bind(paused, c.req.param("id")).run();
  if (!r.meta.changes) return c.notFound();
  await audit(c.env, c.get("user")!.id, paused ? "admin.pause" : "admin.resume", c.req.param("id"));
  return c.redirect(`/admin/customers/${c.req.param("id")}?done=${paused ? "paused" : "resumed"}`);
});

adminRoutes.post("/actions/setup-tips", async (c) => {
  const list = await stuckSignups(c.env);
  for (const s of list) {
    await sendMail(c.env, {
      to: s.email,
      kind: "setup_tips",
      subject: "Your first qshift scan takes two minutes",
      button: { label: "Create a key", url: `${c.env.APP_URL}/app/settings` },
      text: `Hi,\n\nyou signed up for QShift Labs but no scan has arrived yet. Here is the short way:\n\n1. Open ${c.env.APP_URL}/app/settings and press "Create key".\n2. Run qshift scan . --format json > qshift.json in your project.\n3. Copy the upload command shown on that page.\n\nYour grade and the list of what to fix appear right after.\n\nQShift Labs`,
    });
  }
  await audit(c.env, c.get("user")!.id, "admin.setup_tips", "", `${list.length} sent`);
  return c.redirect("/admin?done=tips");
});

adminRoutes.post("/actions/badge-reminders", async (c) => {
  const list = await expiringBadges(c.env);
  for (const b of list) {
    await sendMail(c.env, {
      to: b.email,
      kind: "badge_expiry",
      ref: b.repo_id,
      subject: `Your readiness badge for ${b.repo} expires soon`,
      button: { label: "Upload a new scan", url: `${c.env.APP_URL}/app/settings` },
      text: `Hi,\n\nthe PQC readiness badge of ${b.repo} turns grey ${badgeDays} days after its last scan, which is within a week. Run a new scan and upload it to keep it current:\n\n${c.env.APP_URL}/app/settings\n\nQShift Labs`,
    });
  }
  await audit(c.env, c.get("user")!.id, "admin.badge_reminders", "", `${list.length} sent`);
  return c.redirect("/admin?done=reminders");
});

async function optoutRows(c: Context<AppEnv>) {
  const r = await c.env.DB.prepare("SELECT value, note, created_at FROM optouts ORDER BY created_at DESC").all<{ value: string; note: string; created_at: number }>();
  return r.results;
}

adminRoutes.get("/optouts", async (c) => {
  const [x, rows] = await Promise.all([ctx(c), optoutRows(c)]);
  return c.html(optoutsView(x.c, rows));
});

adminRoutes.post("/optouts", async (c) => {
  const f = await c.req.parseBody();
  const raw = String(f.value ?? "").slice(0, 260);
  const note = String(f.note ?? "").trim().slice(0, 200);
  const value = normalizeOptout(raw);
  if (!value) {
    const [x, rows] = await Promise.all([ctx(c), optoutRows(c)]);
    return c.html(optoutsView(x.c, rows, "Enter a host name like example.com, an IP address or a range like 203.0.113.0/24.", raw, note), 400);
  }
  await c.env.DB.prepare("INSERT INTO optouts (value, note, created_at) VALUES (?, ?, ?) ON CONFLICT(value) DO UPDATE SET note = excluded.note").bind(value, note, Date.now()).run();
  //saved results of the name and its subdomains; results of a listed address are found by name only, so they age out
  if (!isAddress(value)) {
    await c.env.DB.prepare("DELETE FROM checks WHERE target LIKE ? ESCAPE '!' OR target LIKE ? ESCAPE '!'")
      .bind(`%://${like(value)}:%`, `%.${like(value)}:%`)
      .run();
  }
  await audit(c.env, c.get("user")!.id, "admin.optout", "", value);
  return c.redirect("/admin/optouts?done=optout");
});

adminRoutes.post("/optouts/remove", async (c) => {
  const value = String((await c.req.parseBody()).value ?? "");
  await c.env.DB.prepare("DELETE FROM optouts WHERE value = ?").bind(value).run();
  await audit(c.env, c.get("user")!.id, "admin.optin", "", value);
  return c.redirect("/admin/optouts?done=optin");
});

const like = (s: string) => s.replace(/[!%_]/g, "!$&");

adminRoutes.get("/scans", async (c) => {
  const failedOnly = c.req.query("show") === "failed";
  const [x, scans, checks] = await Promise.all([ctx(c), recentScans(c.env, 200), recentChecks(c.env, 500, failedOnly)]);
  return c.html(scansView(x.c, scans, checks, failedOnly));
});

adminRoutes.get("/subscribers", async (c) => {
  const [x, rows] = await Promise.all([ctx(c), subscribers(c.env)]);
  return c.html(subscribersView(x.c, rows));
});

adminRoutes.get("/subscribers.csv", async (c) => {
  const rows = await subscribers(c.env, 100000);
  const lines = [["email", "project", "mails", "confirmed", "since", "last_weekly"].join(",")];
  for (const r of rows) {
    lines.push(
      [r.email, r.project, r.weekly ? "weekly and grade changes" : "grade changes", r.confirmed_at ? "yes" : "no", new Date(r.created_at).toISOString().slice(0, 10), r.weekly_sent_at ? new Date(r.weekly_sent_at).toISOString().slice(0, 10) : ""]
        .map(csvCell)
        .join(","),
    );
  }
  c.header("Content-Type", "text/csv; charset=utf-8");
  c.header("Content-Disposition", `attachment; filename="qshift-subscribers-${new Date().toISOString().slice(0, 10)}.csv"`);
  return c.body(lines.join("\r\n") + "\r\n");
});

adminRoutes.get("/activity", async (c) => {
  const x = await ctx(c);
  const [mails, events] = await Promise.all([
    c.env.DB.prepare("SELECT to_addr, subject, status, created_at FROM mail_log ORDER BY created_at DESC LIMIT 50").all<{
      to_addr: string;
      subject: string;
      status: string;
      created_at: number;
    }>(),
    c.env.DB.prepare("SELECT a.at, u.email, a.action, a.target, a.detail FROM audit_log a LEFT JOIN users u ON u.id = a.actor_user_id ORDER BY a.at DESC LIMIT 50").all<{
      at: number;
      email: string | null;
      action: string;
      target: string;
      detail: string;
    }>(),
  ]);
  return c.html(activityView(x.c, mails.results, events.results));
});

