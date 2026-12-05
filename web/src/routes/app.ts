import { Hono, type Context } from "hono";
import type { AppEnv, User, Workspace } from "../env";
import { newId, randomToken, sha256 } from "../lib/crypto";
import { overview, repoDetail } from "../lib/queries";
import { audit, createWorkspace, endSession, inviteDays, loadWorkspace, pickWorkspace } from "../lib/session";
import { keepDeletedStatements } from "../lib/attest";
import { dayMs } from "../lib/admin";
import { checkoutConfig, isTeam, maxMembers, maxServers, portalUrl, subscriptionOf, teamStatuses } from "../lib/billing";
import { CheckError, parseTarget } from "../lib/check";
import { parseProfile } from "../lib/grade";
import { sendMail } from "../lib/mail";
import { checkServer, manualPerHour, type ServerRow } from "../lib/monitor";
import { emailRe } from "./auth";
import { addRepoView, overviewView, repoView, reportView, reposView, settingsView, type KeyRow } from "../views/app";
import { serversView, type ServerItem } from "../views/team";
import { messagePage } from "../views/public";
import { loadPack, packFileName, planCsv, questionnaireText, readme, cbomOf, statementFile } from "../lib/pack";
import { packView, reportHtml } from "../views/pack";
import { zip, type ZipEntry } from "../lib/zip";

export const appRoutes = new Hono<AppEnv>();

export const maxKeys = 20;
export const keysPerDay = 10;

appRoutes.use("*", async (c, next) => {
  const user = c.get("user");
  if (!user) return c.redirect("/login");
  //someone who left or was removed from their only workspace gets a fresh one of their own
  if (!c.get("workspace")) {
    await createWorkspace(c.env, user.id, user.name || user.email.split("@")[0] || "My workspace");
    c.set("workspace", await loadWorkspace(c.env, user.id));
    if (!c.get("workspace")) return c.html(messagePage("No workspace", "Your account is not part of a workspace. Contact us and we will fix it."), 403);
  }
  if (checkoutConfig(c.env)) c.set("paddle", true);
  await next();
});

const ctx = (c: Context<AppEnv>, flash?: string) => ({
  user: c.get("user") as User,
  ws: c.get("workspace") as Workspace,
  appUrl: c.env.APP_URL,
  flash,
  checkout: checkoutConfig(c.env),
});

const flashes: Record<string, string> = {
  badge_on: "Badge turned on. Copy the snippet into your README.",
  badge_off: "Badge turned off.",
  key_off: "Key turned off.",
  statement_cancelled: "Statement cancelled. qshift verify and the verify page now show it as not valid.",
  snippets_on: "Code lines are kept again for new uploads.",
  snippets_off: "Code lines are no longer kept. Those already stored were deleted.",
  saved: "Saved.",
  repo_deleted: "Repository deleted, with its scans and findings. Its signed statements now show as cancelled.",
  invited: "Invite sent. It works for 14 days.",
  invite_cancelled: "Invite cancelled.",
  member_removed: "Removed from the workspace.",
  switched: "Switched workspace.",
  upgraded: "Thank you. Team turns on as soon as Paddle confirms the payment, usually within a minute. Reload this page to see it.",
  server_added: "Server added and checked.",
  server_checked: "Checked again.",
  server_removed: "Server removed.",
};

const isOwner = (c: Context<AppEnv>) => c.get("workspace")?.role === "owner";

//the repository, its scans and findings; statements stay on the cancelled list
appRoutes.post("/repos/:id/delete", async (c) => {
  const ws = c.get("workspace")!;
  if (!isOwner(c)) return c.html(messagePage("Not allowed", "Only the owner of the workspace can delete a repository."), 403);
  const repo = await c.env.DB.prepare("SELECT id, name FROM repos WHERE id = ? AND workspace_id = ?").bind(c.req.param("id"), ws.id).first<{ id: string; name: string }>();
  if (!repo) return c.notFound();
  await c.env.DB.batch([keepDeletedStatements(c.env, "repo_id", repo.id), c.env.DB.prepare("DELETE FROM repos WHERE id = ?").bind(repo.id)]);
  await audit(c.env, c.get("user")!.id, "repo.delete", repo.id, repo.name);
  return c.redirect("/app/repos?done=repo_deleted");
});

//the whole workspace and the user's account; type the workspace name to confirm
appRoutes.post("/settings/delete", async (c) => {
  const ws = c.get("workspace")!;
  const user = c.get("user")!;
  if (!isOwner(c)) return c.html(messagePage("Not allowed", "Only the owner can delete the workspace."), 403);
  const typed = String((await c.req.parseBody()).confirm ?? "").trim();
  if (typed !== ws.slug) return settingsPage(c, undefined, `To delete everything, type ${ws.slug} in the box.`);
  //Paddle would go on billing a workspace that no longer exists
  const sub = await subscriptionOf(c.env, ws.id);
  if (sub?.paddle_subscription_id && teamStatuses.includes(sub.sub_status) && !sub.cancel_at) {
    return settingsPage(c, undefined, "Cancel the Team subscription under Plan, Manage billing first. You can delete the workspace once it is cancelled.", 400);
  }
  const others = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM members WHERE user_id = ? AND workspace_id != ?").bind(user.id, ws.id).first<{ n: number }>();
  await c.env.DB.batch([
    keepDeletedStatements(c.env, "workspace_id", ws.id),
    c.env.DB.prepare("DELETE FROM workspaces WHERE id = ?").bind(ws.id),
    ...((others?.n ?? 0) === 0
      ? [
          c.env.DB.prepare("DELETE FROM mail_log WHERE to_addr = ?").bind(user.email),
          c.env.DB.prepare("DELETE FROM login_links WHERE email = ?").bind(user.email),
          c.env.DB.prepare("UPDATE audit_log SET target = '', detail = '' WHERE actor_user_id = ? AND action = 'signup'").bind(user.id),
          c.env.DB.prepare("DELETE FROM users WHERE id = ?").bind(user.id),
        ]
      : []),
  ]);
  await audit(c.env, null, "workspace.delete", ws.id, "");
  await endSession(c);
  return c.html(messagePage("Deleted", "Your workspace, its repositories, scans and keys are deleted, and so is your account. Signed statements you gave out now show as cancelled."));
});

appRoutes.get("/", async (c) => {
  const ws = c.get("workspace")!;
  const [o, keys] = await Promise.all([
    overview(c.env, ws.id),
    c.env.DB.prepare("SELECT COUNT(*) AS n FROM upload_keys WHERE workspace_id = ? AND revoked_at IS NULL").bind(ws.id).first<{ n: number }>(),
  ]);
  return c.html(overviewView(ctx(c, flashes[c.req.query("done") ?? ""]), o, (keys?.n ?? 0) > 0));
});

const hasKey = async (c: Context<AppEnv>) =>
  ((await c.env.DB.prepare("SELECT COUNT(*) AS n FROM upload_keys WHERE workspace_id = ? AND revoked_at IS NULL").bind(c.get("workspace")!.id).first<{ n: number }>())?.n ?? 0) > 0;

appRoutes.get("/scan", async (c) => c.html(addRepoView(ctx(c), await hasKey(c))));

appRoutes.get("/repos", async (c) => {
  const o = await overview(c.env, c.get("workspace")!.id);
  const level = c.req.query("level");
  return c.html(reposView(ctx(c, flashes[c.req.query("done") ?? ""]), o, level === "critical" || level === "high" ? level : undefined));
});

appRoutes.get("/repos/:id", async (c) => {
  const ws = c.get("workspace")!;
  const d = await repoDetail(c.env, ws.id, c.req.param("id"));
  if (!d) return c.notFound();
  return c.html(repoView(ctx(c, flashes[c.req.query("done") ?? ""]), d, { level: c.req.query("level"), rule: c.req.query("rule"), slug: ws.slug }));
});

appRoutes.get("/repos/:id/statement.json", async (c) => {
  const ws = c.get("workspace")!;
  const row = await c.env.DB.prepare(
    `SELECT r.name, s.statement FROM repos r JOIN scans s ON s.repo_id = r.id
     WHERE r.id = ? AND r.workspace_id = ? AND (? = '' OR s.id = ?) AND s.revoked_at IS NULL ORDER BY s.created_at DESC LIMIT 1`,
  )
    .bind(c.req.param("id"), ws.id, c.req.query("scan") ?? "", c.req.query("scan") ?? "")
    .first<{ name: string; statement: string | null }>();
  if (!row?.statement) return c.notFound();
  c.header("Content-Type", "application/json; charset=utf-8");
  c.header("Content-Disposition", `attachment; filename="qshift-statement-${row.name.replace(/[^A-Za-z0-9._-]/g, "_")}.json"`);
  return c.body(row.statement);
});

appRoutes.post("/repos/:id/scans/:scan/cancel", async (c) => {
  const ws = c.get("workspace")!;
  const r = await c.env.DB.prepare(
    "UPDATE scans SET revoked_at = ? WHERE id = ? AND repo_id = ? AND workspace_id = ? AND statement IS NOT NULL AND revoked_at IS NULL",
  )
    .bind(Date.now(), c.req.param("scan"), c.req.param("id"), ws.id)
    .run();
  if (!r.meta.changes) return c.notFound();
  await audit(c.env, c.get("user")!.id, "statement.cancel", c.req.param("scan"));
  return c.redirect(`/app/repos/${c.req.param("id")}?done=statement_cancelled`);
});

appRoutes.post("/repos/:id/badge", async (c) => {
  const ws = c.get("workspace")!;
  const on = String((await c.req.parseBody()).on) === "1" ? 1 : 0;
  const r = await c.env.DB.prepare("UPDATE repos SET public_badge = ? WHERE id = ? AND workspace_id = ?").bind(on, c.req.param("id"), ws.id).run();
  if (!r.meta.changes) return c.notFound();
  await audit(c.env, c.get("user")!.id, on ? "badge.on" : "badge.off", c.req.param("id"));
  return c.redirect(`/app/repos/${c.req.param("id")}?done=${on ? "badge_on" : "badge_off"}`);
});

appRoutes.get("/report", async (c) => {
  const o = await overview(c.env, c.get("workspace")!.id);
  return c.html(reportView(ctx(c), o));
});

appRoutes.get("/pack", async (c) => {
  const ws = c.get("workspace")!;
  return c.html(packView(ctx(c), isTeam(ws) ? await loadPack(c.env, ws) : null));
});

appRoutes.get("/pack.zip", async (c) => {
  const ws = c.get("workspace")!;
  if (!isTeam(ws)) return c.redirect("/app/pack");
  const d = await loadPack(c.env, ws);
  if (!d.o.repos.some((r) => r.last)) return c.redirect("/app/pack");
  const tool = d.o.repos.map((r) => r.last?.tool_version ?? "").find((v) => v) ?? "";
  const files: ZipEntry[] = [
    { name: "README.txt", data: readme(d).replace(/\n/g, "\r\n") },
    { name: "readiness-report.html", data: String(await reportHtml(d)) },
    //the BOM makes Excel read the CSV as UTF-8
    { name: "migration-plan.csv", data: "\ufeff" + planCsv(d.plan) },
    { name: "crypto-inventory.cdx.json", data: JSON.stringify(cbomOf(d, tool), null, 2) + "\n" },
    { name: "questionnaire.md", data: questionnaireText(d) },
  ];
  const used = new Set<string>();
  for (const s of d.statements) {
    let name = statementFile(s.repo);
    for (let i = 2; used.has(name); i++) name = statementFile(`${s.repo}_${i}`);
    used.add(name);
    files.push({ name, data: s.statement });
  }
  await audit(c.env, c.get("user")!.id, "pack.download", ws.id);
  c.header("Content-Type", "application/zip");
  c.header("Content-Disposition", `attachment; filename="${packFileName(d)}"`);
  c.header("Cache-Control", "no-store");
  return c.body(zip(files, d.now));
});

async function settingsPage(c: Context<AppEnv>, newKey?: string, flash?: string, status: 200 | 400 | 403 | 429 = 200) {
  const ws = c.get("workspace")!;
  const [keys, members, invites, sub, spaces] = await Promise.all([
    c.env.DB.prepare("SELECT id, prefix, label, created_at, last_used_at FROM upload_keys WHERE workspace_id = ? AND revoked_at IS NULL ORDER BY created_at DESC")
      .bind(ws.id)
      .all<KeyRow>(),
    c.env.DB.prepare("SELECT u.id, u.email, u.name, m.role FROM members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = ? ORDER BY m.created_at")
      .bind(ws.id)
      .all<{ id: string; email: string; name: string; role: string }>(),
    c.env.DB.prepare("SELECT id, email, created_at FROM invites WHERE workspace_id = ? AND expires_at > ? ORDER BY created_at").bind(ws.id, Date.now()).all<{ id: string; email: string; created_at: number }>(),
    subscriptionOf(c.env, ws.id),
    ws.count > 1
      ? c.env.DB.prepare("SELECT w.id, w.name, m.role FROM members m JOIN workspaces w ON w.id = m.workspace_id WHERE m.user_id = ? ORDER BY m.created_at")
          .bind(c.get("user")!.id)
          .all<{ id: string; name: string; role: string }>()
      : null,
  ]);
  return c.html(
    settingsView(ctx(c, flash), keys.results, members.results, newKey, { invites: invites.results, sub, workspaces: spaces?.results ?? [] }),
    status,
  );
}

appRoutes.get("/settings", (c) => settingsPage(c, undefined, flashes[c.req.query("done") ?? ""]));

appRoutes.post("/settings", async (c) => {
  const ws = c.get("workspace")!;
  const name = String((await c.req.parseBody()).name ?? "").trim().slice(0, 80);
  if (!name) return settingsPage(c, undefined, "The name cannot be empty.");
  await c.env.DB.prepare("UPDATE workspaces SET name = ? WHERE id = ?").bind(name, ws.id).run();
  return c.redirect("/app/settings?done=saved");
});

appRoutes.post("/settings/snippets", async (c) => {
  const ws = c.get("workspace")!;
  const on = String((await c.req.parseBody()).store ?? "") === "1";
  await c.env.DB.prepare("UPDATE workspaces SET store_snippets = ? WHERE id = ?").bind(on ? 1 : 0, ws.id).run();
  if (!on) {
    await c.env.DB.prepare("UPDATE findings SET snippet = '' WHERE endpoint = '' AND scan_id IN (SELECT id FROM scans WHERE workspace_id = ?)").bind(ws.id).run();
  }
  await audit(c.env, c.get("user")!.id, on ? "snippets.on" : "snippets.off", ws.id);
  return c.redirect(`/app/settings?done=${on ? "snippets_on" : "snippets_off"}`);
});

//reload or back after making a key
appRoutes.get("/keys", (c) => c.redirect("/app/settings"));

//shown once in the response, only the hash is stored
appRoutes.post("/keys", async (c) => {
  const ws = c.get("workspace")!;
  const count = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM upload_keys WHERE workspace_id = ? AND revoked_at IS NULL").bind(ws.id).first<{ n: number }>();
  if ((count?.n ?? 0) >= maxKeys) return settingsPage(c, undefined, `You already have ${maxKeys} keys. Turn one off first.`);
  //turned-off keys count too, so new keys cannot get round the upload limit of each key
  const today = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM upload_keys WHERE workspace_id = ? AND created_at > ?").bind(ws.id, Date.now() - dayMs).first<{ n: number }>();
  if ((today?.n ?? 0) >= keysPerDay) return settingsPage(c, undefined, `You made ${keysPerDay} keys in the last day. Try again tomorrow.`);
  const label = String((await c.req.parseBody()).label ?? "").trim().slice(0, 60);
  const secret = randomToken(24);
  const key = `qsk_${secret}`;
  const id = newId();
  await c.env.DB.prepare("INSERT INTO upload_keys (id, workspace_id, key_hash, prefix, label, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(id, ws.id, await sha256(key), secret.slice(0, 6), label, c.get("user")!.id, Date.now())
    .run();
  await audit(c.env, c.get("user")!.id, "key.create", id, label);
  return settingsPage(c, key);
});

appRoutes.post("/keys/:id/revoke", async (c) => {
  const ws = c.get("workspace")!;
  const r = await c.env.DB.prepare("UPDATE upload_keys SET revoked_at = ? WHERE id = ? AND workspace_id = ? AND revoked_at IS NULL").bind(Date.now(), c.req.param("id"), ws.id).run();
  if (!r.meta.changes) return c.notFound();
  await audit(c.env, c.get("user")!.id, "key.revoke", c.req.param("id"));
  return c.redirect("/app/settings?done=key_off");
});

// Team: people

const notOwner = (c: Context<AppEnv>, what: string) => c.html(messagePage("Not allowed", `Only the owner of the workspace can ${what}.`), 403);

appRoutes.post("/invites", async (c) => {
  const ws = c.get("workspace")!;
  const user = c.get("user")!;
  if (!isOwner(c)) return notOwner(c, "invite people");
  if (!isTeam(ws)) return settingsPage(c, undefined, "Inviting people is part of Team. Upgrade under Plan first.", 403);
  const email = String((await c.req.parseBody()).email ?? "").trim().toLowerCase();
  if (!emailRe.test(email)) return settingsPage(c, undefined, "That email address does not look right. Please check it.", 400);
  const now = Date.now();
  const [member, open, count] = await c.env.DB.batch<{ n: number }>([
    c.env.DB.prepare("SELECT COUNT(*) AS n FROM members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = ? AND u.email = ?").bind(ws.id, email),
    c.env.DB.prepare("SELECT COUNT(*) AS n FROM invites WHERE workspace_id = ? AND email = ? AND expires_at > ?").bind(ws.id, email, now),
    c.env.DB.prepare("SELECT (SELECT COUNT(*) FROM members WHERE workspace_id = ?) + (SELECT COUNT(*) FROM invites WHERE workspace_id = ? AND expires_at > ?) AS n").bind(ws.id, ws.id, now),
  ]);
  const n = (r: D1Result<{ n: number }> | undefined) => r?.results[0]?.n ?? 0;
  if (n(member)) return settingsPage(c, undefined, `${email} is already in this workspace.`, 400);
  if (!n(open) && n(count) >= maxMembers) return settingsPage(c, undefined, `A workspace has room for ${maxMembers} people, open invites included. Remove someone or cancel an invite first.`, 400);
  const id = newId();
  await c.env.DB.prepare(
    `INSERT INTO invites (id, workspace_id, email, invited_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT (workspace_id, email) DO UPDATE SET invited_by = excluded.invited_by, created_at = excluded.created_at, expires_at = excluded.expires_at`,
  )
    .bind(id, ws.id, email, user.id, now, now + inviteDays * dayMs)
    .run();
  const url = `${c.env.APP_URL}/login?email=${encodeURIComponent(email)}`;
  await sendMail(c.env, {
    to: email,
    kind: "invite",
    ref: ws.id,
    subject: `${user.name || user.email} invited you to ${ws.name} on QShift Labs`,
    button: { label: "Sign in to join", url },
    text: `Hi,\n\n${user.name || user.email} invited you to the workspace ${ws.name} on QShift Labs, where your team follows the post-quantum readiness of its code and servers.\n\nSign in with this address (${email}) to join. Any way of signing in works, as long as it is this address:\n\n${url}\n\nThe invite works for ${inviteDays} days. If you do not know the sender, ignore this mail.`,
  });
  await audit(c.env, user.id, "invite.create", ws.id, email);
  return c.redirect("/app/settings?done=invited#people");
});

appRoutes.post("/invites/:id/cancel", async (c) => {
  const ws = c.get("workspace")!;
  if (!isOwner(c)) return notOwner(c, "cancel invites");
  const r = await c.env.DB.prepare("DELETE FROM invites WHERE id = ? AND workspace_id = ?").bind(c.req.param("id"), ws.id).run();
  if (!r.meta.changes) return c.notFound();
  await audit(c.env, c.get("user")!.id, "invite.cancel", ws.id);
  return c.redirect("/app/settings?done=invite_cancelled#people");
});

appRoutes.post("/members/:id/remove", async (c) => {
  const ws = c.get("workspace")!;
  if (!isOwner(c)) return notOwner(c, "remove people");
  const r = await c.env.DB.prepare("DELETE FROM members WHERE workspace_id = ? AND user_id = ? AND role != 'owner'").bind(ws.id, c.req.param("id")).run();
  if (!r.meta.changes) return c.notFound();
  await audit(c.env, c.get("user")!.id, "member.remove", ws.id, c.req.param("id"));
  return c.redirect("/app/settings?done=member_removed#people");
});

//a member leaves; the owner deletes instead
appRoutes.post("/leave", async (c) => {
  const ws = c.get("workspace")!;
  if (isOwner(c)) return c.html(messagePage("Not possible", "The owner cannot leave the workspace. Delete it under Settings instead."), 400);
  await c.env.DB.prepare("DELETE FROM members WHERE workspace_id = ? AND user_id = ?").bind(ws.id, c.get("user")!.id).run();
  await audit(c.env, c.get("user")!.id, "member.leave", ws.id);
  return c.redirect("/app");
});

appRoutes.post("/workspace", async (c) => {
  const id = String((await c.req.parseBody()).id ?? "");
  const m = await c.env.DB.prepare("SELECT 1 FROM members WHERE workspace_id = ? AND user_id = ?").bind(id, c.get("user")!.id).first();
  if (!m) return c.notFound();
  pickWorkspace(c, id);
  return c.redirect("/app?done=switched");
});

// Team: billing

//GET, so the redirect to Paddle is a plain link and not a form leaving the site
appRoutes.get("/billing/portal", async (c) => {
  const ws = c.get("workspace")!;
  if (!isOwner(c)) return notOwner(c, "manage billing");
  const sub = await subscriptionOf(c.env, ws.id);
  const url = sub?.paddle_customer_id ? await portalUrl(c.env, sub.paddle_customer_id, sub.paddle_subscription_id) : null;
  if (!url) return c.html(messagePage("Billing not reachable", "Paddle did not open the billing page just now. Try again in a minute, or write to hello@qshiftlabs.com.", { href: "/app/settings#plan", label: "Back to Settings" }), 502);
  return c.redirect(url);
});

// Team: servers

async function serversPage(c: Context<AppEnv>, flash?: string, form?: { value: string; error: string }, status: 200 | 400 | 403 | 429 | 502 | 503 = 200) {
  const ws = c.get("workspace")!;
  const [servers, history] = await Promise.all([
    c.env.DB.prepare("SELECT * FROM servers WHERE workspace_id = ? ORDER BY created_at").bind(ws.id).all<ServerRow>(),
    c.env.DB.prepare(
      `SELECT server_id, created_at, grade, error FROM (
         SELECT server_id, created_at, grade, error, ROW_NUMBER() OVER (PARTITION BY server_id ORDER BY created_at DESC) AS k FROM server_results WHERE workspace_id = ?
       ) WHERE k <= 14 ORDER BY created_at`,
    )
      .bind(ws.id)
      .all<{ server_id: string; created_at: number; grade: string | null; error: string | null }>(),
  ]);
  const items: ServerItem[] = servers.results.map((s) => ({ ...s, history: history.results.filter((h) => h.server_id === s.id) }));
  return c.html(serversView(ctx(c, flash), items, form), status);
}

appRoutes.get("/servers", (c) => serversPage(c, flashes[c.req.query("done") ?? ""]));

/** checks by hand in the last hour, so adding and removing cannot keep the probe service busy */
async function manualLeft(c: Context<AppEnv>): Promise<boolean> {
  const n = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM server_results WHERE workspace_id = ? AND created_at > ?").bind(c.get("workspace")!.id, Date.now() - 3600000).first<{ n: number }>();
  return (n?.n ?? 0) < manualPerHour;
}

appRoutes.post("/servers", async (c) => {
  const ws = c.get("workspace")!;
  const f = await c.req.parseBody();
  const value = typeof f.target === "string" ? f.target.slice(0, 300) : "";
  if (!isTeam(ws)) return serversPage(c, undefined, { value, error: "Server monitoring is part of Team." }, 403);
  const profile = parseProfile(f.profile);
  let target: string;
  try {
    if (!profile) throw new CheckError("Unknown profile.");
    target = parseTarget(value).key;
  } catch (e) {
    if (!(e instanceof CheckError)) throw e;
    return serversPage(c, undefined, { value, error: e.message }, 400);
  }
  const count = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM servers WHERE workspace_id = ?").bind(ws.id).first<{ n: number }>();
  if ((count?.n ?? 0) >= maxServers) return serversPage(c, undefined, { value, error: `You already watch ${maxServers} servers. Remove one first.` }, 400);
  if (await c.env.DB.prepare("SELECT 1 FROM servers WHERE workspace_id = ? AND target = ? AND profile = ?").bind(ws.id, target, profile).first()) {
    return serversPage(c, undefined, { value, error: "This server is already on the list." }, 400);
  }
  if (!(await manualLeft(c))) return serversPage(c, undefined, { value, error: `You can check ${manualPerHour} servers by hand an hour. Try again later.` }, 429);
  const id = newId();
  const now = Date.now();
  await c.env.DB.prepare("INSERT INTO servers (id, workspace_id, target, profile, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)").bind(id, ws.id, target, profile, c.get("user")!.id, now).run();
  await audit(c.env, c.get("user")!.id, "server.add", ws.id, target);
  const row = await c.env.DB.prepare("SELECT * FROM servers WHERE id = ?").bind(id).first<ServerRow>();
  try {
    await checkServer(c.env, row!, now);
  } catch (e) {
    if (!(e instanceof CheckError)) throw e;
    return serversPage(c, `Server added. ${e.message} It is checked again with the daily run.`, undefined, e.status as 502);
  }
  return c.redirect("/app/servers?done=server_added");
});

appRoutes.post("/servers/:id/check", async (c) => {
  const ws = c.get("workspace")!;
  if (!isTeam(ws)) return serversPage(c, "Server monitoring is part of Team.", undefined, 403);
  const row = await c.env.DB.prepare("SELECT * FROM servers WHERE id = ? AND workspace_id = ?").bind(c.req.param("id"), ws.id).first<ServerRow>();
  if (!row) return c.notFound();
  if (row.last_checked_at && Date.now() - row.last_checked_at < 3600000) return serversPage(c, "This server was checked less than an hour ago.", undefined, 429);
  if (!(await manualLeft(c))) return serversPage(c, `You can check ${manualPerHour} servers by hand an hour. Try again later.`, undefined, 429);
  try {
    await checkServer(c.env, row, Date.now());
  } catch (e) {
    if (!(e instanceof CheckError)) throw e;
    return serversPage(c, e.message, undefined, e.status as 502);
  }
  return c.redirect("/app/servers?done=server_checked");
});

appRoutes.post("/servers/:id/delete", async (c) => {
  const ws = c.get("workspace")!;
  if (!isOwner(c)) return notOwner(c, "remove a server");
  const r = await c.env.DB.prepare("DELETE FROM servers WHERE id = ? AND workspace_id = ? RETURNING target").bind(c.req.param("id"), ws.id).first<{ target: string }>();
  if (!r) return c.notFound();
  await audit(c.env, c.get("user")!.id, "server.remove", ws.id, r.target);
  return c.redirect("/app/servers?done=server_removed");
});
