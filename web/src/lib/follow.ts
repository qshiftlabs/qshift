// Mail when the grade of a tracked project changes, and an optional weekly summary: double opt-in, one-click stop link in every mail.
import type { Env } from "../env";
import { randomToken, sha256, visitorKey } from "./crypto";
import { sendMail, sendMailBatch, type Mail } from "./mail";
import { projectOf, weekBackMs, type TrackedProject } from "./tracker";

export const followsPerAddrPerHour = 5;
export const followsPerIpPerHour = 10;
export const followsAllPerHour = 300;
export const unconfirmedDays = 7;
const alertsPerRun = 100;
const weeklyAddrsPerRun = 50;
const dayMs = 86400000;
/** the tracker scans on Monday morning (UTC), so the summary goes out on Tuesday, with Wednesday to catch up */
export const weeklyDays = [2, 3];

export type FollowStart = { status: "sent" | "already" | "limited"; project: TrackedProject };

export async function startFollow(env: Env, repo: string, email: string, ip: string | undefined, now = Date.now(), weekly = false): Promise<FollowStart | null> {
  const project = projectOf(repo);
  if (!project) return null;
  const existing = await env.DB.prepare("SELECT id, confirmed_at FROM tracker_follows WHERE email = ? AND project = ?").bind(email, project.repo).first<{ id: string; confirmed_at: number | null }>();
  if (existing?.confirmed_at) {
    //asking again with the box ticked only adds the summary, it never turns it off
    if (weekly) await env.DB.prepare("UPDATE tracker_follows SET weekly = 1 WHERE id = ?").bind(existing.id).run();
    return { status: "already", project };
  }
  const since = now - 3600000;
  const ipHash = ip ? await sha256("follow:" + visitorKey(ip)) : "";
  const [byAddr, byIp, all] = await env.DB.batch<{ n: number }>([
    env.DB.prepare("SELECT COUNT(*) AS n FROM tracker_follows WHERE email = ? AND created_at > ?").bind(email, since),
    env.DB.prepare("SELECT COUNT(*) AS n FROM tracker_follows WHERE ip_hash = ? AND created_at > ?").bind(ipHash, since),
    env.DB.prepare("SELECT COUNT(*) AS n FROM tracker_follows WHERE created_at > ?").bind(since),
  ]);
  const n = (r: D1Result<{ n: number }> | undefined) => r?.results[0]?.n ?? 0;
  if (n(byAddr) >= followsPerAddrPerHour || (ipHash && n(byIp) >= followsPerIpPerHour) || n(all) >= followsAllPerHour) return { status: "limited", project };
  const id = existing?.id ?? randomToken();
  await env.DB.prepare(
    "INSERT INTO tracker_follows (id, email, project, created_at, ip_hash, weekly) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (email, project) DO UPDATE SET created_at = excluded.created_at, ip_hash = excluded.ip_hash, weekly = excluded.weekly",
  )
    .bind(id, email, project.repo, now, ipHash, weekly ? 1 : 0)
    .run();
  const link = `${env.APP_URL}/open-source/follow/${id}`;
  await sendMail(env, {
    to: email,
    kind: "follow",
    ref: project.repo,
    subject: `Confirm: mail me when ${project.name} changes grade`,
    button: { label: "Confirm", url: link },
    text: `Open this link to get a mail when the post-quantum readiness grade of ${project.name} (github.com/${project.repo}) changes on qshiftlabs.com/open-source${weekly ? ", and a short weekly summary when something in it changed" : ""}:\n\n${link}\n\nIf you did not ask for this, ignore this mail and nothing will be sent.`,
  });
  return { status: "sent", project };
}

export async function followOf(env: Env, id: string): Promise<{ project: TrackedProject; confirmed: boolean; weekly: boolean } | null> {
  if (!/^[A-Za-z0-9_-]{20,100}$/.test(id)) return null;
  const r = await env.DB.prepare("SELECT project, confirmed_at, weekly FROM tracker_follows WHERE id = ?").bind(id).first<{ project: string; confirmed_at: number | null; weekly: number }>();
  const project = r ? projectOf(r.project) : undefined;
  return r && project ? { project, confirmed: !!r.confirmed_at, weekly: r.weekly === 1 } : null;
}

/** turns the weekly summary on or off; off applies to every project of the address, since one summary covers them all */
export async function setWeekly(env: Env, id: string, on: boolean): Promise<TrackedProject | null> {
  const f = await followOf(env, id);
  if (!f) return null;
  if (on) await env.DB.prepare("UPDATE tracker_follows SET weekly = 1 WHERE id = ?").bind(id).run();
  else await env.DB.prepare("UPDATE tracker_follows SET weekly = 0 WHERE email = (SELECT email FROM tracker_follows WHERE id = ?)").bind(id).run();
  return f.project;
}

export async function confirmFollow(env: Env, id: string, now = Date.now()): Promise<TrackedProject | null> {
  const f = await followOf(env, id);
  if (!f) return null;
  if (!f.confirmed) await env.DB.prepare("UPDATE tracker_follows SET confirmed_at = ? WHERE id = ?").bind(now, id).run();
  return f.project;
}

export async function stopFollow(env: Env, id: string): Promise<TrackedProject | null> {
  const f = await followOf(env, id);
  if (!f) return null;
  await env.DB.batch([env.DB.prepare("DELETE FROM tracker_follows WHERE id = ?").bind(id), env.DB.prepare("DELETE FROM tracker_alerts WHERE follow_id = ? AND sent_at IS NULL").bind(id)]);
  return f.project;
}

const gradeWord = (g: string) => (g === "?" ? "no grade (no cryptography found)" : g);

export function alertMail(env: Env, a: { email: string; follow_id: string; project: string; from_grade: string; to_grade: string; new_rules: string }): Mail | null {
  const p = projectOf(a.project);
  if (!p) return null;
  const page = `${env.APP_URL}/open-source/${p.repo}`;
  const stop = `${env.APP_URL}/open-source/follow/${a.follow_id}/stop`;
  const oneClick = `${env.APP_URL}/api/v1/follow/${a.follow_id}/stop`;
  const why = a.new_rules
    ? `This comes from new scanner rules in qshift ${a.new_rules}, not from a change in the project's own code.`
    : "The weekly scan found a change in the project's code.";
  return {
    to: a.email,
    kind: "follow-alert",
    ref: p.repo,
    subject: `${p.name}: post-quantum grade ${gradeWord(a.from_grade)} to ${gradeWord(a.to_grade)}`,
    button: { label: "See what changed", url: page },
    unsubscribe: oneClick,
    text: `The weekly qshift scan of ${p.name} (github.com/${p.repo}) changed its post-quantum readiness grade from ${gradeWord(a.from_grade)} to ${gradeWord(a.to_grade)}.\n\n${why}\n\n${page}\n\nYou get this mail because you asked to follow ${p.name} on qshiftlabs.com. Stop these mails: ${stop}`,
  };
}

/** sends waiting grade mails; each is claimed before sending, so two runs never send the same one */
export async function sendTrackerAlerts(env: Env, now = Date.now()): Promise<number> {
  const claimed = await env.DB.prepare(
    "UPDATE tracker_alerts SET sent_at = ? WHERE id IN (SELECT id FROM tracker_alerts WHERE sent_at IS NULL ORDER BY id LIMIT ?) RETURNING follow_id, project, from_grade, to_grade, new_rules",
  )
    .bind(now, alertsPerRun)
    .all<{ follow_id: string; project: string; from_grade: string; to_grade: string; new_rules: string }>();
  if (!claimed.results.length) return 0;
  const ids = [...new Set(claimed.results.map((a) => a.follow_id))];
  const follows = await env.DB.prepare(`SELECT id, email FROM tracker_follows WHERE confirmed_at IS NOT NULL AND id IN (${ids.map(() => "?").join(",")})`)
    .bind(...ids)
    .all<{ id: string; email: string }>();
  const email = new Map(follows.results.map((f) => [f.id, f.email]));
  const mails = claimed.results.flatMap((a) => {
    const to = email.get(a.follow_id);
    const m = to ? alertMail(env, { ...a, email: to }) : null;
    return m ? [m] : [];
  });
  await sendMailBatch(env, mails);
  return mails.length;
}

export type WeeklyChange = { repo: string; name: string; fromGrade: string; toGrade: string; highFrom: number; highTo: number; critFrom: number; critTo: number; newRules: string };

/** what moved in each project since the last scan at least five days earlier; projects that did not move are left out */
export async function weeklyChanges(env: Env, repos: string[], now = Date.now()): Promise<WeeklyChange[]> {
  if (!repos.length) return [];
  const rows = await env.DB.prepare(
    `SELECT project, scanned_at, grade, high, critical, tool_version FROM tracker_history WHERE project IN (${repos.map(() => "?").join(",")}) AND scanned_at > ? ORDER BY project, scanned_at`,
  )
    .bind(...repos, now - 40 * dayMs)
    .all<{ project: string; scanned_at: number; grade: string; high: number; critical: number; tool_version: string }>();
  const out: WeeklyChange[] = [];
  for (const repo of repos) {
    const list = rows.results.filter((r) => r.project === repo);
    const last = list[list.length - 1];
    const p = projectOf(repo);
    if (!p || !last || last.scanned_at < now - 8 * dayMs) continue;
    const before = list.filter((r) => r.scanned_at <= last.scanned_at - weekBackMs).pop();
    if (!before || (before.grade === last.grade && before.high === last.high && before.critical === last.critical)) continue;
    const newRules = before.tool_version && last.tool_version && before.tool_version !== last.tool_version ? last.tool_version : "";
    out.push({ repo, name: p.name, fromGrade: before.grade, toGrade: last.grade, highFrom: before.high, highTo: last.high, critFrom: before.critical, critTo: last.critical, newRules });
  }
  return out;
}

const moved = (label: string, from: number, to: number) => (from === to ? `${label} ${to}` : `${label} ${from} to ${to}`);

export function weeklyMail(env: Env, email: string, followId: string, changes: WeeklyChange[]): Mail {
  const stop = `${env.APP_URL}/open-source/follow/${followId}/weekly`;
  const oneClick = `${env.APP_URL}/api/v1/follow/${followId}/weekly-stop`;
  const lines = changes.map((c) => {
    const grade = c.fromGrade === c.toGrade ? `grade ${gradeWord(c.toGrade)}` : `grade ${gradeWord(c.fromGrade)} to ${gradeWord(c.toGrade)}`;
    const why = c.newRules ? ` (new scanner rules in qshift ${c.newRules}, not only the project's code)` : "";
    return `${c.name}: ${grade}, ${moved("weak today", c.highFrom, c.highTo)}, ${moved("quantum-vulnerable", c.critFrom, c.critTo)}${why}\n${env.APP_URL}/open-source/${c.repo}`;
  });
  const n = changes.length;
  return {
    to: email,
    kind: "follow-weekly",
    ref: changes.map((c) => c.repo).join(",").slice(0, 200),
    subject: n === 1 ? `Since last week: ${changes[0]!.name} changed` : `Since last week: ${n} projects you follow changed`,
    button: { label: "Open the tracker", url: `${env.APP_URL}/open-source` },
    unsubscribe: oneClick,
    text: `What the weekly qshift scan found in the projects you follow, compared with the week before:\n\n${lines.join("\n\n")}\n\nProjects that did not change are left out, and no mail is sent in a week when none changed.\n\nYou get this summary because you asked for it when following a project on qshiftlabs.com. Stop the weekly summary (grade change mails stay on): ${stop}`,
  };
}

/** sends the weekly summary: each address is claimed before sending, so two runs never send it twice in a week */
export async function sendWeeklySummaries(env: Env, now = Date.now()): Promise<number> {
  if (!weeklyDays.includes(new Date(now).getUTCDay())) return 0;
  const due = now - 6 * dayMs;
  const claimed = await env.DB.prepare(
    `UPDATE tracker_follows SET weekly_sent_at = ? WHERE confirmed_at IS NOT NULL AND weekly = 1 AND (weekly_sent_at IS NULL OR weekly_sent_at < ?)
     AND email IN (SELECT DISTINCT email FROM tracker_follows WHERE confirmed_at IS NOT NULL AND weekly = 1 AND (weekly_sent_at IS NULL OR weekly_sent_at < ?) LIMIT ?)
     RETURNING id, email, project`,
  )
    .bind(now, due, due, weeklyAddrsPerRun)
    .all<{ id: string; email: string; project: string }>();
  if (!claimed.results.length) return 0;
  const repos = [...new Set(claimed.results.map((r) => r.project))];
  const changes = new Map((await weeklyChanges(env, repos, now)).map((c) => [c.repo, c]));
  const byEmail = new Map<string, { id: string; projects: string[] }>();
  for (const r of claimed.results) {
    const e = byEmail.get(r.email) ?? { id: r.id, projects: [] };
    e.projects.push(r.project);
    byEmail.set(r.email, e);
  }
  const mails = [...byEmail].flatMap(([email, e]) => {
    const list = e.projects.flatMap((p) => changes.get(p) ?? []).sort((a, b) => a.name.localeCompare(b.name));
    return list.length ? [weeklyMail(env, email, e.id, list)] : [];
  });
  await sendMailBatch(env, mails);
  return mails.length;
}
