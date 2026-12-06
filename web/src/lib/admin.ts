import type { Env } from "../env";
import { worstGrade, type Grade } from "./grade";

/** workspaces owned by an address in ADMIN_EMAILS are the team's own, not customers */
export function customersOnly(env: Env, col = "w.id"): { sql: string; binds: string[] } {
  const list = env.ADMIN_EMAILS.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (!list.length) return { sql: "1 = 1", binds: [] };
  return {
    sql: `${col} NOT IN (SELECT m.workspace_id FROM members m JOIN users u ON u.id = m.user_id WHERE m.role = 'owner' AND lower(u.email) IN (${list.map(() => "?").join(",")}))`,
    binds: list,
  };
}

export const dayMs = 86400000;
export const badgeDays = 90;
export const badgeWarnDays = 7;
export const stuckMinDays = 2;
export const stuckMaxDays = 14;
export const chartDays = 28;

export interface Kpis {
  workspaces: number;
  newWorkspaces30: number;
  users: number;
  scansToday: number;
  scansSameTimeLastWeek: number;
  activeBadges: number;
}

export async function kpis(env: Env, now = Date.now()): Promise<Kpis> {
  const dayStart = Math.floor(now / dayMs) * dayMs;
  const w = customersOnly(env, "w.id");
  const ws_ = customersOnly(env, "workspace_id");
  const [ws, ws30, users, today, lastWeek, badges] = await env.DB.batch<{ n: number }>([
    env.DB.prepare(`SELECT COUNT(*) AS n FROM workspaces w WHERE ${w.sql}`).bind(...w.binds),
    env.DB.prepare(`SELECT COUNT(*) AS n FROM workspaces w WHERE created_at > ? AND ${w.sql}`).bind(now - 30 * dayMs, ...w.binds),
    env.DB.prepare(`SELECT COUNT(*) AS n FROM users WHERE ${w.binds.length ? `lower(email) NOT IN (${w.binds.map(() => "?").join(",")})` : "1 = 1"}`).bind(...w.binds),
    env.DB.prepare(`SELECT COUNT(*) AS n FROM scans WHERE created_at >= ? AND ${ws_.sql}`).bind(dayStart, ...ws_.binds),
    env.DB.prepare(`SELECT COUNT(*) AS n FROM scans WHERE created_at >= ? AND created_at < ? AND ${ws_.sql}`).bind(dayStart - 7 * dayMs, now - 7 * dayMs, ...ws_.binds),
    env.DB.prepare(
      `SELECT COUNT(*) AS n FROM repos r WHERE r.public_badge = 1 AND (SELECT MAX(created_at) FROM scans WHERE repo_id = r.id) > ? AND ${customersOnly(env, "r.workspace_id").sql}`,
    ).bind(now - badgeDays * dayMs, ...w.binds),
  ]);
  const n = (r: D1Result<{ n: number }> | undefined) => r?.results[0]?.n ?? 0;
  return {
    workspaces: n(ws),
    newWorkspaces30: n(ws30),
    users: n(users),
    scansToday: n(today),
    scansSameTimeLastWeek: n(lastWeek),
    activeBadges: n(badges),
  };
}

export interface StuckSignup {
  workspace_id: string;
  name: string;
  email: string;
  created_at: number;
}

/** workspaces 2 to 14 days old without any scan, whose owner got no setup tips yet */
export async function stuckSignups(env: Env, now = Date.now()): Promise<StuckSignup[]> {
  const r = await env.DB.prepare(
    `SELECT w.id AS workspace_id, w.name, u.email, w.created_at FROM workspaces w
     JOIN members m ON m.workspace_id = w.id AND m.role = 'owner' JOIN users u ON u.id = m.user_id
     WHERE w.created_at BETWEEN ? AND ? AND w.disabled = 0 AND ${customersOnly(env).sql}
       AND NOT EXISTS (SELECT 1 FROM scans s WHERE s.workspace_id = w.id)
       AND NOT EXISTS (SELECT 1 FROM mail_log l WHERE l.to_addr = u.email AND l.kind = 'setup_tips')
     ORDER BY w.created_at`,
  )
    .bind(now - stuckMaxDays * dayMs, now - stuckMinDays * dayMs, ...customersOnly(env).binds)
    .all<StuckSignup>();
  return r.results;
}

export interface ExpiringBadge {
  repo_id: string;
  repo: string;
  workspace: string;
  email: string;
  last_scan: number;
}

/** public badges whose newest scan turns badgeDays old within a week, owner not yet reminded for that repo and scan */
export async function expiringBadges(env: Env, now = Date.now()): Promise<ExpiringBadge[]> {
  const r = await env.DB.prepare(
    `SELECT r.id AS repo_id, r.name AS repo, w.name AS workspace, u.email, x.last_scan FROM repos r
     JOIN (SELECT repo_id, MAX(created_at) AS last_scan FROM scans GROUP BY repo_id) x ON x.repo_id = r.id
     JOIN workspaces w ON w.id = r.workspace_id
     JOIN members m ON m.workspace_id = w.id AND m.role = 'owner' JOIN users u ON u.id = m.user_id
     WHERE r.public_badge = 1 AND w.disabled = 0 AND x.last_scan BETWEEN ? AND ?
       AND NOT EXISTS (SELECT 1 FROM mail_log l WHERE l.to_addr = u.email AND l.kind = 'badge_expiry' AND l.ref = r.id AND l.created_at > x.last_scan)
     ORDER BY x.last_scan`,
  )
    .bind(now - badgeDays * dayMs, now - (badgeDays - badgeWarnDays) * dayMs)
    .all<ExpiringBadge>();
  return r.results;
}

export async function failedMails(env: Env, now = Date.now()): Promise<number> {
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM mail_log WHERE status LIKE 'failed%' AND created_at > ?").bind(now - 7 * dayMs).first<{ n: number }>();
  return r?.n ?? 0;
}

/** scans per UTC day for the last chartDays days, oldest first, missing days as 0 */
export async function scansPerDay(env: Env, now = Date.now()): Promise<{ day: number; n: number }[]> {
  const first = Math.floor(now / dayMs) - (chartDays - 1);
  const r = await env.DB.prepare("SELECT created_at / 86400000 AS d, COUNT(*) AS n FROM scans WHERE created_at >= ? GROUP BY d")
    .bind(first * dayMs)
    .all<{ d: number; n: number }>();
  const map = new Map(r.results.map((x) => [Math.floor(x.d), x.n]));
  return Array.from({ length: chartDays }, (_, i) => ({ day: (first + i) * dayMs, n: map.get(first + i) ?? 0 }));
}

export interface CustomerRow {
  id: string;
  slug: string;
  name: string;
  disabled: number;
  created_at: number;
  owner_email: string;
  repos: number;
  last_scan: number | null;
  badges: number;
  grade: Grade | null;
  plan: string;
  sub_status: string;
}

export async function customers(env: Env, q: string, limit = 100): Promise<CustomerRow[]> {
  const like = `%${q.replace(/[%_]/g, "")}%`;
  const only = customersOnly(env);
  const rows = await env.DB.prepare(
    `SELECT w.id, w.slug, w.name, w.disabled, w.created_at, w.plan, w.sub_status,
       (SELECT u.email FROM members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = w.id ORDER BY m.role = 'owner' DESC, m.created_at LIMIT 1) AS owner_email,
       (SELECT COUNT(*) FROM repos r WHERE r.workspace_id = w.id) AS repos,
       (SELECT COUNT(*) FROM repos r WHERE r.workspace_id = w.id AND r.public_badge = 1) AS badges,
       (SELECT MAX(created_at) FROM scans s WHERE s.workspace_id = w.id) AS last_scan
     FROM workspaces w
     WHERE (? = '' OR w.name LIKE ? OR w.slug LIKE ? OR EXISTS (SELECT 1 FROM members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = w.id AND u.email LIKE ?))
       AND ${only.sql}
     ORDER BY w.created_at DESC LIMIT ?`,
  )
    .bind(q, like, like, like, ...only.binds, limit)
    .all<Omit<CustomerRow, "grade">>();
  const ids = rows.results.map((r) => r.id);
  const grades = await latestGrades(env, ids);
  return rows.results.map((r) => ({ ...r, grade: grades.get(r.id) ?? null }));
}

/** worst grade over the newest scan of each repo, per workspace */
export async function latestGrades(env: Env, workspaceIds: string[]): Promise<Map<string, Grade>> {
  const out = new Map<string, Grade[]>();
  for (let i = 0; i < workspaceIds.length; i += 90) {
    const ids = workspaceIds.slice(i, i + 90);
    if (!ids.length) break;
    const r = await env.DB.prepare(
      `SELECT s.workspace_id, s.grade FROM scans s
       JOIN (SELECT repo_id, MAX(created_at) AS m FROM scans WHERE workspace_id IN (${ids.map(() => "?").join(",")}) GROUP BY repo_id) x
         ON x.repo_id = s.repo_id AND x.m = s.created_at`,
    )
      .bind(...ids)
      .all<{ workspace_id: string; grade: Grade }>();
    for (const row of r.results) {
      const list = out.get(row.workspace_id) ?? [];
      list.push(row.grade);
      out.set(row.workspace_id, list);
    }
  }
  return new Map([...out].map(([k, v]) => [k, worstGrade(v)]));
}

export interface SubscriberRow {
  email: string;
  project: string;
  created_at: number;
  confirmed_at: number | null;
  weekly: number;
  weekly_sent_at: number | null;
  /** grade-change mails sent to this follow */
  alerts: number;
}

/** people who follow tracker projects: grade-change mails, and the weekly summary when weekly is 1 */
export async function subscribers(env: Env, limit = 1000): Promise<SubscriberRow[]> {
  const rows = await env.DB.prepare(
    `SELECT f.email, f.project, f.created_at, f.confirmed_at, f.weekly, f.weekly_sent_at,
       (SELECT COUNT(*) FROM tracker_alerts a WHERE a.follow_id = f.id AND a.sent_at IS NOT NULL) AS alerts
     FROM tracker_follows f ORDER BY f.created_at DESC LIMIT ?`,
  )
    .bind(limit)
    .all<SubscriberRow>();
  return rows.results;
}

export interface RepoScanRow {
  created_at: number;
  repo: string;
  repo_id: string;
  workspace: string;
  workspace_id: string;
  owner_email: string | null;
  grade: string;
  assurance: string;
  branch: string;
  commit_sha: string;
  tool_version: string;
  source_url: string;
}

/** newest uploaded scans of customer repositories, with who owns them */
export async function recentScans(env: Env, limit = 200): Promise<RepoScanRow[]> {
  const rows = await env.DB.prepare(
    `SELECT s.created_at, r.name AS repo, r.id AS repo_id, w.name AS workspace, w.id AS workspace_id, s.grade, s.assurance,
       s.branch, s.commit_sha, s.tool_version, s.source_url,
       (SELECT u.email FROM members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = w.id ORDER BY m.role = 'owner' DESC, m.created_at LIMIT 1) AS owner_email
     FROM scans s JOIN repos r ON r.id = s.repo_id JOIN workspaces w ON w.id = s.workspace_id
     ORDER BY s.created_at DESC LIMIT ?`,
  )
    .bind(limit)
    .all<RepoScanRow>();
  return rows.results;
}

export interface CheckRow {
  id: string;
  created_at: number;
  target: string;
  profile: string;
  grade: string | null;
  error: string | null;
  /** first characters of the hashed address, to see repeat visitors without the address */
  visitor: string;
}

/** newest free server checks from the website */
export async function recentChecks(env: Env, limit = 200, failedOnly = false): Promise<CheckRow[]> {
  const rows = await env.DB.prepare(
    `SELECT id, created_at, target, profile, grade, error, substr(ip_hash, 1, 6) AS visitor FROM checks ${failedOnly ? "WHERE grade IS NULL " : ""}ORDER BY created_at DESC LIMIT ?`,
  )
    .bind(limit)
    .all<CheckRow>();
  return rows.results;
}

export const trackerLateDays = 8.5;
export const checkFailShare = 0.5;
export const checkFailMin = 5;

export interface Health {
  checksToday: number;
  checksFailedToday: number;
  checksSameTimeLastWeek: number;
  checkDays: { day: number; n: number }[];
  /** newest tracker scan, and projects scanned within trackerLateDays of all tracked ones */
  trackerLast: number | null;
  trackerFresh: number;
  trackerTotal: number;
  survey: { month: string; done: number; total: number; startedAt: number; finishedAt: number | null } | null;
}

/** what keeps the site useful without anyone signing in: checks, the weekly tracker, the monthly top sites run */
export async function health(env: Env, trackerTotal: number, now = Date.now()): Promise<Health> {
  const dayStart = Math.floor(now / dayMs) * dayMs;
  const first = Math.floor(now / dayMs) - (chartDays - 1);
  const [today, lastWeek, days, tracker, survey] = await env.DB.batch<Record<string, number | string | null>>([
    env.DB.prepare("SELECT COUNT(*) AS n, SUM(CASE WHEN grade IS NULL THEN 1 ELSE 0 END) AS failed FROM checks WHERE created_at >= ?").bind(dayStart),
    env.DB.prepare("SELECT COUNT(*) AS n FROM checks WHERE created_at >= ? AND created_at < ?").bind(dayStart - 7 * dayMs, now - 7 * dayMs),
    env.DB.prepare("SELECT created_at / 86400000 AS d, COUNT(*) AS n FROM checks WHERE created_at >= ? GROUP BY d").bind(first * dayMs),
    env.DB.prepare("SELECT MAX(scanned_at) AS last, COUNT(DISTINCT CASE WHEN scanned_at > ? THEN project END) AS fresh FROM tracker_history").bind(now - trackerLateDays * dayMs),
    env.DB.prepare("SELECT month, next_index, total, started_at, finished_at FROM survey_runs ORDER BY month DESC LIMIT 1"),
  ]);
  const one = (r: D1Result<Record<string, number | string | null>> | undefined) => r?.results[0] ?? {};
  const map = new Map((days?.results ?? []).map((x) => [Math.floor(Number(x.d)), Number(x.n)]));
  const t = one(tracker);
  const s = survey?.results[0];
  return {
    checksToday: Number(one(today).n ?? 0),
    checksFailedToday: Number(one(today).failed ?? 0),
    checksSameTimeLastWeek: Number(one(lastWeek).n ?? 0),
    checkDays: Array.from({ length: chartDays }, (_, i) => ({ day: (first + i) * dayMs, n: map.get(first + i) ?? 0 })),
    trackerLast: t.last == null ? null : Number(t.last),
    trackerFresh: Number(t.fresh ?? 0),
    trackerTotal,
    survey: s
      ? { month: String(s.month), done: Number(s.next_index), total: Number(s.total), startedAt: Number(s.started_at), finishedAt: s.finished_at == null ? null : Number(s.finished_at) }
      : null,
  };
}

/** health lines that need a look: tracker late, most checks today without an answer */
export function healthProblems(h: Health, now = Date.now()): string[] {
  const out: string[] = [];
  if (h.trackerTotal && (h.trackerLast == null || now - h.trackerLast > trackerLateDays * dayMs)) out.push("tracker");
  if (h.checksToday >= checkFailMin && h.checksFailedToday / h.checksToday > checkFailShare) out.push("checks");
  return out;
}

export interface CheckGroup {
  /** newest check of the group, its page is linked */
  id: string;
  created_at: number;
  target: string;
  visitor: string;
  error: string | null;
  /** grade per profile in the order they were asked */
  grades: { profile: string; grade: string | null; id: string }[];
}

export const checkGroupMs = 15 * 60000;

/** the same visitor checking the same server again within 15 minutes (often another profile) shows as one row */
export function groupChecks(rows: CheckRow[]): CheckGroup[] {
  const out: CheckGroup[] = [];
  //rows come newest first; a group grows backwards in time from its newest check
  const open = new Map<string, { g: CheckGroup; oldest: number }>();
  for (const r of rows) {
    const key = `${r.visitor}|${r.target}`;
    const o = open.get(key);
    if (o && o.oldest - r.created_at < checkGroupMs && !o.g.grades.some((x) => x.profile === r.profile)) {
      o.g.grades.unshift({ profile: r.profile, grade: r.grade, id: r.id });
      o.oldest = r.created_at;
      continue;
    }
    const g: CheckGroup = { id: r.id, created_at: r.created_at, target: r.target, visitor: r.visitor, error: r.error, grades: [{ profile: r.profile, grade: r.grade, id: r.id }] };
    open.set(key, { g, oldest: r.created_at });
    out.push(g);
  }
  return out;
}
