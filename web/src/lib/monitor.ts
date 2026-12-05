// Daily server monitoring of Team workspaces: probes each saved server, keeps the result and mails what got worse.
import type { Env } from "../env";
import { errorText } from "../views/check";
import { fmtDate, levelLabel } from "../views/layout";
import { dayMs } from "./admin";
import { CheckError, probe, probeReady, toView } from "./check";
import { newId } from "./crypto";
import { grades, parseProfile, waits, type Grade } from "./grade";
import { sendMail } from "./mail";

/** a server is due again this long after its last check */
export const dueMs = 20 * 3600000;
/** servers one cron run checks at most, one after the other, oldest check first */
export const monitorBatch = 60;
/** stop starting new checks after this, well inside the cron's wall time */
export const monitorBudgetMs = 10 * 60000;
export const certWarnDays = 21;
/** checks in a row without an answer before members get told */
export const failsToAlert = 2;
/** checks by hand (adding a server, Check now) per workspace and hour */
export const manualPerHour = 10;

export interface ServerRow {
  id: string;
  workspace_id: string;
  target: string;
  profile: string;
  created_at: number;
  last_checked_at: number | null;
  grade: Grade | null;
  findings: string;
  result: string | null;
  error: string | null;
  fails: number;
  cert_warned: number | null;
}

const jsonList = (s: string): string[] => {
  try {
    const v = JSON.parse(s) as unknown;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
};

/** a target as people write it: no tls:// and no default port */
export const hostOf = (t: string) => t.replace(/^tls:\/\//, "").replace(/:443$/, "");

/** end date of the server's own certificate, from the probe's first endpoint */
export function certUntil(endpoint: Record<string, unknown> | null): number | null {
  const certs = endpoint?.certificates;
  const first = Array.isArray(certs) ? (certs[0] as { notAfter?: unknown } | undefined) : undefined;
  return typeof first?.notAfter === "string" ? Date.parse(first.notAfter) || null : null;
}

/** probes one server, stores the result and what changed since the last check; throws a CheckError when the probe service fails */
export async function checkServer(env: Env, s: ServerRow, now = Date.now()): Promise<void> {
  const profile = parseProfile(s.profile) ?? "cnsa2";
  const answer = await probe(env, s.target, profile);
  const changes: string[] = [];
  const resultId = newId();
  if (answer.result) {
    const v = toView({ id: resultId, target: s.target, profile, created_at: now, error: null, result: answer.result });
    const grade = v.grade ?? "A";
    const found = [...new Set(v.findings.filter((f) => (f.level === "high" || f.level === "critical") && !waits(f)).map((f) => `${levelLabel[f.level]}: ${f.algorithm || f.ruleId}`))];
    //the first answer is the starting point, nothing to compare with
    if (s.grade) {
      if (grades.indexOf(grade) > grades.indexOf(s.grade)) changes.push(`Grade went from ${s.grade} to ${grade}.`);
      const before = new Set(jsonList(s.findings));
      for (const f of found) if (!before.has(f)) changes.push(`New finding, ${f}.`);
    }
    const until = certUntil(v.endpoint);
    let warned = s.cert_warned;
    if (until && until - now < certWarnDays * dayMs && warned !== until) {
      changes.push(until < now ? `The certificate expired on ${fmtDate(until)}.` : `The certificate expires on ${fmtDate(until)}.`);
      warned = until;
    }
    await env.DB.batch([
      env.DB.prepare("UPDATE servers SET last_checked_at = ?, grade = ?, findings = ?, result = ?, error = NULL, fails = 0, cert_warned = ? WHERE id = ?").bind(
        now,
        grade,
        JSON.stringify(found),
        answer.result,
        warned,
        s.id,
      ),
      resultInsert(env, resultId, s, now, { grade, error: null, high: v.counts.high, critical: v.counts.critical, certUntil: until, changes }),
    ]);
  } else {
    const fails = s.fails + 1;
    if (fails === failsToAlert) changes.push(`No answer in the last ${failsToAlert} checks. ${errorText(answer.error ?? "")}`);
    await env.DB.batch([
      env.DB.prepare("UPDATE servers SET last_checked_at = ?, error = ?, fails = ? WHERE id = ?").bind(now, answer.error, fails, s.id),
      resultInsert(env, resultId, s, now, { grade: null, error: answer.error, high: 0, critical: 0, certUntil: null, changes }),
    ]);
  }
}

function resultInsert(
  env: Env,
  id: string,
  s: ServerRow,
  now: number,
  r: { grade: string | null; error: string | null; high: number; critical: number; certUntil: number | null; changes: string[] },
): D1PreparedStatement {
  return env.DB.prepare(
    "INSERT INTO server_results (id, server_id, workspace_id, created_at, grade, error, high, critical, cert_until, changes, mailed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
  ).bind(id, s.id, s.workspace_id, now, r.grade, r.error, r.high, r.critical, r.certUntil, JSON.stringify(r.changes), r.changes.length ? 0 : 1);
}

/** the cron part: due servers of Team workspaces one by one, then the alert mails */
export async function monitor(env: Env, now = Date.now(), budgetMs = monitorBudgetMs): Promise<{ checked: number; mailed: number }> {
  let checked = 0;
  let ready = true;
  try {
    probeReady(env);
  } catch {
    ready = false;
  }
  if (ready) {
    const due = await env.DB.prepare(
      `SELECT s.* FROM servers s JOIN workspaces w ON w.id = s.workspace_id
       WHERE w.plan = 'team' AND w.disabled = 0 AND (s.last_checked_at IS NULL OR s.last_checked_at < ?)
       ORDER BY s.last_checked_at IS NOT NULL, s.last_checked_at, s.id LIMIT ?`,
    )
      .bind(now - dueMs, monitorBatch)
      .all<ServerRow>();
    const start = Date.now();
    for (const s of due.results) {
      if (Date.now() - start > budgetMs) break;
      try {
        await checkServer(env, s, now);
        checked++;
      } catch (e) {
        //service busy or down: the rest stay due for the next run
        if (e instanceof CheckError) break;
        throw e;
      }
    }
  }
  return { checked, mailed: await sendAlerts(env, now) };
}

/** one mail per workspace and day at most, to every member, listing all changes not mailed yet */
export async function sendAlerts(env: Env, now = Date.now()): Promise<number> {
  const rows = await env.DB.prepare(
    `SELECT r.id, r.workspace_id, w.name, s.target, r.changes FROM server_results r
     JOIN servers s ON s.id = r.server_id JOIN workspaces w ON w.id = r.workspace_id
     WHERE r.mailed = 0 AND r.created_at > ? AND w.plan = 'team' AND w.disabled = 0
     ORDER BY r.workspace_id, s.target, r.created_at`,
  )
    .bind(now - 2 * dayMs)
    .all<{ id: string; workspace_id: string; name: string; target: string; changes: string }>();
  const byWs = new Map<string, typeof rows.results>();
  for (const r of rows.results) byWs.set(r.workspace_id, [...(byWs.get(r.workspace_id) ?? []), r]);
  let mailed = 0;
  for (const [wsId, list] of byWs) {
    const recent = await env.DB.prepare("SELECT 1 FROM mail_log WHERE kind = 'server_alert' AND ref = ? AND created_at > ?").bind(wsId, now - dueMs).first();
    if (recent) continue;
    const byTarget = new Map<string, string[]>();
    for (const r of list) byTarget.set(r.target, [...(byTarget.get(r.target) ?? []), ...jsonList(r.changes)]);
    const lines = [...byTarget].map(([t, cs]) => `${hostOf(t)}\n${cs.map((x) => `- ${x}`).join("\n")}`).join("\n\n");
    const url = `${env.APP_URL}/app/servers`;
    const members = await env.DB.prepare("SELECT u.email FROM members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = ?").bind(wsId).all<{ email: string }>();
    const n = byTarget.size;
    for (const m of members.results) {
      await sendMail(env, {
        to: m.email,
        kind: "server_alert",
        ref: wsId,
        subject: `${n} ${n === 1 ? "server" : "servers"} in ${list[0]!.name} changed`,
        button: { label: "Open servers", url },
        text: `Hi,\n\nthe daily check of the servers in ${list[0]!.name} found this:\n\n${lines}\n\n${url}\n\nQShift Labs`,
      });
    }
    const ids = list.map((r) => r.id);
    for (let i = 0; i < ids.length; i += 90) {
      const part = ids.slice(i, i + 90);
      await env.DB.prepare(`UPDATE server_results SET mailed = 1 WHERE id IN (${part.map(() => "?").join(",")})`).bind(...part).run();
    }
    mailed++;
  }
  return mailed;
}
