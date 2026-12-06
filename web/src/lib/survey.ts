// Monthly statistics of the top sites (survey/sites.json, from the Tranco list): the hourly cron checks a
// few sites per run with the same probe as the free server check, one at a time, and when every site is
// done only the totals are kept. Results of single sites are never shown and are deleted with the run.
import list from "../../../survey/sites.json";
import type { Env } from "../env";
import { CheckError, probe, probeReady, toView } from "./check";
import { grades, type Grade } from "./grade";
import { loadOptouts, optedOutText } from "./optout";
import { serverPq } from "./pack";

export const surveySites: string[] = list.sites;
export const surveyList = { source: list.source, listId: list.listId, url: list.url, retrieved: list.retrieved };
/** sites one cron run starts at most (up to 2 probe calls each, under the free plan's 50 subrequests), and the time after which it starts no more */
export const surveyBatch = 20;
export const surveyBudgetMs = 9 * 60000;
/** sites counted apart as the very top */
export const topBand = 100;

export type SiteState = "checked" | "no-answer" | "opted-out";
export type CertKey = "rsa" | "ecdsa" | "ed25519" | "other";

export interface SiteRow {
  state: SiteState;
  pq: "cnsa2" | "yes" | "accepted" | "no" | "unknown" | null;
  tls13: number | null;
  old_tls: number | null;
  rsa_kex: number | null;
  weak_cipher: number | null;
  cert_key: CertKey | null;
  grade: Grade | null;
}

export interface BandStats {
  checked: number;
  pq: number;
  pqCnsa2: number;
  /** accept post-quantum key exchange but pick classic when a browser offers both */
  pqNotPreferred: number;
  tls13: number;
  oldTls: number;
  rsaKex: number;
  weakCipher: number;
  certKey: Record<CertKey, number>;
  grades: Record<string, number>;
}

export interface SurveyStats {
  total: number;
  noAnswer: number;
  optedOut: number;
  all: BandStats;
  top: BandStats;
}

export interface SurveyRun {
  month: string;
  list_id: string;
  total: number;
  next_index: number;
  started_at: number;
  finished_at: number | null;
  stats: string | null;
}

export const monthOf = (now: number) => new Date(now).toISOString().slice(0, 7);

export function certKeyOf(alg: unknown): CertKey | null {
  if (typeof alg !== "string" || !alg) return null;
  const a = alg.toLowerCase();
  if (a.includes("rsa")) return "rsa";
  if (a.includes("ecdsa") || a.startsWith("ec")) return "ecdsa";
  if (a.includes("ed25519") || a.includes("ed448")) return "ed25519";
  return "other";
}

/** what one probe answer counts as; null result = no answer */
export function siteRow(target: string, result: string | null, error: string | null): SiteRow {
  const empty = { pq: null, tls13: null, old_tls: null, rsa_kex: null, weak_cipher: null, cert_key: null, grade: null };
  if (error === optedOutText) return { state: "opted-out", ...empty };
  if (!result) return { state: "no-answer", ...empty };
  const v = toView({ id: "", target, profile: "cnsa2", created_at: 0, error: null, result });
  const ep = v.endpoint ?? {};
  const versions = Array.isArray(ep.versions) ? (ep.versions as unknown[]).map(String) : [];
  const certs = Array.isArray(ep.certificates) ? (ep.certificates as { keyAlgorithm?: unknown }[]) : [];
  const ids = new Set(v.findings.map((f) => f.ruleId));
  return {
    state: "checked",
    pq: serverPq(v),
    tls13: versions.includes("TLS 1.3") ? 1 : 0,
    old_tls: ids.has("tls-old-version") ? 1 : 0,
    rsa_kex: ep.rsaKeyExchange === true ? 1 : 0,
    weak_cipher: typeof ep.weakCipher === "string" && ep.weakCipher ? 1 : 0,
    cert_key: certKeyOf(certs[0]?.keyAlgorithm),
    grade: v.grade,
  };
}

function emptyBand(): BandStats {
  return { checked: 0, pq: 0, pqCnsa2: 0, pqNotPreferred: 0, tls13: 0, oldTls: 0, rsaKex: 0, weakCipher: 0, certKey: { rsa: 0, ecdsa: 0, ed25519: 0, other: 0 }, grades: Object.fromEntries(grades.map((g) => [g, 0])) };
}

/** totals of a finished run; rows are (rank index, row) */
export function statsOf(total: number, rows: (SiteRow & { idx: number })[]): SurveyStats {
  const s: SurveyStats = { total, noAnswer: 0, optedOut: 0, all: emptyBand(), top: emptyBand() };
  for (const r of rows) {
    if (r.state === "opted-out") s.optedOut++;
    if (r.state === "no-answer") s.noAnswer++;
    if (r.state !== "checked") continue;
    for (const b of r.idx < topBand ? [s.all, s.top] : [s.all]) {
      b.checked++;
      if (r.pq === "yes" || r.pq === "cnsa2") b.pq++;
      if (r.pq === "cnsa2") b.pqCnsa2++;
      if (r.pq === "accepted") b.pqNotPreferred++;
      b.tls13 += r.tls13 ?? 0;
      b.oldTls += r.old_tls ?? 0;
      b.rsaKex += r.rsa_kex ?? 0;
      b.weakCipher += r.weak_cipher ?? 0;
      if (r.cert_key) b.certKey[r.cert_key]++;
      if (r.grade) b.grades[r.grade] = (b.grades[r.grade] ?? 0) + 1;
    }
  }
  return s;
}

async function checkSite(env: Env, host: string, optouts: string[]): Promise<SiteRow> {
  let target = `tls://${host}:443`;
  let a = await probe(env, target, "cnsa2", optouts);
  //many listed names only answer on www
  if (!a.result && a.error !== optedOutText && !host.startsWith("www.")) {
    target = `tls://www.${host}:443`;
    a = await probe(env, target, "cnsa2", optouts);
  }
  return siteRow(target, a.result, a.error);
}

/** checks the next sites of this month's run; starts the run when the month has none, stores the totals when the last site is done */
export async function survey(env: Env, now = Date.now(), budgetMs = surveyBudgetMs, sites = surveySites): Promise<{ checked: number; finished: boolean }> {
  try {
    probeReady(env);
  } catch {
    return { checked: 0, finished: false };
  }
  const month = monthOf(now);
  await env.DB.prepare("INSERT OR IGNORE INTO survey_runs (month, list_id, total, started_at) VALUES (?, ?, ?, ?)").bind(month, list.listId, sites.length, now).run();
  const run = await env.DB.prepare("SELECT * FROM survey_runs WHERE month = ?").bind(month).first<SurveyRun>();
  if (!run || run.finished_at) return { checked: 0, finished: !!run?.finished_at };
  const optouts = await loadOptouts(env);
  const start = Date.now();
  let i = run.next_index;
  let checked = 0;
  while (i < run.total && checked < surveyBatch && Date.now() - start < budgetMs) {
    const host = sites[i];
    let row: SiteRow;
    try {
      row = host ? await checkSite(env, host, optouts) : siteRow("", null, null);
    } catch (e) {
      //checker busy or down: this site stays next for the next run
      if (e instanceof CheckError) break;
      throw e;
    }
    await env.DB.batch([
      env.DB.prepare(
        "INSERT OR REPLACE INTO survey_sites (month, idx, state, pq, tls13, old_tls, rsa_kex, weak_cipher, cert_key, grade) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      ).bind(month, i, row.state, row.pq, row.tls13, row.old_tls, row.rsa_kex, row.weak_cipher, row.cert_key, row.grade),
      env.DB.prepare("UPDATE survey_runs SET next_index = ? WHERE month = ?").bind(i + 1, month),
    ]);
    i++;
    checked++;
  }
  if (i < run.total) return { checked, finished: false };
  const rows = await env.DB.prepare("SELECT idx, state, pq, tls13, old_tls, rsa_kex, weak_cipher, cert_key, grade FROM survey_sites WHERE month = ?").bind(month).all<SiteRow & { idx: number }>();
  const stats = statsOf(run.total, rows.results);
  await env.DB.batch([
    env.DB.prepare("UPDATE survey_runs SET finished_at = ?, stats = ? WHERE month = ?").bind(Date.now(), JSON.stringify(stats), month),
    env.DB.prepare("DELETE FROM survey_sites WHERE month = ?").bind(month),
  ]);
  return { checked, finished: true };
}

export interface SurveyView {
  latest: (SurveyRun & { s: SurveyStats }) | null;
  history: (SurveyRun & { s: SurveyStats })[];
  running: SurveyRun | null;
  /** totals of the sites the running month has checked so far */
  partial: SurveyStats | null;
}

export async function loadSurvey(env: Env): Promise<SurveyView> {
  const rows = await env.DB.prepare("SELECT * FROM survey_runs ORDER BY month DESC LIMIT 24").all<SurveyRun>();
  const done = rows.results
    .filter((r) => r.finished_at && r.stats)
    .map((r) => ({ ...r, s: JSON.parse(r.stats!) as SurveyStats }));
  const running = rows.results.find((r) => !r.finished_at) ?? null;
  let partial: SurveyStats | null = null;
  if (running?.next_index) {
    const sites = await env.DB.prepare("SELECT idx, state, pq, tls13, old_tls, rsa_kex, weak_cipher, cert_key, grade FROM survey_sites WHERE month = ?").bind(running.month).all<SiteRow & { idx: number }>();
    partial = statsOf(running.total, sites.results);
  }
  return { latest: done[0] ?? null, history: done, running, partial };
}

export interface Pace {
  from: string;
  to: string;
  /** change of the post-quantum share in percentage points per month */
  perMonth: number;
  /** year the share would reach 100% at this pace; null when it does not grow */
  fullBy: number | null;
}

const monthIndex = (m: string) => Number(m.slice(0, 4)) * 12 + Number(m.slice(5, 7)) - 1;

/** pace of post-quantum key exchange between the oldest and newest finished run; history is newest first */
export function paceOf(history: { month: string; s: SurveyStats }[]): Pace | null {
  const newest = history[0];
  const oldest = history[history.length - 1];
  if (!newest || !oldest || newest === oldest) return null;
  const months = monthIndex(newest.month) - monthIndex(oldest.month);
  if (months <= 0 || !newest.s.all.checked || !oldest.s.all.checked) return null;
  const share = (s: SurveyStats) => (100 * s.all.pq) / s.all.checked;
  const now = share(newest.s);
  const perMonth = (now - share(oldest.s)) / months;
  const fullBy = perMonth > 0.05 ? Math.floor((monthIndex(newest.month) + Math.ceil((100 - now) / perMonth)) / 12) : null;
  return { from: oldest.month, to: newest.month, perMonth: Math.round(perMonth * 10) / 10, fullBy };
}
