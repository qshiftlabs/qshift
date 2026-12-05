import type { Env } from "../env";
import { dayMs } from "./admin";
import { emptyCounts, grades, levels, worstGrade, type Counts, type Grade, type Profile } from "./grade";

//the order findings are listed in, weak today first as it caps the grade (layout.levelOrder)
const listOrder: string[] = ["high", "critical", "medium", "info", "ok"];
const levelOrder = `CASE level ${listOrder.map((l, i) => `WHEN '${l}' THEN ${i}`).join(" ")} ELSE ${levels.length} END`;
export const historyLength = 8;

export interface ScanRow extends Counts {
  id: string;
  repo_id: string;
  created_at: number;
  grade: Grade;
  profile: Profile;
  languages: string;
  files: number;
  suppressed: number;
  commit_sha: string;
  branch: string;
  tool_version: string;
  signed: number;
  revoked_at: number | null;
  assurance: string;
  source_url: string;
  check_code: string | null;
  /** JSON arrays from the upload */
  excluded: string;
  warnings: string;
  level_changes: number;
}

export interface RepoSummary {
  id: string;
  name: string;
  public_badge: number;
  last: ScanRow | null;
  history: Grade[];
}

export interface FixItem {
  rule_id: string;
  level: string;
  algorithm: string;
  description: string;
  fix: string;
  repo: string;
  repo_id: string;
  path: string;
  line: number;
  endpoint: string;
  count: number;
}

export interface Overview {
  repos: RepoSummary[];
  totals: Counts;
  grade: Grade | null;
  prevGrade: Grade | null;
  lastScanAt: number | null;
  fixes: FixItem[];
  fixTotal: number;
}

const scanCols = "id, repo_id, created_at, grade, profile, critical, high, medium, info, ok, endpoint_high AS endpointHigh, waiting, languages, files, suppressed, commit_sha, branch, tool_version, statement IS NOT NULL AS signed, revoked_at, assurance, source_url, check_code, excluded, warnings, level_changes";

export async function overview(env: Env, workspaceId: string, now = Date.now()): Promise<Overview> {
  const [repos, scans] = await Promise.all([
    env.DB.prepare("SELECT id, name, public_badge FROM repos WHERE workspace_id = ? ORDER BY name").bind(workspaceId).all<{ id: string; name: string; public_badge: number }>(),
    //per repo: the newest scans for the history, and the newest one older than 30 days for the trend
    env.DB.prepare(
      `WITH ranked AS (SELECT ${scanCols}, ROW_NUMBER() OVER (PARTITION BY repo_id ORDER BY created_at DESC) AS rn,
       ROW_NUMBER() OVER (PARTITION BY repo_id, created_at <= ? ORDER BY created_at DESC) AS rn_old FROM scans WHERE workspace_id = ?)
       SELECT * FROM ranked WHERE rn <= ? OR (created_at <= ? AND rn_old = 1) ORDER BY created_at DESC`,
    )
      .bind(now - 30 * dayMs, workspaceId, historyLength, now - 30 * dayMs)
      .all<ScanRow>(),
  ]);
  const byRepo = new Map<string, ScanRow[]>();
  for (const s of scans.results) {
    const list = byRepo.get(s.repo_id) ?? [];
    list.push(s);
    byRepo.set(s.repo_id, list);
  }
  const summaries: RepoSummary[] = repos.results.map((r) => {
    const list = byRepo.get(r.id) ?? [];
    return { ...r, last: list[0] ?? null, history: list.slice(0, historyLength).map((s) => s.grade).reverse() };
  });
  //worst first, so the repos that need work are on top
  summaries.sort((a, b) => (b.last ? grades.indexOf(b.last.grade) : -1) - (a.last ? grades.indexOf(a.last.grade) : -1) || a.name.localeCompare(b.name));

  const totals = emptyCounts();
  const latest = summaries.map((r) => r.last).filter((s): s is ScanRow => s !== null);
  for (const s of latest) {
    totals.critical += s.critical;
    totals.high += s.high;
    totals.medium += s.medium;
    totals.info += s.info;
    totals.ok += s.ok;
    totals.endpointHigh += s.endpointHigh;
    totals.waiting += s.waiting;
  }
  const cutoff = now - 30 * dayMs;
  const prev: Grade[] = [];
  for (const list of byRepo.values()) {
    const old = list.find((s) => s.created_at <= cutoff);
    if (old) prev.push(old.grade);
  }

  const { fixes, total } = await topFixes(env, latest.map((s) => s.id));
  return {
    repos: summaries,
    totals,
    grade: latest.length ? worstGrade(latest.map((s) => s.grade)) : null,
    prevGrade: prev.length ? worstGrade(prev) : null,
    lastScanAt: latest.length ? Math.max(...latest.map((s) => s.created_at)) : null,
    fixes,
    fixTotal: total,
  };
}

/** weak today and quantum-vulnerable findings of the given scans, grouped by repository and rule, in the order that lifts the grade:
 * weak settings on live servers (F), other weak findings (D), then quantum-vulnerable ones (C); most places first within each */
export async function topFixes(env: Env, scanIds: string[], limit = 5): Promise<{ fixes: FixItem[]; total: number }> {
  if (!scanIds.length) return { fixes: [], total: 0 };
  const groups = new Map<string, FixItem>();
  //D1 caps bound parameters per query, so go in chunks
  for (let i = 0; i < scanIds.length; i += 90) {
    const ids = scanIds.slice(i, i + 90);
    const rows = await env.DB.prepare(
      `SELECT f.rule_id, f.level, f.algorithm, f.description, f.fix, f.path, f.line, f.endpoint, r.name AS repo, r.id AS repo_id
       FROM findings f JOIN scans s ON s.id = f.scan_id JOIN repos r ON r.id = s.repo_id
       WHERE f.scan_id IN (${ids.map(() => "?").join(",")}) AND f.suppressed = 0 AND f.level IN ('critical', 'high') AND NOT (f.level = 'critical' AND f.waiting_on != '')
       ORDER BY f.level = 'high' DESC, r.name, f.path, f.line`,
    )
      .bind(...ids)
      .all<Omit<FixItem, "count">>();
    for (const r of rows.results) {
      const key = `${r.repo_id}|${r.rule_id}`;
      const g = groups.get(key);
      if (g) g.count++;
      else groups.set(key, { ...r, count: 1 });
    }
  }
  const rank = (f: FixItem) => (f.level === "high" ? (f.endpoint ? 0 : 1) : 2);
  const all = [...groups.values()].sort((a, b) => rank(a) - rank(b) || b.count - a.count);
  return { fixes: all.slice(0, limit), total: all.length };
}

export interface FindingRow {
  rule_id: string;
  level: string;
  algorithm: string;
  primitive: string;
  key_size: number;
  path: string;
  line: number;
  endpoint: string;
  snippet: string;
  description: string;
  fix: string;
  fix_doc_url: string;
  suppressed: number;
  suppress_reason: string;
  waiting_on: string;
}

export async function repoDetail(env: Env, workspaceId: string, repoId: string) {
  const repo = await env.DB.prepare("SELECT id, name, public_badge, created_at FROM repos WHERE id = ? AND workspace_id = ?")
    .bind(repoId, workspaceId)
    .first<{ id: string; name: string; public_badge: number; created_at: number }>();
  if (!repo) return null;
  const scans = await env.DB.prepare(`SELECT ${scanCols} FROM scans WHERE repo_id = ? ORDER BY created_at DESC LIMIT 30`).bind(repoId).all<ScanRow>();
  const last = scans.results[0] ?? null;
  const findings = last
    ? (
        await env.DB.prepare(
          `SELECT rule_id, level, algorithm, primitive, key_size, path, line, endpoint, snippet, description, fix, fix_doc_url, suppressed, suppress_reason, waiting_on
           FROM findings WHERE scan_id = ? ORDER BY suppressed, ${levelOrder}, path, line`,
        )
          .bind(last.id)
          .all<FindingRow>()
      ).results
    : [];
  return { repo, scans: scans.results, last, findings };
}
