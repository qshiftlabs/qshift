// Open-source tracker: weekly scans of well-known public projects, run on GitHub's machines by
// .github/workflows/tracker.yml and shown on /open-source. The repos come from tracker/projects.json.
import list from "../../../tracker/projects.json";
import type { Env } from "../env";
import { countFindings, gradeOf, levels, parseProfile, type Grade, type Level, type Profile } from "./grade";
import { parseFindings, UploadError, type RawFinding } from "./ingest";
import { priorityOf, type Priority } from "./pack";

export interface TrackedProject {
  repo: string;
  name: string;
  category: string;
}

export const trackedProjects: TrackedProject[] = list.projects;
export const trackerCategories: Record<string, string> = list.categories;
export interface CategoryPage {
  id: string;
  slug: string;
  /** lower case, after "Post-quantum readiness of" */
  title: string;
  intro: string;
}
export const categoryPages: CategoryPage[] = Object.entries(list.categoryPages as Record<string, Omit<CategoryPage, "id">>).map(([id, c]) => ({ id, ...c }));
export const categoryBySlug = (slug: string) => categoryPages.find((c) => c.slug === slug.toLowerCase());
export const projectOf = (repo: string) => trackedProjects.find((p) => p.repo.toLowerCase() === repo.toLowerCase());

/** places kept per group, and groups kept per project */
export const placesPerGroup = 10;
export const maxGroups = 200;
export const historyKept = 52;

export interface TrackerGroup {
  rule: string;
  level: Level;
  priority: Priority | null;
  algorithm: string;
  description: string;
  fix: string;
  count: number;
  places: { path: string; line: number }[];
}

export interface TrackerRow {
  project: string;
  commit_sha: string;
  scanned_at: number;
  tool_version: string;
  files: number;
  languages: string;
  profile: Profile;
  grade: Grade;
  critical: number;
  high: number;
  medium: number;
  ok: number;
  waiting: number;
  suppressed: number;
  groups: string;
}

export const publicRepoOnlyRules = ["key-private-in-repo"];

const rank = (l: Level) => ["high", "critical", "medium", "info", "ok"].indexOf(l);

/** grades a qshift JSON result the same way as an upload and stores it as the project's latest scan */
export async function storeTrackerResult(env: Env, repo: string, commit: string, body: unknown, now = Date.now()): Promise<{ grade: Grade; alerts: number }> {
  const p = projectOf(repo);
  if (!p) throw new UploadError("this repository is not on the tracker list (tracker/projects.json)");
  if (!/^[0-9a-f]{40,64}$/.test(commit)) throw new UploadError("commit must be the full commit hash");
  if (typeof body !== "object" || body === null || (body as { tool?: unknown }).tool !== "qshift") throw new UploadError("body is not a qshift JSON result");
  const b = body as { version?: unknown; filesScanned?: unknown; findings?: unknown; profile?: unknown; languages?: unknown };
  const profile = parseProfile(b.profile);
  if (!profile) throw new UploadError("profile must be cnsa2, nist or eu");
  const files = typeof b.filesScanned === "number" ? Math.trunc(b.filesScanned) : 0;
  if (files <= 0) throw new UploadError("nothing was scanned (0 files)");
  //a private key published in a public repository is a test or example key, not a secret: listed, not graded
  const raw = (Array.isArray(b.findings) ? (b.findings as RawFinding[]) : []).map((f) => (publicRepoOnlyRules.includes(String(f.ruleId)) ? { ...f, level: "info" } : f));
  const { rows, suppressed } = parseFindings(raw, profile, false);
  const counts = countFindings(rows.map((r) => ({ level: r.level, endpoint: r.endpoint, suppressed: r.suppressed === 1, waitingOn: r.waitingOn })));
  const grade = gradeOf(counts);

  const groups = new Map<string, TrackerGroup>();
  for (const r of rows) {
    if (r.suppressed || r.level === "info") continue;
    const key = `${r.ruleId}|${r.algorithm}|${r.level}`;
    let g = groups.get(key);
    if (!g) {
      g = {
        rule: r.ruleId,
        level: r.level,
        priority: priorityOf({ level: r.level, primitive: r.primitive, rule_id: r.ruleId, waiting_on: r.waitingOn }),
        algorithm: r.keySize && !r.algorithm.includes(String(r.keySize)) ? `${r.algorithm} ${r.keySize}` : r.algorithm,
        description: r.description,
        fix: r.fix,
        count: 0,
        places: [],
      };
      groups.set(key, g);
    }
    g.count++;
    if (g.places.length < placesPerGroup && r.path) g.places.push({ path: r.path, line: r.line });
  }
  const kept = [...groups.values()].sort((x, y) => rank(x.level) - rank(y.level) || y.count - x.count).slice(0, maxGroups);
  const langs = Array.isArray(b.languages) ? b.languages.filter((x): x is string => typeof x === "string").slice(0, 30).map((x) => x.slice(0, 30)) : [];
  const version = typeof b.version === "string" ? b.version.slice(0, 40) : "";

  const before = await env.DB.prepare("SELECT grade, critical, high, medium, ok, waiting, suppressed, tool_version FROM tracker WHERE project = ?")
    .bind(p.repo)
    .first<Pick<TrackerRow, "grade" | "critical" | "high" | "medium" | "ok" | "waiting" | "suppressed" | "tool_version">>();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO tracker (project, commit_sha, scanned_at, tool_version, files, languages, profile, grade, critical, high, medium, ok, waiting, suppressed, groups)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (project) DO UPDATE SET commit_sha = excluded.commit_sha, scanned_at = excluded.scanned_at, tool_version = excluded.tool_version,
         files = excluded.files, languages = excluded.languages, profile = excluded.profile, grade = excluded.grade, critical = excluded.critical,
         high = excluded.high, medium = excluded.medium, ok = excluded.ok, waiting = excluded.waiting, suppressed = excluded.suppressed, groups = excluded.groups`,
    ).bind(p.repo, commit, now, version, files, [...new Set(langs)].sort().join(","), profile, grade, counts.critical, counts.high, counts.medium, counts.ok, counts.waiting, suppressed, JSON.stringify(kept)),
    env.DB.prepare("INSERT OR REPLACE INTO tracker_history (project, scanned_at, commit_sha, grade, critical, high, tool_version, no_crypto) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").bind(
      p.repo, now, commit, grade, counts.critical, counts.high, version,
      noCryptoFound({ critical: counts.critical, high: counts.high, medium: counts.medium, ok: counts.ok, waiting: counts.waiting, suppressed }) ? 1 : 0,
    ),
    env.DB.prepare(
      "DELETE FROM tracker_history WHERE project = ? AND scanned_at NOT IN (SELECT scanned_at FROM tracker_history WHERE project = ? ORDER BY scanned_at DESC LIMIT ?)",
    ).bind(p.repo, p.repo, historyKept),
  ]);
  //people following the project get a mail when the shown grade moves
  let alerts = 0;
  if (before) {
    const shown = (r: Pick<TrackerRow, "grade" | "critical" | "high" | "medium" | "ok" | "waiting" | "suppressed">): ShownGrade => (noCryptoFound(r) ? "?" : r.grade);
    const from = shown(before);
    const to = shown({ grade, critical: counts.critical, high: counts.high, medium: counts.medium, ok: counts.ok, waiting: counts.waiting, suppressed });
    if (from !== to) {
      const r = await env.DB.prepare(
        "INSERT INTO tracker_alerts (follow_id, project, from_grade, to_grade, new_rules, created_at) SELECT id, project, ?, ?, ?, ? FROM tracker_follows WHERE project = ? AND confirmed_at IS NOT NULL",
      )
        .bind(from, to, before.tool_version && before.tool_version !== version ? version : "", now, p.repo)
        .run();
      alerts = r.meta.changes ?? 0;
    }
  }
  return { grade, alerts };
}

/** a scan without any cryptography gets no grade: the project may use a library the scanner does not know yet */
export const noCryptoFound = (r: Pick<TrackerRow, "critical" | "high" | "medium" | "ok" | "waiting" | "suppressed">) => r.critical + r.high + r.medium + r.ok + r.waiting + r.suppressed === 0;

/** grade as shown: "?" when the scan found no cryptography */
export type ShownGrade = Grade | "?";

export interface GradeChange {
  from: ShownGrade;
  to: ShownGrade;
  /** the scanner version changed in between, so the move may come from new rules rather than the project's code */
  newRules: boolean;
}

export interface TrackerEntry extends TrackedProject {
  row: TrackerRow | null;
  history: Grade[];
  /** grade change against the last scan at least a week before, null when there is none or nothing moved */
  change: GradeChange | null;
  /** a scan at least a week older exists to compare with */
  compared: boolean;
  /** every kept scan, oldest first, one per commit */
  scans: { at: number; grade: ShownGrade }[];
}

export const weekBackMs = 5 * 86400000;

export async function loadTracker(env: Env): Promise<TrackerEntry[]> {
  const [rows, hist] = await env.DB.batch([
    env.DB.prepare("SELECT project, commit_sha, scanned_at, tool_version, files, languages, profile, grade, critical, high, medium, ok, waiting, suppressed, '' AS groups FROM tracker"),
    env.DB.prepare("SELECT project, grade, commit_sha, scanned_at, tool_version, no_crypto FROM tracker_history ORDER BY scanned_at"),
  ]);
  const byRepo = new Map(((rows?.results ?? []) as TrackerRow[]).map((r) => [r.project, r]));
  const history = new Map<string, Grade[]>();
  const scans = new Map<string, { at: number; grade: ShownGrade }[]>();
  //a rescan of the same commit (new scanner rules) replaces that commit's grade instead of adding one
  const lastCommit = new Map<string, string>();
  type Hist = { project: string; grade: Grade; commit_sha: string; scanned_at: number; tool_version: string; no_crypto: number };
  const all = (hist?.results ?? []) as Hist[];
  for (const h of all) {
    const list = history.get(h.project) ?? [];
    const sl = scans.get(h.project) ?? [];
    const g: ShownGrade = h.no_crypto ? "?" : h.grade;
    if (lastCommit.get(h.project) === h.commit_sha) {
      list.pop();
      //same commit rescanned: keep when it was first seen, take the newer grade
      const prev = sl.pop();
      sl.push({ at: prev?.at ?? h.scanned_at, grade: g });
    } else {
      sl.push({ at: h.scanned_at, grade: g });
    }
    list.push(h.grade);
    history.set(h.project, list);
    scans.set(h.project, sl);
    lastCommit.set(h.project, h.commit_sha);
  }
  return trackedProjects.map((p) => {
    const row = byRepo.get(p.repo) ?? null;
    let change: GradeChange | null = null;
    let compared = false;
    if (row) {
      const before = all.filter((h) => h.project === p.repo && h.scanned_at <= row.scanned_at - weekBackMs).pop();
      if (before) {
        compared = true;
        const from: ShownGrade = before.no_crypto ? "?" : before.grade;
        const to: ShownGrade = noCryptoFound(row) ? "?" : row.grade;
        if (from !== to) change = { from, to, newRules: !!before.tool_version && before.tool_version !== row.tool_version };
      }
    }
    return { ...p, row, history: (history.get(p.repo) ?? []).slice(-12), change, compared, scans: scans.get(p.repo) ?? [] };
  });
}

export const maxCardBytes = 400 * 1024;
const pngMagic = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/** keeps the preview image only for the commit the project page shows, so image and page always agree */
export async function storeTrackerCard(env: Env, repo: string, commit: string, png: Uint8Array, now = Date.now()): Promise<void> {
  const project = projectOf(repo);
  if (!project) throw new UploadError("this project is not on the tracker list");
  if (png.length < 100 || !pngMagic.every((b, i) => png[i] === b)) throw new UploadError("the image is not a PNG");
  const row = await env.DB.prepare("SELECT commit_sha FROM tracker WHERE project = ?").bind(project.repo).first<{ commit_sha: string }>();
  if (!row || row.commit_sha !== commit) throw new UploadError("the image is not for the commit of the latest scan");
  await env.DB.prepare("INSERT INTO tracker_cards (project, commit_sha, png, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(project) DO UPDATE SET commit_sha = excluded.commit_sha, png = excluded.png, created_at = excluded.created_at")
    .bind(project.repo, commit, png, now)
    .run();
}

export const categoryCardKey = (id: string) => `category:${id}`;

/** preview image of the whole list ("all") or of one category page; drawn from the public data, so no commit check */
export async function storeCategoryCard(env: Env, id: string, png: Uint8Array, now = Date.now()): Promise<void> {
  if (id !== "all" && !categoryPages.some((c) => c.id === id)) throw new UploadError("unknown category");
  if (png.length < 100 || !pngMagic.every((b, i) => png[i] === b)) throw new UploadError("the image is not a PNG");
  await env.DB.prepare("INSERT INTO tracker_cards (project, commit_sha, png, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(project) DO UPDATE SET commit_sha = excluded.commit_sha, png = excluded.png, created_at = excluded.created_at")
    .bind(categoryCardKey(id), String(now), png, now)
    .run();
}

export async function loadCategoryCard(env: Env, id: string): Promise<{ commit_sha: string; png: Uint8Array } | null> {
  const r = await env.DB.prepare("SELECT commit_sha, png FROM tracker_cards WHERE project = ?").bind(categoryCardKey(id)).first<{ commit_sha: string; png: number[] | ArrayBuffer }>();
  return r ? { commit_sha: r.commit_sha, png: new Uint8Array(r.png) } : null;
}

export async function hasCategoryCard(env: Env, id: string): Promise<string | null> {
  const r = await env.DB.prepare("SELECT commit_sha FROM tracker_cards WHERE project = ?").bind(categoryCardKey(id)).first<{ commit_sha: string }>();
  return r?.commit_sha ?? null;
}

export async function loadTrackerCard(env: Env, repo: string): Promise<{ commit_sha: string; png: Uint8Array } | null> {
  const project = projectOf(repo);
  if (!project) return null;
  //D1 hands blobs back as an array of numbers
  const r = await env.DB.prepare("SELECT commit_sha, png FROM tracker_cards WHERE project = ?").bind(project.repo).first<{ commit_sha: string; png: number[] | ArrayBuffer }>();
  return r ? { commit_sha: r.commit_sha, png: new Uint8Array(r.png) } : null;
}

export async function loadTrackedProject(env: Env, repo: string): Promise<{ project: TrackedProject; row: TrackerRow | null; groups: TrackerGroup[]; history: { scanned_at: number; grade: Grade; commit_sha: string }[]; cardCommit: string | null } | null> {
  const project = projectOf(repo);
  if (!project) return null;
  const [row, hist, card] = await Promise.all([
    env.DB.prepare("SELECT * FROM tracker WHERE project = ?").bind(project.repo).first<TrackerRow>(),
    env.DB.prepare("SELECT scanned_at, grade, commit_sha FROM tracker_history WHERE project = ? ORDER BY scanned_at DESC LIMIT 60").bind(project.repo).all<{ scanned_at: number; grade: Grade; commit_sha: string }>(),
    env.DB.prepare("SELECT commit_sha FROM tracker_cards WHERE project = ?").bind(project.repo).first<{ commit_sha: string }>(),
  ]);
  let groups: TrackerGroup[] = [];
  try {
    groups = row ? (JSON.parse(row.groups) as TrackerGroup[]).filter((g) => levels.includes(g.level)) : [];
  } catch {
    groups = [];
  }
  const seen = new Set<string>();
  const history = hist.results.filter((h) => !seen.has(h.commit_sha) && seen.add(h.commit_sha)).slice(0, 12);
  return { project, row, groups, history, cardCommit: card?.commit_sha ?? null };
}

export interface ImproveStep {
  title: string;
  fix: string;
  /** folder most of the places are in, when most are in one */
  where: string;
  count: number;
  from: Grade;
  to: Grade;
  /** a signature a blockchain protocol fixes, so one team cannot change it alone */
  protocolBound: boolean;
}

const mostlyIn = (places: { path: string }[]): string => {
  const dirs = new Map<string, number>();
  for (const p of places) {
    const d = p.path.includes("/") ? p.path.slice(0, p.path.lastIndexOf("/") + 1) : "";
    dirs.set(d, (dirs.get(d) ?? 0) + 1);
  }
  const [dir, n] = [...dirs].sort((a, b) => b[1] - a[1])[0] ?? ["", 0];
  return dir && n * 2 > places.length ? dir : "";
};

/** up to 3 changes in the order that raises the grade fastest: weak today, the biggest quantum-vulnerable groups, then below the profile */
export function improveSteps(project: TrackedProject, r: TrackerRow, groups: TrackerGroup[]): ImproveStep[] {
  const counts = { critical: r.critical, high: r.high, medium: r.medium, info: 0, ok: r.ok, endpointHigh: 0, waiting: r.waiting };
  const steps: ImproveStep[] = [];
  const step = (title: string, fix: string, list: TrackerGroup[], change: Partial<typeof counts>, protocolBound = false) => {
    const from = gradeOf(counts);
    Object.assign(counts, change);
    steps.push({ title, fix, where: mostlyIn(list.flatMap((g) => g.places)), count: list.reduce((n, g) => n + g.count, 0), from, to: gradeOf(counts), protocolBound });
  };
  const by = (level: Level) => groups.filter((g) => g.level === level).sort((a, b) => b.count - a.count);
  const high = by("high");
  if (r.high > 0 && high.length) {
    const names = [...new Set(high.map((g) => g.algorithm || g.rule))].slice(0, 3).join(", ");
    step(`Fix what is weak today: ${names}`, high[0]!.fix, high, { high: 0 });
  }
  for (const g of by("critical")) {
    if (steps.length >= 3) break;
    step(`Replace ${g.algorithm || g.rule}`, g.fix, [g], { critical: Math.max(0, counts.critical - g.count) }, project.category === "chains" && g.priority === "signatures" && /ECDSA|EdDSA|Ed25519|Schnorr|secp256k1|BLS/i.test(g.algorithm));
  }
  const medium = by("medium");
  if (steps.length < 3 && counts.critical === 0 && r.medium > 0 && medium.length) {
    step("Move to the CNSA 2.0 strengths", medium[0]!.fix, medium, { medium: 0 });
  }
  return steps;
}

export interface CategorySummary {
  graded: number;
  grades: Partial<Record<Grade, number>>;
  /** projects with at least one finding that is weak today */
  weakToday: number;
  /** algorithms by the number of projects they appear in, most first */
  vulnerable: { algorithm: string; projects: number }[];
  weak: { algorithm: string; projects: number }[];
  /** projects whose code already has post-quantum algorithms, with the names found */
  postQuantum: { repo: string; algorithms: string[] }[];
  /** every algorithm found, with the projects it is in */
  algorithms: { algorithm: string; level: "high" | "critical" | "pq"; repos: string[] }[];
}

const pqNames: [RegExp, string][] = [
  [/ML-?KEM|Kyber/i, "ML-KEM"],
  [/ML-?DSA|Dilithium/i, "ML-DSA"],
  [/SLH-DSA|SPHINCS/i, "SLH-DSA (SPHINCS+)"],
  [/FN-DSA|Falcon/i, "Falcon"],
  [/XMSS/i, "XMSS"],
  [/\bLMS\b/, "LMS"],
  [/HQC/i, "HQC"],
  [/FrodoKEM/i, "FrodoKEM"],
  [/NTRU/i, "NTRU"],
];

/** post-quantum algorithm families named in a finding label, in the order they appear */
export function pqFamilies(label: string): string[] {
  return pqNames
    .map(([re, name]) => ({ name, at: label.search(re) }))
    .filter((f) => f.at >= 0)
    .sort((a, b) => a.at - b.at)
    .map((f) => f.name)
    .filter((n, i, all) => all.indexOf(n) === i);
}

const pqAlgo = /ML-KEM|ML-DSA|MLKEM|MLDSA|Kyber|Dilithium|Falcon|FN-DSA|SPHINCS|SLH-DSA|XMSS|LMS|HQC|FrodoKEM|NTRU/i;

/** what the projects of one category have in common, from their stored finding groups */
export async function loadCategorySummary(env: Env, entries: TrackerEntry[]): Promise<CategorySummary> {
  const repos = entries.filter((e) => e.row && !noCryptoFound(e.row)).map((e) => e.repo);
  const grades: Partial<Record<Grade, number>> = {};
  let weakToday = 0;
  for (const e of entries) {
    if (!e.row || noCryptoFound(e.row)) continue;
    grades[e.row.grade] = (grades[e.row.grade] ?? 0) + 1;
    if (e.row.high > 0) weakToday++;
  }
  const byLevel: Record<"critical" | "high", Map<string, Set<string>>> = { critical: new Map(), high: new Map() };
  const pq = new Map<string, Set<string>>();
  if (repos.length) {
    const rows = await env.DB.prepare(`SELECT project, groups FROM tracker WHERE project IN (${repos.map(() => "?").join(",")})`).bind(...repos).all<{ project: string; groups: string }>();
    for (const r of rows.results) {
      let groups: TrackerGroup[] = [];
      try {
        groups = JSON.parse(r.groups) as TrackerGroup[];
      } catch {
        groups = [];
      }
      for (const g of groups) {
        if ((g.level === "ok" || g.level === "medium") && pqAlgo.test(g.algorithm)) {
          const fams = pqFamilies(g.algorithm);
          //one rule that matches either of two algorithms cannot say which one the code uses
          if (fams.length) pq.set(r.project, (pq.get(r.project) ?? new Set()).add(fams.join(" or ")));
        }
        if (g.level !== "critical" && g.level !== "high") continue;
        for (const a of (g.algorithm || g.rule).split(/\/(?=[A-Za-z])/)) {
          const bare = a.trim().replace(/\s+\d+$/, "");
          //a key size on a weak-today group means the key is too small
          const name = g.level === "high" && bare !== a.trim() ? `${bare} (small keys)` : bare;
          if (!name) continue;
          const m = byLevel[g.level];
          m.set(name, (m.get(name) ?? new Set()).add(r.project));
        }
      }
    }
  }
  const top = (m: Map<string, Set<string>>, n: number) =>
    [...m].map(([algorithm, s]) => ({ algorithm, projects: s.size })).sort((a, b) => b.projects - a.projects || a.algorithm.localeCompare(b.algorithm)).slice(0, n);
  const postQuantum = [...pq]
    .map(([repo, a]) => {
      const single = new Set([...a].filter((x) => !x.includes(" or ")));
      const kept = [...a].filter((x) => !x.includes(" or ") || !x.split(" or ").every((f) => single.has(f)));
      return { repo, algorithms: kept.sort() };
    })
    .sort((a, b) => a.repo.localeCompare(b.repo));
  const pqByFamily = new Map<string, Set<string>>();
  for (const p of postQuantum) for (const a of p.algorithms) pqByFamily.set(a, (pqByFamily.get(a) ?? new Set()).add(p.repo));
  const algorithms = [
    ...[...byLevel.high].map(([algorithm, r]) => ({ algorithm, level: "high" as const, repos: [...r] })),
    ...[...byLevel.critical].map(([algorithm, r]) => ({ algorithm, level: "critical" as const, repos: [...r] })),
    ...[...pqByFamily].map(([algorithm, r]) => ({ algorithm, level: "pq" as const, repos: [...r] })),
  ].sort((a, b) => b.repos.length - a.repos.length || a.algorithm.localeCompare(b.algorithm));
  return { graded: repos.length, grades, weakToday, vulnerable: top(byLevel.critical, 5), weak: top(byLevel.high, 5), postQuantum, algorithms };
}


/** share of graded projects not weak today (grade A+ to C), at the end of each of the last weeks that have scans */
export function weeklyShare(list: TrackerEntry[], now = Date.now(), weeks = 12): number[] {
  const week = 7 * 86400000;
  const out: number[] = [];
  for (let k = weeks - 1; k >= 0; k--) {
    const end = now - k * week;
    let graded = 0;
    let ok = 0;
    for (const e of list) {
      const last = e.scans.filter((s) => s.at <= end).pop();
      if (!last || last.grade === "?") continue;
      graded++;
      if (last.grade !== "D" && last.grade !== "F") ok++;
    }
    if (graded) out.push((ok / graded) * 100);
  }
  return out;
}
