import type { Env } from "../env";
import { buildStatement, signStatement, type Assurance } from "./attest";
import { newCheckCode, newId, sha256 } from "./crypto";
import { countFindings, gradeOf, levelFor, levels, parseProfile, ruleLevel, type Counts, type Grade, type Level, type Profile } from "./grade";

export const maxFindingsStored = 5000;
export const maxBodyBytes = 10 * 1024 * 1024;
/** a leaked or misused key cannot flood the database or the signing */
export const uploadsPerKeyPerHour = 60;
export const maxReposPerWorkspace = 200;
/** all keys of a workspace together */
export const uploadsPerWorkspacePerHour = 120;
/** findings are kept for the newest scans of a repo; older scans keep their grade, counts and statement */
export const scansWithFindings = 20;
export const maxScansPerRepo = 500;
const batchSize = 50;
/** an identical result for the same repository and commit within this time returns the stored scan */
export const duplicateWindowMs = 15 * 60000;

/** the only findings the scanner marks as waiting on others, all on live servers (certs.WaitOnPublicCA, sshprobe) */
export const waitingRules = ["cert-key-rsa", "cert-key-ecc", "ssh-hostkey-classic"];

export interface UploadMeta {
  repo: string;
  commit: string;
  branch: string;
  /** the upload key that sent it, empty for scans stored another way */
  keyId?: string;
  /** verified only when QShift Labs ran the scan itself */
  assurance?: Assurance;
  /** the repository a verified scan came from */
  sourceUrl?: string;
  /** the GitHub Actions run of a verified scan */
  runUrl?: string;
}

export interface RawFinding {
  ruleId?: unknown;
  level?: unknown;
  algorithm?: unknown;
  primitive?: unknown;
  keySize?: unknown;
  location?: { path?: unknown; line?: unknown; endpoint?: unknown };
  snippet?: unknown;
  description?: unknown;
  fix?: unknown;
  fixDocUrl?: unknown;
  suppressed?: unknown;
  suppressReason?: unknown;
  waitingOn?: unknown;
  levelSetBy?: unknown;
  originalLevel?: unknown;
}

const str = (v: unknown, max = 500) => (typeof v === "string" ? v.slice(0, max) : "");
const int = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? Math.trunc(v) : 0);

export class UploadError extends Error {
  constructor(
    message: string,
    readonly status: 400 | 429 = 400,
  ) {
    super(message);
  }
}

export const repoNameRe = /^[A-Za-z0-9._\-\/]{1,120}$/;

/** also no empty or dot-only parts (a//b, /a, ../b) and no .json or .svg ending, which the verify and badge URLs use */
export function validRepoName(name: string): boolean {
  if (!repoNameRe.test(name) || /\.(json|svg)$/i.test(name)) return false;
  return name.split("/").every((p) => p !== "" && !/^\.+$/.test(p));
}

/** guide links from an upload are shown as links, so only https:// gets through */
export function safeDocUrl(v: string): string {
  try {
    return new URL(v).protocol === "https:" ? v : "";
  } catch {
    return "";
  }
}

/** one stored finding per uploaded one, rated for the profile; levels set by the repo's config stay */
export function parseFindings(raw: RawFinding[], profile: Profile, keepSnippets: boolean) {
  let suppressed = 0;
  let levelChanges = 0;
  const rows = raw.map((f) => {
    const raw = (levels as string[]).includes(str(f.level)) ? (str(f.level) as Level) : "info";
    const ruleId = str(f.ruleId, 100);
    const levelSetBy = str(f.levelSetBy, 200);
    //a level set by the repository's config stays as it is
    const level = levelFor(profile, levelSetBy ? raw : ruleLevel(ruleId, raw), str(f.algorithm, 100));
    const isSuppressed = f.suppressed === true;
    if (isSuppressed) suppressed++;
    const path = str(f.location?.path, 400);
    const endpoint = str(f.location?.endpoint, 200);
    if (levelSetBy) levelChanges++;
    return {
      ruleId,
      level,
      algorithm: str(f.algorithm, 100),
      primitive: str(f.primitive, 50),
      keySize: int(f.keySize),
      path,
      line: int(f.location?.line),
      endpoint,
      //live server snippets are a banner or certificate name, not code
      snippet: keepSnippets || endpoint ? str(f.snippet, 300) : "",
      description: str(f.description, 500),
      fix: str(f.fix, 1000),
      fixDocUrl: safeDocUrl(str(f.fixDocUrl, 300)),
      suppressed: isSuppressed ? 1 : 0,
      suppressReason: str(f.suppressReason, 300),
      //only the scanner's own waiting findings may leave the grade
      waitingOn: endpoint && waitingRules.includes(ruleId) ? str(f.waitingOn, 100) : "",
      levelSetBy,
      originalLevel: levelSetBy && (levels as string[]).includes(str(f.originalLevel)) ? str(f.originalLevel) : "",
    };
  });
  return { rows, suppressed, levelChanges };
}

export interface StoredScan {
  scanId: string;
  repoId: string;
  grade: Grade;
  profile: Profile;
  counts: Counts;
  checkCode: string;
  /** set when the same result was already stored a short while ago: that scan is returned instead of a new one */
  duplicateOf?: { createdAt: number };
}

export const missingRepo = "repo is missing: add ?repo=OWNER/NAME";

/** validates a qshift JSON result and stores it as a scan of repo */
export async function storeScan(env: Env, workspaceId: string, meta: UploadMeta, body: unknown, now = Date.now()): Promise<StoredScan> {
  if (!meta.repo) throw new UploadError(missingRepo);
  if (!validRepoName(meta.repo)) throw new UploadError("repo must be 1 to 120 characters: letters, digits, . _ - / with no empty or dot-only parts, not ending in .json or .svg");
  if (typeof body !== "object" || body === null || (body as { tool?: unknown }).tool !== "qshift") {
    throw new UploadError("body is not a qshift JSON result (qshift scan --format json)");
  }
  const b = body as { version?: unknown; filesScanned?: unknown; rulesLoaded?: unknown; findings?: unknown; profile?: unknown; languages?: unknown; excluded?: unknown; warnings?: unknown };
  const raw = Array.isArray(b.findings) ? (b.findings as RawFinding[]) : [];
  //the grade is worked out again here from the findings, not taken from the upload
  const profile = parseProfile(b.profile);
  if (profile === null) throw new UploadError("profile must be cnsa2, nist or eu");
  //an empty result would get grade A: something must have been scanned
  const probed = raw.some((f) => str(f.location?.endpoint) !== "");
  if (int(b.filesScanned) <= 0 && (!probed || meta.assurance === "verified")) {
    throw new UploadError("nothing was scanned (0 files): check the path, the ignore settings and .gitignore");
  }
  const strList = (v: unknown, n: number, max: number) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string").slice(0, n).map((x) => x.slice(0, max)) : []);
  const excluded = strList(b.excluded, 50, 200);
  const warnings = strList(b.warnings, 50, 300);

  const langs = new Set(strList(b.languages, 30, 30));
  const ws = await env.DB.prepare("SELECT slug, store_snippets FROM workspaces WHERE id = ?").bind(workspaceId).first<{ slug: string; store_snippets: number }>();
  const { rows, suppressed, levelChanges } = parseFindings(raw, profile, ws?.store_snippets !== 0);
  const counts = countFindings(rows.map((r) => ({ level: r.level, endpoint: r.endpoint, suppressed: r.suppressed === 1, waitingOn: r.waitingOn })));
  const grade = gradeOf(counts);
  const assurance: Assurance = meta.assurance === "verified" ? "verified" : "self-reported";

  //the same result sent twice (a retried CI step, a double click) keeps one history row
  const fingerprint = await sha256(
    JSON.stringify([
      profile,
      assurance,
      int(b.filesScanned),
      rows.map((r) => [r.ruleId, r.level, r.algorithm, r.keySize, r.path, r.line, r.endpoint, r.suppressed, r.waitingOn, r.description, r.fix]).map((x) => JSON.stringify(x)).sort(),
    ]),
  );
  const same = await env.DB.prepare(
    `SELECT s.id, s.repo_id, s.created_at, s.check_code FROM scans s JOIN repos r ON r.id = s.repo_id
     WHERE r.workspace_id = ? AND r.name = ? AND s.commit_sha = ? AND s.fingerprint = ? AND s.created_at > ? AND s.revoked_at IS NULL
     ORDER BY s.created_at DESC LIMIT 1`,
  )
    .bind(workspaceId, meta.repo, meta.commit.slice(0, 64), fingerprint, now - duplicateWindowMs)
    .first<{ id: string; repo_id: string; created_at: number; check_code: string | null }>();
  if (same) return { scanId: same.id, repoId: same.repo_id, grade, profile, counts, checkCode: same.check_code ?? "", duplicateOf: { createdAt: same.created_at } };

  const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM scans WHERE workspace_id = ? AND created_at > ?").bind(workspaceId, now - 3600000).first<{ n: number }>();
  if ((recent?.n ?? 0) >= uploadsPerWorkspacePerHour) throw new UploadError(`this workspace sent ${uploadsPerWorkspacePerHour} results in the last hour; try again later`, 429);
  const sourceUrl = assurance === "verified" ? (meta.sourceUrl ?? "").slice(0, 300) : "";
  const checkCode = newCheckCode();

  let repo = await env.DB.prepare("SELECT id FROM repos WHERE workspace_id = ? AND name = ?").bind(workspaceId, meta.repo).first<{ id: string }>();
  if (!repo) {
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM repos WHERE workspace_id = ?").bind(workspaceId).first<{ n: number }>();
    if ((n?.n ?? 0) >= maxReposPerWorkspace) throw new UploadError(`a workspace holds up to ${maxReposPerWorkspace} repositories; delete one or contact support`);
    repo = { id: newId() };
    await env.DB.prepare("INSERT INTO repos (id, workspace_id, name, created_at) VALUES (?, ?, ?, ?)").bind(repo.id, workspaceId, meta.repo, now).run();
  }
  const scanId = newId();
  await env.DB.prepare(
    `INSERT INTO scans (id, repo_id, workspace_id, created_at, commit_sha, branch, tool_version, files, rules, grade,
     critical, high, medium, info, ok, suppressed, languages, profile, endpoint_high, waiting, key_id, assurance, source_url,
     check_code, excluded, level_changes, warnings, fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      scanId,
      repo.id,
      workspaceId,
      now,
      meta.commit.slice(0, 64),
      meta.branch.slice(0, 120),
      str(b.version, 40),
      int(b.filesScanned),
      int(b.rulesLoaded),
      grade,
      counts.critical,
      counts.high,
      counts.medium,
      counts.info,
      counts.ok,
      suppressed,
      [...langs].sort().join(","),
      profile,
      counts.endpointHigh,
      counts.waiting,
      meta.keyId || null,
      assurance,
      sourceUrl,
      null,
      JSON.stringify(excluded),
      levelChanges,
      JSON.stringify(warnings),
      fingerprint,
    )
    .run();

  //most severe first, so the cap drops ok/info before critical
  const order = (l: Level) => levels.indexOf(l);
  const kept = rows.sort((x, y) => order(x.level) - order(y.level)).slice(0, maxFindingsStored);
  const stmt = env.DB.prepare(
    `INSERT INTO findings (scan_id, idx, rule_id, level, algorithm, primitive, key_size, path, line, endpoint, snippet,
     description, fix, fix_doc_url, suppressed, suppress_reason, waiting_on, level_set_by, original_level) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  for (let i = 0; i < kept.length; i += batchSize) {
    await env.DB.batch(
      kept.slice(i, i + batchSize).map((r, j) =>
        stmt.bind(scanId, i + j, r.ruleId, r.level, r.algorithm, r.primitive, r.keySize, r.path, r.line, r.endpoint, r.snippet, r.description, r.fix, r.fixDocUrl, r.suppressed, r.suppressReason, r.waitingOn, r.levelSetBy, r.originalLevel),
      ),
    );
  }
  const statement = await signStatement(
    env,
    buildStatement(env, {
      scanId,
      slug: ws?.slug ?? "",
      repo: meta.repo,
      commit: meta.commit.slice(0, 64),
      branch: meta.branch.slice(0, 120),
      createdAt: now,
      toolVersion: str(b.version, 40),
      files: int(b.filesScanned),
      profile,
      grade,
      counts: { critical: counts.critical, high: counts.high, medium: counts.medium, info: counts.info, ok: counts.ok, waiting: counts.waiting },
      suppressed,
      assurance,
      sourceUrl,
      runUrl: assurance === "verified" ? (meta.runUrl ?? "").slice(0, 300) : "",
      code: checkCode,
      excluded,
      levelChanges,
    }, now),
  );
  await prune(env, repo.id);
  //a code only for a signed statement: it is what /verify checks
  if (statement) await env.DB.prepare("UPDATE scans SET statement = ?, check_code = ? WHERE id = ?").bind(statement, checkCode, scanId).run();
  return { scanId, repoId: repo.id, grade, profile, counts, checkCode: statement ? checkCode : "" };
}

/** keeps the database small: drops findings of older scans and the oldest scans of a busy repo */
async function prune(env: Env, repoId: string): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(
      `DELETE FROM findings WHERE scan_id IN (SELECT id FROM scans WHERE repo_id = ? ORDER BY created_at DESC LIMIT -1 OFFSET ?)`,
    ).bind(repoId, scansWithFindings),
    env.DB.prepare(`DELETE FROM scans WHERE id IN (SELECT id FROM scans WHERE repo_id = ? ORDER BY created_at DESC LIMIT -1 OFFSET ?)`).bind(repoId, maxScansPerRepo),
  ]);
}
