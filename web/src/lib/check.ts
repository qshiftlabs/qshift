// Free public server check: sends one target to the qshift probe service (qshift serve) and keeps the result.
import type { Env } from "../env";
import { isDev } from "../env";
import { newId, sha256, visitorKey } from "./crypto";
import { addressEntries, hostOptedOut, loadOptouts, optedOutText } from "./optout";
import { countFindings, gradeOf, levelFor, levels, nextStep, parseProfile, profiles, ruleLevel, type Counts, type Grade, type Level, type Profile } from "./grade";

export const checkPorts = ["443", "8443", "22", "25", "587", "465", "143", "993", "110", "995"];
/** mail ports that start in plain text and switch to TLS with STARTTLS */
const startTlsPorts: Record<string, Target["scheme"]> = { "25": "smtp", "587": "smtp", "143": "imap", "110": "pop3" };
export const schemePorts: Record<string, string> = { tls: "443", ssh: "22", smtp: "25", imap: "143", pop3: "110" };
/** a result is reused this long for the same target and profile */
export const reuseMs = 3600000;
export const perIpPerHour = 10;
export const allPerHour = 300;
const probeTimeoutMs = 90000;

export class CheckError extends Error {
  constructor(
    message: string,
    public status = 400,
  ) {
    super(message);
  }
}

export interface Target {
  scheme: "tls" | "ssh" | "smtp" | "imap" | "pop3";
  host: string;
  port: string;
  /** normalized form, also the cache key: tls://host:port or ssh://host:port */
  key: string;
}

const hostRe = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const ipv4Re = /^\d{1,3}(\.\d{1,3}){3}$/;

/** reads what a visitor typed: example.com, example.com:8443, https://example.com/path, ssh://example.com, smtp://mail.example.com, mail.example.com:587 */
export function parseTarget(input: string): Target {
  let s = input.trim().toLowerCase();
  let scheme: Target["scheme"] = "tls";
  const m = /^([a-z0-9]+):\/\//.exec(s);
  if (m) {
    if (m[1] === "ssh" || m[1] === "smtp" || m[1] === "imap" || m[1] === "pop3") scheme = m[1];
    else if (m[1] !== "https" && m[1] !== "tls") throw new CheckError("Use a host name, or an https://, ssh://, smtp://, imap:// or pop3:// address.");
    s = s.slice(m[0].length);
  }
  s = s.replace(/[/?#].*$/, "");
  let host = s;
  let port = schemePorts[scheme]!;
  const hp = /^(.+):(\d{1,5})$/.exec(s);
  if (hp && !s.startsWith("[")) {
    host = hp[1]!;
    port = String(Number(hp[2]));
  }
  host = host.replace(/\.$/, "");
  if (s.startsWith("[") || host.includes(":")) throw new CheckError("Enter a host name. IPv6 addresses are not checked here.");
  if (!hostRe.test(host) && !ipv4Re.test(host)) throw new CheckError("That does not look like a host name, for example example.com.");
  if (!checkPorts.includes(port)) throw new CheckError(`Port ${port} is not checked here. Use ${checkPorts.join(", ")}, or run qshift probe yourself.`);
  if (!m && startTlsPorts[port]) scheme = startTlsPorts[port]!;
  return { scheme, host, port, key: `${scheme}://${host}:${port}` };
}

export interface CheckFinding {
  ruleId: string;
  algorithm: string;
  level: Level;
  description: string;
  fix: string;
  endpoint: string;
  /** who must act first when nobody can fix it yet; empty when it can be fixed now */
  waitingOn: string;
}

export interface CheckView {
  id: string;
  target: string;
  profile: Profile;
  createdAt: number;
  grade: Grade | null;
  error: string | null;
  counts: Counts;
  next: string;
  findings: CheckFinding[];
  endpoint: Record<string, unknown> | null;
  /** the grade of the same answer against each profile */
  grades: Record<Profile, Grade | null>;
}

interface ProbeResult {
  version?: string;
  findings?: { ruleId?: string; algorithm?: string; level?: string; description?: string; fix?: string; suppressed?: boolean; waitingOn?: string; location?: { endpoint?: string } }[];
  endpoints?: Record<string, unknown>[];
}

type CheckRow = { id: string; target: string; profile: string; created_at: number; error: string | null; result: string | null };

/** findings of the stored answer with levels set for one profile */
function findingsFor(row: CheckRow, profile: Profile): { findings: CheckFinding[]; endpoint: Record<string, unknown> | null } {
  const findings: CheckFinding[] = [];
  let endpoint: Record<string, unknown> | null = null;
  if (row.result) {
    const r = JSON.parse(row.result) as ProbeResult;
    for (const f of r.findings ?? []) {
      if (f.suppressed || !levels.includes(f.level as Level)) continue;
      findings.push({
        ruleId: String(f.ruleId ?? ""),
        algorithm: String(f.algorithm ?? ""),
        level: levelFor(profile, ruleLevel(String(f.ruleId ?? ""), f.level as Level), String(f.algorithm ?? "")),
        description: String(f.description ?? ""),
        fix: String(f.fix ?? ""),
        endpoint: String(f.location?.endpoint ?? row.target),
        waitingOn: String(f.waitingOn ?? ""),
      });
    }
    endpoint = r.endpoints?.[0] ?? null;
  }
  findings.sort((a, b) => levels.indexOf(a.level) - levels.indexOf(b.level));
  return { findings, endpoint };
}

const countsOf = (findings: CheckFinding[]) => countFindings(findings.map((f) => ({ level: f.level, endpoint: f.endpoint, suppressed: false, waitingOn: f.waitingOn })));

/** keeps the fields the page shows; levels are set again for the profile, like uploads; as = show it against another profile */
export function toView(row: CheckRow, as?: Profile): CheckView {
  const profile = as ?? parseProfile(row.profile) ?? "cnsa2";
  const { findings, endpoint } = findingsFor(row, profile);
  const counts = countsOf(findings);
  const grades = Object.fromEntries(
    profiles.map((p) => [p, row.error ? null : p === profile ? gradeOf(counts) : gradeOf(countsOf(findingsFor(row, p).findings))]),
  ) as Record<Profile, Grade | null>;
  return {
    id: row.id,
    target: row.target,
    profile,
    createdAt: row.created_at,
    grade: row.error ? null : gradeOf(counts),
    error: row.error,
    counts,
    next: nextStep(counts, profile),
    findings,
    endpoint,
    grades,
  };
}

/** runs or reuses a check and returns its id */
export async function runCheck(env: Env, input: string, profileIn: string, ip: string, now = Date.now()): Promise<string> {
  const t = parseTarget(input);
  const profile = parseProfile(profileIn);
  if (!profile) throw new CheckError("Unknown profile.");
  probeReady(env);
  const optouts = await loadOptouts(env);
  if (hostOptedOut(t.host, optouts)) throw new CheckError(optedOutText, 403);

  const recent = await env.DB.prepare("SELECT id FROM checks WHERE target = ? AND profile = ? AND created_at > ? AND error IS NULL ORDER BY created_at DESC LIMIT 1")
    .bind(t.key, profile, now - reuseMs)
    .first<{ id: string }>();
  if (recent) return recent.id;

  //the row goes in first and is counted with the others, so parallel requests cannot all slip under the limit;
  //failed probes keep their row and count too
  const ipHash = await sha256("check:" + visitorKey(ip));
  const hour = now - 3600000;
  const id = newId();
  await env.DB.prepare("INSERT INTO checks (id, target, profile, created_at, ip_hash, error) VALUES (?, ?, ?, ?, ?, 'pending')").bind(id, t.key, profile, now, ipHash).run();
  const [mine, all] = await env.DB.batch<{ n: number }>([
    env.DB.prepare("SELECT COUNT(*) AS n FROM checks WHERE ip_hash = ? AND created_at > ? AND (created_at < ? OR (created_at = ? AND id <= ?))").bind(ipHash, hour, now, now, id),
    env.DB.prepare("SELECT COUNT(*) AS n FROM checks WHERE created_at > ? AND (created_at < ? OR (created_at = ? AND id <= ?))").bind(hour, now, now, id),
  ]);
  const refuse = async (msg: string) => {
    await env.DB.prepare("DELETE FROM checks WHERE id = ?").bind(id).run();
    return new CheckError(msg, 429);
  };
  if ((mine?.results[0]?.n ?? 0) > perIpPerHour) throw await refuse(`You can run ${perIpPerHour} checks an hour. Try again later, or run qshift probe on your own computer.`);
  if ((all?.results[0]?.n ?? 0) > allPerHour) throw await refuse("The checker is busy. Try again in a few minutes.");

  let p: ProbeAnswer;
  try {
    p = await probe(env, t.key, profile, optouts);
  } catch (e) {
    await env.DB.prepare("UPDATE checks SET error = ? WHERE id = ?").bind(`failed: ${(e as Error).message}`, id).run();
    throw e;
  }
  const { result, error } = p;
  const grade = result ? toView({ id, target: t.key, profile, created_at: now, error: null, result }).grade : null;
  await env.DB.prepare("UPDATE checks SET grade = ?, error = ?, result = ? WHERE id = ?").bind(grade, error, result, id).run();
  return id;
}

/** throws when the probe service is not set up */
export function probeReady(env: Env): void {
  if (!env.PROBE_URL || !env.PROBE_TOKEN) throw new CheckError("Server checks are not switched on here yet.", 503);
  //the token would cross the network in clear text
  if (!isDev(env) && !env.PROBE_URL.startsWith("https://")) {
    console.error("PROBE_URL must be https:// outside dev");
    throw new CheckError("Server checks are not switched on here yet.", 503);
  }
}

/** result is the probe's answer; error says why the server itself could not be checked */
export interface ProbeAnswer {
  result: string | null;
  error: string | null;
}

/** asks the probe service about one normalized target; throws a CheckError when the service is busy, down or not set up */
export async function probe(env: Env, key: string, profile: Profile, optouts?: string[]): Promise<ProbeAnswer> {
  probeReady(env);
  const list = optouts ?? (await loadOptouts(env));
  if (hostOptedOut(parseTarget(key).host, list)) return { result: null, error: optedOutText };
  const headers: Record<string, string> = { Authorization: `Bearer ${env.PROBE_TOKEN}` };
  const deny = addressEntries(list);
  if (deny.length) headers["X-Qshift-Deny"] = deny.join(",");
  try {
    const url = `${env.PROBE_URL!.replace(/\/$/, "")}/v1/probe?target=${encodeURIComponent(key)}&profile=${profile}`;
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(probeTimeoutMs) });
    const text = await res.text();
    if (res.status === 503) throw new CheckError("The checker is busy. Try again in a few seconds.", 503);
    if (res.ok) return { result: text, error: null };
    //an address on the list, found after DNS
    if (res.status === 403) return { result: null, error: optedOutText };
    if (res.status === 400 || res.status === 422) return { result: null, error: String((JSON.parse(text) as { error?: string }).error ?? "the server could not be checked") };
    throw new Error(`probe service answered ${res.status}`);
  } catch (e) {
    if (e instanceof CheckError) throw e;
    console.error("check", key, e);
    throw new CheckError("The checker could not be reached. Try again in a minute.", 502);
  }
}

export async function loadCheck(env: Env, id: string, as?: Profile): Promise<CheckView | null> {
  //pending and failed rows only exist for the limits
  const row = await env.DB.prepare("SELECT id, target, profile, created_at, error, result FROM checks WHERE id = ? AND (error IS NULL OR (error != 'pending' AND error NOT LIKE 'failed:%'))")
    .bind(id)
    .first<{ id: string; target: string; profile: string; created_at: number; error: string | null; result: string | null }>();
  return row ? toView(row, as) : null;
}
