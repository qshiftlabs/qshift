// Customer pack (Team): what a supplier hands to a customer who asks about post-quantum readiness.
// Built from the latest scan of each repository and the last check of each watched server.
import type { Env, Workspace } from "../env";
import { badgeDays, dayMs } from "./admin";
import { toView, type CheckView } from "./check";
import { plural, profileNames, type Profile } from "./grade";
import { plainFor } from "./guide";
import { overview, type Overview } from "./queries";
import { csvLine } from "./csv";
import type { ServerRow } from "./monitor";

export type Priority = "now" | "transit" | "signatures" | "tidy" | "waiting";

export const priorities: { id: Priority; title: string; why: string }[] = [
  { id: "now", title: "1. Fix now: weak today", why: "Broken or too weak today, without any quantum computer. These hold the grade at D or F." },
  {
    id: "transit",
    title: "2. Protect data in transit",
    why: "Key exchange and encryption a future quantum computer could break. Traffic recorded today could be decrypted later, so these come before signatures.",
  },
  {
    id: "signatures",
    title: "3. Move signatures",
    why: "Signatures and certificates a future quantum computer could forge. Nothing recorded today becomes readable through them, so they can follow the key exchange, ahead of the CNSA 2.0 and NIST dates.",
  },
  { id: "tidy", title: "4. Tidy up", why: "Not broken, but below the strength the profile asks for. Worth doing when the code is changed anyway." },
  {
    id: "waiting",
    title: "Waiting on others",
    why: "Quantum-vulnerable, but nobody can fix them yet, for example certificates from public certificate authorities. Watch the party named.",
  },
];

//primitives that can protect data in transit; "signature-or-..." could be either, so they count as transit
const transitPrimitives = new Set(["key-agreement", "kem", "protocol", "cipher", "block-cipher", "kem-or-signature", "signature-or-key-agreement", "signature-or-kem"]);

export function priorityOf(f: { level: string; primitive?: string; rule_id: string; waiting_on?: string }): Priority | null {
  if (f.level === "high") return "now";
  if (f.level === "medium") return "tidy";
  if (f.level !== "critical") return null;
  if (f.waiting_on) return "waiting";
  if (/kex|kem/.test(f.rule_id)) return "transit";
  if (/^cert-|hostkey|-sig/.test(f.rule_id)) return "signatures";
  return transitPrimitives.has(f.primitive ?? "") ? "transit" : "signatures";
}

export interface PackFinding {
  repo: string;
  rule_id: string;
  level: string;
  algorithm: string;
  primitive: string;
  key_size: number;
  path: string;
  line: number;
  endpoint: string;
  description: string;
  fix: string;
  waiting_on: string;
}

export interface PlanItem {
  priority: Priority;
  /** repository name or server address */
  where: string;
  rule_id: string;
  level: string;
  algorithm: string;
  title: string;
  count: number;
  first: string;
  fix: string;
  waiting_on: string;
}

export interface PackStatement {
  repo: string;
  statement: string;
  check_code: string | null;
  assurance: string;
  created_at: number;
}

export interface PackData {
  ws: Pick<Workspace, "name" | "slug">;
  now: number;
  o: Overview;
  findings: PackFinding[];
  servers: CheckView[];
  statements: PackStatement[];
  plan: PlanItem[];
  profiles: Profile[];
}

const place = (f: { path: string; line: number; endpoint: string }) => f.endpoint || (f.line ? `${f.path}:${f.line}` : f.path);

export async function loadPack(env: Env, ws: Pick<Workspace, "id" | "name" | "slug">, now = Date.now()): Promise<PackData> {
  const o = await overview(env, ws.id, now);
  const latest = o.repos.map((r) => r.last).filter((s) => s !== null);
  const ids = latest.map((s) => s.id);
  const findings: PackFinding[] = [];
  const statements: PackStatement[] = [];
  //D1 caps bound parameters per query, so go in chunks
  for (let i = 0; i < ids.length; i += 90) {
    const chunk = ids.slice(i, i + 90);
    const marks = chunk.map(() => "?").join(",");
    const [fs, st] = await env.DB.batch([
      env.DB.prepare(
        `SELECT r.name AS repo, f.rule_id, f.level, f.algorithm, f.primitive, f.key_size, f.path, f.line, f.endpoint, f.description, f.fix, f.waiting_on
         FROM findings f JOIN scans s ON s.id = f.scan_id JOIN repos r ON r.id = s.repo_id
         WHERE f.scan_id IN (${marks}) AND f.suppressed = 0 ORDER BY r.name, f.path, f.line`,
      ).bind(...chunk),
      env.DB.prepare(
        `SELECT r.name AS repo, s.statement, s.check_code, s.assurance, s.created_at FROM scans s JOIN repos r ON r.id = s.repo_id
         WHERE s.id IN (${marks}) AND s.statement IS NOT NULL AND s.revoked_at IS NULL AND s.created_at > ? ORDER BY r.name`,
      ).bind(...chunk, now - badgeDays * dayMs),
    ]);
    findings.push(...((fs?.results ?? []) as unknown as PackFinding[]));
    statements.push(...((st?.results ?? []) as unknown as PackStatement[]));
  }
  const rows = await env.DB.prepare("SELECT * FROM servers WHERE workspace_id = ? ORDER BY target").bind(ws.id).all<ServerRow>();
  const servers = rows.results
    .filter((s) => s.result || s.error)
    .map((s) => toView({ id: s.id, target: s.target, profile: s.profile, created_at: s.last_checked_at ?? s.created_at, error: s.error, result: s.result }));
  const profiles = [...new Set([...latest.map((s) => s.profile), ...servers.map((s) => s.profile)])].sort();
  return { ws, now, o, findings, servers, statements, plan: planOf(findings, servers), profiles };
}

/** one line per place and rule, in the order to work through them */
export function planOf(findings: PackFinding[], servers: CheckView[]): PlanItem[] {
  const groups = new Map<string, PlanItem>();
  const add = (p: Priority | null, key: string, item: Omit<PlanItem, "priority" | "count">) => {
    if (!p) return;
    const g = groups.get(key);
    if (g) g.count++;
    else groups.set(key, { ...item, priority: p, count: 1 });
  };
  for (const f of findings) {
    const title = f.algorithm ? (f.key_size && !f.algorithm.includes(String(f.key_size)) ? `${f.algorithm} ${f.key_size}` : f.algorithm) : f.description;
    add(priorityOf(f), `r|${f.repo}|${f.rule_id}|${f.algorithm}`, {
      where: f.repo,
      rule_id: f.rule_id,
      level: f.level,
      algorithm: f.algorithm,
      title,
      first: place(f),
      fix: f.fix,
      waiting_on: f.waiting_on,
    });
  }
  for (const s of servers) {
    for (const f of s.findings) {
      add(priorityOf({ level: f.level, rule_id: f.ruleId, waiting_on: f.waitingOn }), `s|${s.target}|${f.ruleId}`, {
        where: s.target,
        rule_id: f.ruleId,
        level: f.level,
        algorithm: f.algorithm,
        title: plainFor(f.ruleId, f.description).title,
        first: f.endpoint,
        fix: f.fix,
        waiting_on: f.waitingOn,
      });
    }
  }
  const order = priorities.map((p) => p.id);
  return [...groups.values()].sort((a, b) => order.indexOf(a.priority) - order.indexOf(b.priority) || b.count - a.count || a.where.localeCompare(b.where));
}

/** what a server offers for post-quantum key exchange, from its findings */
export function serverPq(s: CheckView): "cnsa2" | "yes" | "accepted" | "no" | "unknown" {
  const ids = new Set(s.findings.map((f) => f.ruleId));
  if (ids.has("tls-pq-not-preferred")) return "accepted";
  if (ids.has("tls-pq-kex-cnsa2") || ids.has("ssh-pq-kex-cnsa2")) return "cnsa2";
  if (ids.has("tls-pq-kex-below-cnsa2") || ids.has("ssh-pq-kex-below-cnsa2")) return "yes";
  if (ids.has("tls-no-pq-kex") || ids.has("ssh-no-pq-kex")) return "no";
  return "unknown";
}

export const pqText = { cnsa2: "Yes, ML-KEM-1024 (CNSA 2.0 strength)", yes: "Yes, hybrid ML-KEM", accepted: "Accepted, but browsers get classic key exchange", no: "No", unknown: "Not known" };

// crypto inventory (CycloneDX 1.6 CBOM), the same shape as qshift scan --format cbom

const cdxPrimitives = new Set(["signature", "hash", "kem", "mac", "ae", "block-cipher", "stream-cipher", "kdf", "drbg", "pke"]);

export function cdxPrimitive(p: string, name: string): string {
  if (cdxPrimitives.has(p)) return p;
  if (p === "key-agreement") return "key-agree";
  if (p === "cipher") {
    const l = name.toLowerCase();
    if (l === "rc4" || l.includes("arcfour") || l.includes("chacha")) return "stream-cipher";
    return l.includes("/") ? "other" : "block-cipher";
  }
  return "other";
}

const pqLevels: [string, number][] = [
  ["mlkem1024", 5], ["ml-kem-1024", 5], ["ml-dsa-87", 5], ["mldsa87", 5],
  ["ml-dsa-65", 3], ["mldsa65", 3], ["ml-kem-768", 3], ["mlkem768", 3],
  ["ml-dsa-44", 2], ["mldsa44", 2], ["ml-kem-512", 1], ["mlkem512", 1],
];
const classicPublic = ["rsa", "ecdsa", "ecdh", "ed25519", "ed448", "x25519", "x448", "dsa", "diffie", "dh", "p-256", "p-384", "p-521", "secp", "ecc"];

export function nistLevel(name: string): number | undefined {
  const l = name.toLowerCase().replace(/ /g, "");
  for (const [m, v] of pqLevels) if (l.includes(m)) return v;
  if (/ml-|mlkem|mldsa|slh|sntrup/.test(l)) return undefined;
  return classicPublic.some((c) => l.includes(c)) ? 0 : undefined;
}

const levelRank: Record<string, number> = { ok: 0, info: 1, medium: 2, critical: 3, high: 4 };
const notAlgorithm = new Set(["key-private-in-repo", "key-encrypted-in-repo", "keystore-in-repo", "cert-expired", "cert-expires-soon"]);
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "");

export function cbomOf(d: PackData, toolVersion: string): unknown {
  type Comp = {
    type: string;
    "bom-ref": string;
    name: string;
    cryptoProperties: Record<string, unknown>;
    evidence: { occurrences: { location: string; line?: number; additionalContext?: string }[] };
    properties: { name: string; value: string }[];
    level: string;
    rules: Set<string>;
  };
  const comps = new Map<string, Comp>();
  const add = (name: string, primitive: string, bits: number, level: string, rule: string, occ: Comp["evidence"]["occurrences"][number]) => {
    const display = bits > 0 && !name.includes(String(bits)) ? `${name}-${bits}` : name;
    const isProtocol = primitive === "protocol";
    const ref = `crypto/${isProtocol ? "protocol" : "algorithm"}/${slug(display)}`;
    let c = comps.get(ref);
    if (!c) {
      const nl = nistLevel(display);
      c = {
        type: "cryptographic-asset",
        "bom-ref": ref,
        name: display,
        cryptoProperties: isProtocol
          ? { assetType: "protocol", protocolProperties: { type: /ssh/i.test(display) ? "ssh" : /tls|ssl/i.test(display) ? "tls" : "other" } }
          : {
              assetType: "algorithm",
              algorithmProperties: {
                primitive: cdxPrimitive(primitive, display),
                ...(bits > 0 ? { parameterSetIdentifier: String(bits) } : {}),
                ...(nl !== undefined ? { nistQuantumSecurityLevel: nl } : {}),
              },
            },
        evidence: { occurrences: [] },
        properties: [],
        level,
        rules: new Set(),
      };
      comps.set(ref, c);
    }
    if ((levelRank[level] ?? 0) > (levelRank[c.level] ?? 0)) c.level = level;
    c.rules.add(rule);
    c.evidence.occurrences.push(occ);
  };
  for (const f of d.findings) {
    if (notAlgorithm.has(f.rule_id) || !f.algorithm || f.algorithm === "unknown") continue;
    const occ = f.endpoint ? { location: f.endpoint, additionalContext: f.description } : { location: `${f.repo}/${f.path}`, ...(f.line ? { line: f.line } : {}), additionalContext: f.description };
    add(f.algorithm, f.primitive, f.key_size, f.level, f.rule_id, occ);
  }
  for (const s of d.servers) {
    for (const f of s.findings) {
      if (notAlgorithm.has(f.ruleId) || !f.algorithm) continue;
      const primitive = /kex|kem/.test(f.ruleId) ? "key-agreement" : /^cert-|hostkey/.test(f.ruleId) ? "signature" : /cipher/.test(f.ruleId) ? "cipher" : /mac/.test(f.ruleId) ? "mac" : "";
      for (const name of f.algorithm.split(", ")) add(name, primitive, 0, f.level, f.ruleId, { location: s.target, additionalContext: f.description });
    }
  }
  const components = [...comps.values()]
    .sort((a, b) => (a.cryptoProperties.assetType === b.cryptoProperties.assetType ? a.name.localeCompare(b.name) : a.cryptoProperties.assetType === "protocol" ? -1 : 1))
    .map(({ level, rules, ...c }) => ({ ...c, properties: [{ name: "qshift:level", value: level }, { name: "qshift:rules", value: [...rules].sort().join(",") }] }));
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date(d.now).toISOString().replace(/\.\d{3}Z$/, "Z"),
      tools: { components: [{ type: "application", name: "qshift", version: toolVersion, externalReferences: [{ type: "website", url: "https://qshiftlabs.com" }] }] },
      component: { type: "application", name: d.ws.name },
    },
    components,
  };
}

// migration plan as CSV, for a spreadsheet or a ticket import

export function planCsv(plan: PlanItem[]): string {
  const title = Object.fromEntries(priorities.map((p) => [p.id, p.title]));
  const rows = [["Priority", "Where", "Finding", "Rule", "Places", "First place", "What to do", "Waiting on"]];
  for (const p of plan) rows.push([title[p.priority]!, p.where, p.title, p.rule_id, String(p.count), p.first, p.fix, p.waiting_on]);
  return rows.map(csvLine).join("\r\n") + "\r\n";
}

// draft answers to the usual questionnaire questions

const list = (xs: string[]) => (xs.length <= 1 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs.at(-1)}`);
const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);

export function algorithmsAt(d: PackData, levels: string[]): string[] {
  const names = new Set<string>();
  for (const f of d.findings) if (levels.includes(f.level) && f.algorithm && f.algorithm !== "unknown" && !f.waiting_on) names.add(f.algorithm);
  for (const s of d.servers) for (const f of s.findings) if (levels.includes(f.level) && f.algorithm && !f.waitingOn) names.add(f.algorithm);
  return [...names].sort((a, b) => a.localeCompare(b));
}

export function questionnaire(d: PackData): { q: string; a: string }[] {
  const repos = d.o.repos.filter((r) => r.last);
  const dates = repos.map((r) => r.last!.created_at);
  const [first, last] = dates.length ? [day(Math.min(...dates)), day(Math.max(...dates))] : ["", ""];
  const span = first === last ? first : `${first} to ${last}`;
  const against = list((d.profiles.length ? d.profiles : (["cnsa2"] as Profile[])).map((p) => profileNames[p]));
  const counts = Object.fromEntries(priorities.map((p) => [p.id, d.plan.filter((i) => i.priority === p.id).length]));
  const weak = algorithmsAt(d, ["high"]);
  const vulnerable = algorithmsAt(d, ["critical"]);
  const verified = d.statements.filter((s) => s.assurance === "verified").length;
  const out: { q: string; a: string }[] = [];

  out.push({
    q: "Do you keep an inventory of the cryptography used in your products?",
    a: `Yes. We scan ${repos.length} ${plural(repos.length, "repository", "repositories")} with qshift, an automated scanner for source code, dependencies, keys and certificates${d.servers.length ? `, and check ${d.servers.length} internet-facing ${plural(d.servers.length, "server", "servers")} every day` : ""}. The latest inventory (scans from ${span}) is attached as crypto-inventory.cdx.json, a CycloneDX 1.6 cryptography bill of materials (CBOM).`,
  });
  out.push({
    q: "Which quantum-vulnerable algorithms do you use?",
    a: vulnerable.length
      ? `The latest scans find these quantum-vulnerable algorithms in places we can change: ${list(vulnerable)}. Each one, with the files where it is used, is listed in the attached inventory and migration plan.`
      : "The latest scans find no quantum-vulnerable public-key cryptography in places we can change.",
  });
  const waiting = d.plan.filter((p) => p.priority === "waiting");
  if (waiting.length) {
    out[out.length - 1]!.a += ` ${waiting.length} more ${plural(waiting.length, "item depends", "items depend")} on others before ${plural(waiting.length, "it", "they")} can change: ${list([...new Set(waiting.map((w) => w.waiting_on))])}.`;
  }
  out.push({
    q: "Do you still use cryptography that is weak today (for example MD5, SHA-1, RSA below 2048 bits, 3DES, RC4, TLS 1.0 or 1.1)?",
    a: weak.length
      ? `The latest scans still find: ${list(weak)}. Replacing them is the first step of our migration plan (${counts.now} ${plural(counts.now ?? 0, "item", "items")}).`
      : "No. The latest scans find no cryptography that is weak today.",
  });
  out.push({
    q: "Do you have a post-quantum migration plan?",
    a: `Yes. Every finding is ranked: first what is weak today (${counts.now} ${plural(counts.now ?? 0, "item", "items")}), then key exchange and encryption that protect data in transit, because recorded traffic could be decrypted later (${counts.transit}), then signatures and certificates (${counts.signatures}), then what is below the profile's strength (${counts.tidy}). ${counts.waiting ? `${counts.waiting} ${plural(counts.waiting ?? 0, "item waits", "items wait")} on suppliers or the wider internet. ` : ""}We measure progress against ${against}. The plan is attached as migration-plan.csv.`,
  });
  if (d.servers.length) {
    const rows = d.servers.map((s) => `${s.target}: ${pqText[serverPq(s)]}${s.grade ? `, grade ${s.grade}` : ""}`);
    out.push({
      q: "Do your internet-facing services support post-quantum key exchange?",
      a: `Our monitored servers, checked on ${list([...new Set(d.servers.map((s) => day(s.createdAt)))])}: ${rows.join("; ")}.`,
    });
  } else {
    out.push({
      q: "Do your internet-facing services support post-quantum key exchange?",
      a: "[No servers are watched in this workspace. Add them under Servers to fill this answer, or answer it yourself.]",
    });
  }
  out.push({
    q: "How do you keep this up to date?",
    a: `Repositories are scanned again with each upload from the qshift GitHub Action or command line; the latest scans are from ${span}.${d.servers.length ? " Servers are checked every day, and the team is told by mail when a result gets worse." : ""}`,
  });
  out.push({
    q: "Can the results be checked independently?",
    a: d.statements.length
      ? `Yes. ${d.statements.length} ${plural(d.statements.length, "scan result is", "scan results are")} signed by QShift Labs with ML-DSA-87${verified ? `, ${verified} of them from scans run on GitHub's own machines (verified)` : ""}. The signed statements are attached in the statements folder. Anyone can check one with the free qshift command (qshift verify FILE) or by entering its check code at https://qshiftlabs.com/verify: ${d.statements.map((s) => `${s.repo} ${s.check_code ?? ""}`.trim()).join(", ")}.`
      : "[None of the latest scans has a valid signed statement. Upload a new scan to get one, or remove this question.]",
  });
  return out;
}

export function questionnaireText(d: PackData): string {
  return (
    `# Draft answers: post-quantum readiness\n\n${d.ws.name}, ${day(d.now)}\n\nBuilt from the qshift scans of this workspace. Read and edit before sending: the scanner only knows what it found in the repositories and servers named in the report. Lines in [brackets] need your own answer.\n\n` +
    questionnaire(d)
      .map((x) => `## ${x.q}\n\n${x.a}\n`)
      .join("\n")
  );
}

export function readme(d: PackData): string {
  return `Post-quantum readiness pack for ${d.ws.name}, made on ${day(d.now)} by QShift Labs (https://qshiftlabs.com).

readiness-report.html    The report to send: grade, repositories, servers, migration plan. Open it in a browser; print it or save it as a PDF.
crypto-inventory.cdx.json  Every algorithm and protocol found, with the files and servers where it is used (CycloneDX 1.6 CBOM).
migration-plan.csv       The migration plan, one line per finding and place, in the order to work through it.
questionnaire.md         Draft answers to the usual customer questions. Edit before sending.
${d.statements.length ? `statements/              Signed scan results (ML-DSA-87). Check one with: qshift verify statements/NAME.json\n` : ""}
The results come from an automated scan of the repositories and servers named in the report, not from an audit by a third party.
`;
}

export const packFileName = (d: PackData) => `qshift-pack-${d.ws.slug.replace(/[^A-Za-z0-9-]/g, "") || "workspace"}-${day(d.now)}.zip`;

export const statementFile = (repo: string) => `statements/${repo.replace(/[^A-Za-z0-9._-]/g, "_")}.json`;
