import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import type { Env } from "../env";
import { badgeDays, dayMs } from "./admin";
import { sha256 } from "./crypto";

//same format as internal/attest in the Go CLI, which checks these with crypto/mldsa
export const payloadType = "application/vnd.qshift.statement+json";
export const statementType = "https://qshiftlabs.com/statement/v1";
export const revocationsPayloadType = "application/vnd.qshift.revocations+json";
export const revocationsType = "https://qshiftlabs.com/revocations/v1";
const context = new TextEncoder().encode("qshift-statement-v1");
const revocationsContext = new TextEncoder().encode("qshift-revocations-v1");
/** the signed list is signed again after this long, or as soon as it changes */
export const revocationsMaxAgeMs = 5 * 60000;

export interface Statement {
  _type: string;
  issuer: string;
  subject: { workspace: string; repo: string; commit?: string; branch?: string; source?: string; run?: string };
  scan: { id: string; scannedAt: string; toolVersion?: string; files: number; profile: string; code?: string; excluded?: string[] };
  result: { grade: string; critical: number; high: number; medium: number; info: number; ok: number; suppressed: number; waiting?: number; levelChanges?: number };
  /** how the result reached QShift Labs; missing in statements before 2026-12-04, which were all self-reported */
  assurance?: Assurance;
  issuedAt: string;
  expiresAt: string;
  verifyUrl: string;
  scope: string;
}

export interface Envelope {
  payloadType: string;
  payload: string;
  signatures: { keyid: string; sig: string }[];
}

const toolNote = "A scanner reports what it finds and cannot prove that no other cryptography is in use. It is the result of a tool, not an audit.";

/** verified = QShift Labs fetched the code and ran the scan; self-reported = the owner ran it and uploaded the result */
export type Assurance = "verified" | "self-reported";

export const assurances: Assurance[] = ["verified", "self-reported"];

export const assuranceText: Record<Assurance, string> = {
  verified: "Verified: the QShift Labs scan workflow scanned this commit on a GitHub machine, and GitHub's signed token for that run names the repository and commit. The owner could not change the result.",
  "self-reported": "Self-reported: the owner ran the scan and uploaded the result. QShift Labs signed what it received; it did not run the scan itself.",
};

export const scopeFor: Record<Assurance, string> = {
  verified: `Verified: the QShift Labs scan workflow ran the qshift scanner on the commit shown, on a GitHub-hosted machine. GitHub's signed token for that run names the repository, the commit and the workflow, and QShift Labs checked it before signing. Settings the repository keeps in its own .qshift.yml (excluded folders, extra rules, accepted findings) were applied; accepted findings are counted. ${toolNote}`,
  "self-reported": `Self-reported: the owner ran the qshift scanner and uploaded its result. QShift Labs graded and signed what it received; it did not run the scan, see the code, or check that the result was not changed before upload. ${toolNote}`,
};

export const asAssurance = (v: unknown): Assurance => (v === "verified" ? "verified" : "self-reported");

const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const unb64 = (s: string) => Uint8Array.from(atob(s), (ch) => ch.charCodeAt(0));

export function pae(type: string, payload: Uint8Array): Uint8Array {
  const head = new TextEncoder().encode(`DSSEv1 ${type.length} ${type} ${payload.length} `);
  const out = new Uint8Array(head.length + payload.length);
  out.set(head);
  out.set(payload, head.length);
  return out;
}

export async function keyId(pub: Uint8Array): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", pub));
  return [...h.slice(0, 8)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

interface SigningKey {
  seed: string;
  secretKey: Uint8Array;
  publicKey: Uint8Array;
  id: string;
}
let cached: SigningKey | null = null;

//keygen from the seed takes a few ms, so it is kept per isolate
async function signingKey(env: Env): Promise<SigningKey | null> {
  if (!env.SIGNING_KEY) return null;
  if (cached?.seed === env.SIGNING_KEY) return cached;
  const seed = unb64(env.SIGNING_KEY.trim());
  if (seed.length !== 32) throw new Error("SIGNING_KEY must be a base64 32-byte seed");
  const { secretKey, publicKey } = ml_dsa87.keygen(seed);
  cached = { seed: env.SIGNING_KEY, secretKey, publicKey, id: await keyId(publicKey) };
  return cached;
}

interface PastKey {
  id: string;
  publicKey: Uint8Array;
}
let pastCached: { raw: string; keys: PastKey[] } | null = null;

//keys used before a rotation: statements they signed still check out until they expire
async function pastKeys(env: Env): Promise<PastKey[]> {
  const raw = env.PAST_PUBLIC_KEYS ?? "";
  if (pastCached?.raw === raw) return pastCached.keys;
  const keys: PastKey[] = [];
  for (const part of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
    const publicKey = unb64(part);
    if (publicKey.length !== 2592) throw new Error("PAST_PUBLIC_KEYS must be base64 ML-DSA-87 public keys, comma separated");
    keys.push({ id: await keyId(publicKey), publicKey });
  }
  pastCached = { raw, keys };
  return keys;
}

/** public keys the site signs with, for /.well-known/qshift-keys.json; past keys only check old statements */
export async function publicKeys(env: Env): Promise<{ keyid: string; algorithm: string; publicKey: string; status: "current" | "retired" }[]> {
  const k = await signingKey(env);
  const out: { keyid: string; algorithm: string; publicKey: string; status: "current" | "retired" }[] = k ? [{ keyid: k.id, algorithm: "ML-DSA-87", publicKey: b64(k.publicKey), status: "current" }] : [];
  for (const p of await pastKeys(env)) if (p.id !== k?.id) out.push({ keyid: p.id, algorithm: "ML-DSA-87", publicKey: b64(p.publicKey), status: "retired" });
  return out;
}

async function sign(env: Env, body: unknown, type: string, ctx: Uint8Array): Promise<string | null> {
  const k = await signingKey(env);
  if (!k) return null;
  const payload = new TextEncoder().encode(JSON.stringify(body));
  const sig = ml_dsa87.sign(pae(type, payload), k.secretKey, { context: ctx });
  const e: Envelope = { payloadType: type, payload: b64(payload), signatures: [{ keyid: k.id, sig: b64(sig) }] };
  return JSON.stringify(e);
}

export function signStatement(env: Env, st: Statement): Promise<string | null> {
  return sign(env, st, payloadType, context);
}

export interface Revocations {
  _type: string;
  issuer: string;
  issuedAt: string;
  revoked: { scan: string; revokedAt: string }[];
}

/** signed list of cancelled statements that have not expired yet; qshift verify wants it under a day old.
 * signing ML-DSA-87 costs CPU, so the signed list is kept in D1 until it changes or turns 5 minutes old */
export async function revocationList(env: Env, now = Date.now()): Promise<string | null> {
  const rows = await env.DB.prepare(
    `SELECT id, revoked_at FROM scans WHERE revoked_at IS NOT NULL AND created_at > ?1
     UNION ALL SELECT scan_id, revoked_at FROM deleted_statements WHERE created_at > ?1 ORDER BY revoked_at, id`,
  )
    .bind(now - badgeDays * dayMs)
    .all<{ id: string; revoked_at: number }>();
  const revoked = rows.results.map((r) => ({ scan: r.id, revokedAt: new Date(r.revoked_at).toISOString() }));
  const k = await signingKey(env);
  if (!k) return null;
  const fingerprint = await sha256(`${k.id}|${JSON.stringify(revoked)}`);
  const hit = await env.DB.prepare("SELECT fingerprint, body, created_at FROM signed_cache WHERE name = 'revocations'").first<{ fingerprint: string; body: string; created_at: number }>();
  if (hit && hit.fingerprint === fingerprint && hit.created_at <= now && now - hit.created_at < revocationsMaxAgeMs) return hit.body;
  const list: Revocations = { _type: revocationsType, issuer: "QShift Labs", issuedAt: new Date(now).toISOString(), revoked };
  const body = await sign(env, list, revocationsPayloadType, revocationsContext);
  if (body) {
    await env.DB.prepare("INSERT OR REPLACE INTO signed_cache (name, fingerprint, body, created_at) VALUES ('revocations', ?, ?, ?)").bind(fingerprint, body, now).run();
  }
  return body;
}

export function signRevocations(env: Env, list: Revocations): Promise<string | null> {
  return sign(env, list, revocationsPayloadType, revocationsContext);
}

export interface EnvelopeCheck {
  ok: boolean;
  keyid: string;
  statement: Statement | null;
}

//verify pages are opened again and again for the same statement; the answer only changes with the keys
const checked = new Map<string, EnvelopeCheck>();
const checkedMax = 500;

/** checks an envelope against the site's current key and its past keys */
export async function verifyEnvelope(env: Env, text: string): Promise<EnvelopeCheck> {
  const k = await signingKey(env);
  const keys: PastKey[] = [...(k ? [{ id: k.id, publicKey: k.publicKey }] : []), ...(await pastKeys(env))];
  const memo = `${keys.map((x) => x.id).join(",")}|${await sha256(text)}`;
  const hit = checked.get(memo);
  if (hit) return hit;
  const res = checkEnvelope(keys, text);
  if (checked.size >= checkedMax) checked.delete(checked.keys().next().value!);
  checked.set(memo, res);
  return res;
}

function checkEnvelope(keys: PastKey[], text: string): EnvelopeCheck {
  try {
    const e = JSON.parse(text) as Envelope;
    const payload = unb64(e.payload);
    const statement = JSON.parse(new TextDecoder().decode(payload)) as Statement;
    for (const s of e.signatures) {
      const key = keys.find((x) => x.id === s.keyid);
      if (key && ml_dsa87.verify(unb64(s.sig), pae(e.payloadType, payload), key.publicKey, { context })) {
        return { ok: e.payloadType === payloadType && statement._type === statementType, keyid: s.keyid, statement };
      }
    }
    return { ok: false, keyid: e.signatures[0]?.keyid ?? "", statement };
  } catch {
    return { ok: false, keyid: "", statement: null };
  }
}

export interface ScanForStatement {
  scanId: string;
  slug: string;
  repo: string;
  commit: string;
  branch: string;
  createdAt: number;
  toolVersion: string;
  files: number;
  profile: string;
  grade: string;
  counts: { critical: number; high: number; medium: number; info: number; ok: number; waiting?: number };
  suppressed: number;
  assurance: Assurance;
  sourceUrl: string;
  runUrl?: string;
  code?: string;
  excluded?: string[];
  levelChanges?: number;
}

export function buildStatement(env: Env, s: ScanForStatement, now = Date.now()): Statement {
  return {
    _type: statementType,
    issuer: "QShift Labs",
    subject: { workspace: s.slug, repo: s.repo, ...(s.commit ? { commit: s.commit } : {}), ...(s.branch ? { branch: s.branch } : {}), ...(s.sourceUrl ? { source: s.sourceUrl } : {}), ...(s.runUrl ? { run: s.runUrl } : {}) },
    scan: { id: s.scanId, scannedAt: new Date(s.createdAt).toISOString(), ...(s.toolVersion ? { toolVersion: s.toolVersion } : {}), files: s.files, profile: s.profile, ...(s.code ? { code: s.code } : {}), ...(s.excluded?.length ? { excluded: s.excluded } : {}) },
    result: { grade: s.grade, ...s.counts, suppressed: s.suppressed, ...(s.levelChanges ? { levelChanges: s.levelChanges } : {}) },
    assurance: s.assurance,
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(s.createdAt + badgeDays * dayMs).toISOString(),
    verifyUrl: `${env.APP_URL}/v/${s.slug}/${s.repo}`,
    scope: scopeFor[s.assurance],
  };
}

/** before deleting scans: their signed statements stay on the cancelled list until they expire */
export function keepDeletedStatements(env: Env, where: string, id: string, now = Date.now()): D1PreparedStatement {
  return env.DB.prepare(
    `INSERT OR IGNORE INTO deleted_statements (scan_id, created_at, revoked_at, check_code)
     SELECT id, created_at, COALESCE(revoked_at, ?), COALESCE(check_code, '') FROM scans WHERE ${where} = ? AND statement IS NOT NULL AND created_at > ?`,
  ).bind(now, id, now - badgeDays * dayMs);
}
