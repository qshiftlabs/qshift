// Grade of one scan: the same rules as the scanner's internal/grade (Go).
// testdata/grade/cases.json is run by the tests of both, so change them together.

export type Level = "critical" | "high" | "medium" | "info" | "ok";
export const levels: Level[] = ["critical", "high", "medium", "info", "ok"];
export type Grade = "A+" | "A" | "B" | "C" | "D" | "F";
export const grades: Grade[] = ["A+", "A", "B", "C", "D", "F"];

/** cnsa2 = NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87 only), nist = NIST IR 8547, eu = ECCG Agreed Cryptographic Mechanisms 3.0 */
export type Profile = "cnsa2" | "nist" | "eu";
export const profiles: Profile[] = ["cnsa2", "nist", "eu"];
export const profileNames: Record<Profile, string> = { cnsa2: "CNSA 2.0", nist: "NIST IR 8547", eu: "EU (ECCG ACM 3.0)" };
export const profileShortNames: Record<Profile, string> = { cnsa2: "CNSA 2.0", nist: "NIST", eu: "EU" };

export interface Counts {
  critical: number;
  high: number;
  medium: number;
  info: number;
  ok: number;
  /** high findings on live servers, which make the grade F */
  endpointHigh: number;
  /** quantum-vulnerable findings nobody can fix yet (waitingOn set); not in critical, the grade ignores them */
  waiting: number;
}

export const maxMediumForA = 3;

export function emptyCounts(): Counts {
  return { critical: 0, high: 0, medium: 0, info: 0, ok: 0, endpointHigh: 0, waiting: 0 };
}

/** checks a profile name; empty means cnsa2, unknown gives null */
export function parseProfile(s: unknown): Profile | null {
  if (s === undefined || s === null || s === "") return "cnsa2";
  return (profiles as unknown[]).includes(s) ? (s as Profile) : null;
}

const nistPQ = /^(ml-?kem|ml-?dsa|slh-?dsa|x25519mlkem|secp256r1mlkem|secp384r1mlkem|mlkem\d+x25519|mlkem\d+nistp)/;
const algSplit = /\s*(?:,|\/| or )\s*/;

/** the post-quantum mechanisms ECCG ACM 3.0 recommends, with its parameter sets and TLS 1.3 hybrid groups */
const euPQ = /^(ml-?kem-?(768|1024)\b|ml-?dsa-?(65|87)\b|slh-?dsa|lms\b|hss\b|xmss|e?frodo-?kem-?(976|1344)\b|(x25519|secp256r1)mlkem768\b|secp384r1mlkem1024\b|mlkem(768|1024)(x25519|nistp))/;

/** true when every algorithm named is a NIST standardized post-quantum one; bare numbers continue the name before them */
export function nistApproved(alg: string): boolean {
  return approved(nistPQ, alg);
}

/** true when every algorithm named is a post-quantum mechanism ECCG ACM 3.0 recommends */
export function euAgreed(alg: string): boolean {
  return approved(euPQ, alg);
}

function approved(re: RegExp, alg: string): boolean {
  let prev = "";
  for (let p of alg.trim().toLowerCase().split(algSplit)) {
    if (p === "") continue;
    if (/^[0-9]+$/.test(p)) {
      if (!prev) return false;
      p = prev.replace(/[0-9]+$/, "") + p;
    }
    if (!re.test(p)) return false;
    prev = p;
  }
  return prev !== "";
}

/** levels of rules the scanner changed since: older probe and scan results still carry the old level */
const currentLevel: Record<string, Level> = { "cert-ca-p256-chrome": "medium" };

/** the level a rule has in the current scanner */
export function ruleLevel(ruleId: string, level: Level): Level {
  return currentLevel[ruleId] ?? level;
}

/** level of a finding under a profile */
export function levelFor(profile: Profile, level: Level, algorithm: string): Level {
  if (level !== "medium") return level;
  return (profile === "nist" && nistApproved(algorithm)) || (profile === "eu" && euAgreed(algorithm)) ? "ok" : level;
}

export interface GradedFinding {
  level: Level;
  endpoint: string;
  suppressed: boolean;
  /** who must act first when no fix exists yet; empty when the finding can be fixed now */
  waitingOn?: string;
}

/** only critical findings can wait: anything weak today can always be fixed */
export function waits(f: { level: Level; waitingOn?: string }): boolean {
  return !!f.waitingOn && f.level === "critical";
}

/** tallies active findings whose levels are already set for the profile */
export function countFindings(fs: GradedFinding[]): Counts {
  const c = emptyCounts();
  for (const f of fs) {
    if (f.suppressed) continue;
    if (waits(f)) {
      c.waiting++;
      continue;
    }
    c[f.level]++;
    if (f.level === "high" && f.endpoint !== "") c.endpointHigh++;
  }
  return c;
}

export function gradeOf(c: Counts): Grade {
  if (c.endpointHigh > 0) return "F";
  if (c.high > 0) return "D";
  if (c.critical > 0) return "C";
  if (c.medium > maxMediumForA) return "B";
  if (c.medium > 0) return "A";
  return "A+";
}

/** worst grade of a list, A+ when empty */
export function worstGrade(list: Grade[]): Grade {
  let w = 0;
  for (const g of list) w = Math.max(w, grades.indexOf(g));
  return grades[w] ?? "A+";
}

/** one line telling what lifts the grade one step */
export function nextStep(c: Counts, profile: Profile = "cnsa2"): string {
  if (c.endpointHigh > 0) {
    const n = c.endpointHigh;
    return `Fix ${n} weak ${plural(n, "setting", "settings")} on live servers (old TLS, SHA-1 certificates, weak SSH settings) to reach ${gradeOf({ ...c, high: c.high - n, endpointHigh: 0 })}.`;
  }
  if (c.high > 0) return `Fix ${c.high} weak ${plural(c.high, "finding", "findings")} (MD5, SHA-1, DES, old TLS) to reach ${gradeOf({ ...c, high: 0 })}.`;
  if (c.critical > 0) return `Replace ${c.critical} quantum-vulnerable ${plural(c.critical, "use", "uses")} of RSA, ECC or Diffie-Hellman to reach ${gradeOf({ ...c, critical: 0 })}.`;
  if (c.medium > 0) {
    const target = { nist: "NIST standardized post-quantum algorithms", eu: "the post-quantum mechanisms of the ECCG ACM", cnsa2: "CNSA 2.0 parameter sets" }[profile];
    if (c.medium > maxMediumForA) {
      const n = c.medium - maxMediumForA;
      return `Move ${n} more ${plural(n, "use", "uses")} to ${target} to reach A.`;
    }
    return `Move the last ${c.medium} ${plural(c.medium, "use", "uses")} to ${target} to reach A+.`;
  }
  if (c.waiting > 0) return `Top grade: everything that can be fixed today is done. ${c.waiting} ${plural(c.waiting, "item waits", "items wait")} on others and ${plural(c.waiting, "does", "do")} not lower the grade.`;
  return "Top grade. Keep scanning so the badge stays fresh.";
}

/** what each grade means, in one plain sentence */
export const gradeMeaning: Record<Grade, string> = {
  "A+": "Nothing quantum-vulnerable or weak is left to fix today, and everything is at the strength of the profile.",
  A: "Nothing quantum-vulnerable or weak is left to fix today; a few parts are below the profile.",
  B: "Post-quantum protection is on, but several parts use weaker settings than the profile asks for.",
  C: "A future quantum computer could break parts of this, and you can fix them today.",
  D: "Something here is weak already today, without any quantum computer.",
  F: "A live server has a setting that is weak already today, without any quantum computer.",
};

/** the grade's meaning in the words of what caused it, from the counts the grade came from */
export function gradeReason(c: Counts, profile: Profile = "cnsa2", g: Grade = gradeOf(c)): string {
  if (g === "F") return `${c.endpointHigh} ${plural(c.endpointHigh, "setting", "settings")} on the live server ${plural(c.endpointHigh, "is", "are")} weak already today, without any quantum computer.`;
  if (g === "D") return `${c.high} ${plural(c.high, "use is", "uses are")} weak already today, without any quantum computer.`;
  if (g === "C") return `${c.critical} ${plural(c.critical, "use", "uses")} of RSA, ECC or Diffie-Hellman could be broken by a future quantum computer, and you can fix them today.`;
  if (g === "B") return `Post-quantum protection is on, but ${c.medium} ${plural(c.medium, "part is", "parts are")} below what ${profileNames[profile]} asks for.`;
  if (g === "A") return `Nothing quantum-vulnerable or weak is left to fix today; ${c.medium} ${plural(c.medium, "part is", "parts are")} below what ${profileNames[profile]} asks for.`;
  return gradeMeaning[g];
}

export function plural(n: number, one: string, many: string): string {
  return n === 1 ? one : many;
}

/** what a public-key use is for, from its primitive; "" for ciphers, hashes and the rest (Go model.PurposeOf) */
export function purposeOf(primitive: string): string {
  const kx = primitive.includes("key-agreement") || primitive.includes("kem");
  const sig = primitive.includes("signature");
  return kx && sig ? "key exchange or signature" : kx ? "key exchange" : sig ? "signature" : "";
}

/** what the purpose means for a quantum-vulnerable use (Go model.PurposeNote) */
export const purposeNote: Record<string, string> = {
  "key exchange": "data recorded today can be decrypted once a quantum computer exists: change these first",
  signature: "can be forged only once a quantum computer exists; recorded data stays safe",
  "key exchange or signature": "used for key exchange, data recorded today can be decrypted later: check how the code uses it",
};
