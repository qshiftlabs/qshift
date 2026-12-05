const enc = new TextEncoder();

export function randomToken(bytes = 32): string {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return base64url(b);
}

//Crockford base32 without I, L, O, U: easy to read aloud and type
const codeChars = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** short check code QS-XXXX-XXXX (40 random bits) */
export function newCheckCode(): string {
  const b = crypto.getRandomValues(new Uint8Array(8));
  const c = Array.from(b, (x) => codeChars[x & 31]).join("");
  return `QS-${c.slice(0, 4)}-${c.slice(4)}`;
}

/** reads what people type: any case, with or without QS- and dashes, O for 0 and I/L for 1 */
export function parseCheckCode(s: string): string | null {
  let c = s.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (c.startsWith("QS")) c = c.slice(2);
  if (c.length !== 8 || [...c].some((ch) => !codeChars.includes(ch))) return null;
  return `QS-${c.slice(0, 4)}-${c.slice(4)}`;
}

export function newId(): string {
  return crypto.randomUUID();
}

export async function sha256(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(s));
  return hex(new Uint8Array(d));
}

export function base64url(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

/** constant time compare of two strings */
export function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

/** the part of a visitor address that rate limits count: IPv4 as is, IPv6 by its /64, since one host usually gets a whole /64 */
export function visitorKey(ip: string): string {
  const s = ip.trim().toLowerCase();
  if (!s.includes(":")) return s;
  const [head = "", tail] = s.split("::", 2) as [string, string | undefined];
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  //an embedded IPv4 tail only matters past the first 64 bits, so it can be dropped
  const groups = tail === undefined ? left : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right];
  return groups.slice(0, 4).map((g) => (g.replace(/^0+/, "") || "0")).join(":") + "::/64";
}
