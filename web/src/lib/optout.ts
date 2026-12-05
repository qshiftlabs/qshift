// Servers whose owners asked not to be checked: host names (with their subdomains) and IP addresses or ranges.
import type { Env } from "../env";

export const optedOutText = "The owner of this server asked us not to check it.";

const nameRe = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const v4Re = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/(\d{1,2}))?$/;
const v6Re = /^[0-9a-f:]*:[0-9a-f:.]*(\/\d{1,3})?$/;

/** cleans what an admin typed into one list entry, or null when it is neither a name nor an address */
export function normalizeOptout(input: string): string | null {
  let s = input.trim().toLowerCase();
  s = s.replace(/^[a-z]+:\/\//, "").replace(/[/?#](?!\d{1,3}$).*$/, "").replace(/\.$/, "");
  s = s.replace(/^\*\./, "");
  const m = v4Re.exec(s);
  if (m) {
    const parts = m.slice(1, 5).map(Number);
    const bits = m[6] === undefined ? 32 : Number(m[6]);
    if (parts.some((p) => p > 255) || bits > 32) return null;
    return bits === 32 ? parts.join(".") : `${parts.join(".")}/${bits}`;
  }
  if (v6Re.test(s)) {
    const bits = s.includes("/") ? Number(s.split("/")[1]) : 128;
    return bits <= 128 ? s : null;
  }
  return nameRe.test(s) ? s : null;
}

export const isAddress = (v: string) => v4Re.test(v) || v.includes(":");

function v4Num(ip: string): number | null {
  const m = v4Re.exec(ip);
  if (!m || m[5]) return null;
  const p = m.slice(1, 5).map(Number);
  if (p.some((x) => x > 255)) return null;
  return ((p[0]! << 24) | (p[1]! << 16) | (p[2]! << 8) | p[3]!) >>> 0;
}

/** true when the host is on the list: the name or a parent name, or an IPv4 address inside a listed range */
export function hostOptedOut(host: string, list: string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  const ip = v4Num(h);
  for (const v of list) {
    if (!isAddress(v)) {
      if (h === v || h.endsWith("." + v)) return true;
      continue;
    }
    if (ip === null || v.includes(":")) continue;
    const [base, b] = v.split("/");
    const bits = b === undefined ? 32 : Number(b);
    const n = v4Num(base!);
    if (n === null) continue;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    if (((ip & mask) >>> 0) === ((n & mask) >>> 0)) return true;
  }
  return false;
}

/** the addresses and ranges on the list; the checker refuses them after DNS, so every name pointing there is covered */
export const addressEntries = (list: string[]) => list.filter(isAddress);

export async function loadOptouts(env: Env): Promise<string[]> {
  const r = await env.DB.prepare("SELECT value FROM optouts ORDER BY value").all<{ value: string }>();
  return r.results.map((x) => x.value);
}
