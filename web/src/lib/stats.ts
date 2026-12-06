import type { Env } from "../env";
import { dayMs } from "./admin";
import { sha256 } from "./crypto";

/** counted events besides page views and visitors */
export type StatName = "check" | "report" | "verify" | "statement" | "badge" | "api";

const bots = /bot|crawl|spider|slurp|curl|wget|python|go-http|java\/|okhttp|axios|node-fetch|undici|headless|lighthouse|monitor|uptime|preview|facebookexternalhit|embedly|whatsapp|telegram|discord|slack|vercel|scan|loadcheck/i;
export const isBot = (ua: string) => !ua || bots.test(ua);

/** page name to count views under; dynamic pages are grouped, private ones are not counted */
export function pageKey(path: string): string {
  if (/^\/(app|admin|auth|dev|badge|\.well-known)(\/|$)/.test(path) || path.startsWith("/api/")) return "";
  if (/^\/check\/[0-9a-f-]{36}$/.test(path)) return "/check/result";
  if (path.startsWith("/v/")) return "/v/repo";
  return ["/", "/check", "/pricing", "/contact", "/privacy", "/terms", "/refunds", "/verify", "/login", "/open-source", "/top-sites", "/api", "/faq", "/deadlines", "/tools/handshake-size"].includes(path) ? path : path.startsWith("/open-source/") ? "/open-source/*" : "";
}

/** what else a request stands for: a run server check, an opened report, a looked up code, a downloaded statement, a badge shown, an API call */
export function eventOf(method: string, path: string, query: URLSearchParams, status: number): StatName | "" {
  if (method === "POST" && path === "/check" && status === 303) return "check";
  if (method !== "GET" || status !== 200) return "";
  if (path === "/api/v1/check") return "check";
  if (path === "/app/report") return "report";
  if ((path === "/verify" && query.get("code")) || path.startsWith("/v/")) return "verify";
  if (/^\/app\/repos\/[^/]+\/statement\.json$/.test(path)) return "statement";
  if (path.startsWith("/badge/") || path.endsWith("/badge.svg")) return "badge";
  if (path.startsWith("/api/v1/")) return "api";
  return "";
}

/** API calls are counted per address family, ids left out: /api/v1/projects/a/b counts as /api/v1/projects/ID */
export function apiKey(path: string): string {
  const m = /^\/api\/v1\/([a-z-]+)(\/.+)?$/.exec(path);
  return m ? `/api/v1/${m[1]}${m[2] ? "/ID" : ""}` : "/api/other";
}

const bump = (env: Env, day: number, name: string, key = "") =>
  env.DB.prepare("INSERT INTO stat_counts (day, name, key, n) VALUES (?, ?, ?, 1) ON CONFLICT (day, name, key) DO UPDATE SET n = n + 1").bind(day, name, key);

/** counts one finished request; runs after the answer is sent */
export async function countRequest(env: Env, req: Request, status: number, contentType: string, now = Date.now()): Promise<void> {
  const url = new URL(req.url);
  const ua = req.headers.get("User-Agent") ?? "";
  if (isBot(ua)) return;
  const day = Math.floor(now / dayMs) * dayMs;
  const event = eventOf(req.method, url.pathname, url.searchParams, status);
  const page = req.method === "GET" && status === 200 && contentType.startsWith("text/html") ? pageKey(url.pathname) : "";
  const isPage = page !== "" || (req.method === "GET" && status === 200 && contentType.startsWith("text/html") && url.pathname.startsWith("/app"));
  const writes: D1PreparedStatement[] = [];
  if (event) writes.push(bump(env, day, event, event === "api" ? apiKey(url.pathname) : ""));
  if (page) {
    writes.push(bump(env, day, "views", page));
    const ref = req.headers.get("Referer");
    if (ref) {
      try {
        const host = new URL(ref).hostname.replace(/^www\./, "");
        const own = [url.hostname, new URL(env.APP_URL).hostname].map((h) => h.replace(/^www\./, ""));
        if (host && !own.includes(host)) writes.push(bump(env, day, "ref", host.slice(0, 80)));
      } catch {
        //not a url
      }
    }
  }
  if (writes.length) await env.DB.batch(writes);
  if (!isPage) return;
  //one visitor a day: a code from the day, a server secret, the address and the browser; only the code is stored
  const ip = req.headers.get("CF-Connecting-IP") ?? "";
  const hash = (await sha256(`${day}|${env.SIGNING_KEY ?? ""}|${ip}|${ua}`)).slice(0, 20);
  const r = await env.DB.prepare("INSERT OR IGNORE INTO stat_visitors (day, hash) VALUES (?, ?)").bind(day, hash).run();
  if (r.meta.changes) await bump(env, day, "visitors").run();
}

export interface Totals {
  today: number;
  week: number;
  month: number;
}

export interface StatsSummary {
  totals: Record<"views" | "visitors" | StatName, Totals>;
  visitorDays: { day: number; n: number }[];
  pages: { key: string; n: number }[];
  refs: { key: string; n: number }[];
  api: { key: string; n: number }[];
  servers: { key: string; n: number }[];
}

export async function statsSummary(env: Env, now = Date.now(), days = 28): Promise<StatsSummary> {
  const today = Math.floor(now / dayMs) * dayMs;
  const first = today - (days - 1) * dayMs;
  const [sums, daily, pages, refs, api, servers] = await env.DB.batch<{ name?: string; key?: string; day?: number; t?: number; w?: number; m?: number; n?: number }>([
    env.DB.prepare(
      `SELECT name, SUM(CASE WHEN day = ? THEN n ELSE 0 END) AS t, SUM(CASE WHEN day > ? THEN n ELSE 0 END) AS w, SUM(n) AS m
       FROM stat_counts WHERE day > ? AND name != 'ref' GROUP BY name`,
    ).bind(today, today - 7 * dayMs, today - 30 * dayMs),
    env.DB.prepare("SELECT day, n FROM stat_counts WHERE name = 'visitors' AND day >= ?").bind(first),
    env.DB.prepare("SELECT key, SUM(n) AS n FROM stat_counts WHERE name = 'views' AND day > ? GROUP BY key ORDER BY n DESC LIMIT 10").bind(today - 7 * dayMs),
    env.DB.prepare("SELECT key, SUM(n) AS n FROM stat_counts WHERE name = 'ref' AND day > ? GROUP BY key ORDER BY n DESC LIMIT 10").bind(today - 7 * dayMs),
    env.DB.prepare("SELECT key, SUM(n) AS n FROM stat_counts WHERE name = 'api' AND key != '' AND day > ? GROUP BY key ORDER BY n DESC LIMIT 10").bind(today - 7 * dayMs),
    env.DB.prepare("SELECT target AS key, COUNT(*) AS n FROM checks WHERE created_at > ? GROUP BY target ORDER BY n DESC, MAX(created_at) DESC LIMIT 10").bind(now - 7 * dayMs),
  ]);
  const zero = (): Totals => ({ today: 0, week: 0, month: 0 });
  const totals = { views: zero(), visitors: zero(), check: zero(), report: zero(), verify: zero(), statement: zero(), badge: zero(), api: zero() };
  for (const r of sums?.results ?? []) {
    if (r.name && r.name in totals) totals[r.name as keyof typeof totals] = { today: r.t ?? 0, week: r.w ?? 0, month: r.m ?? 0 };
  }
  const byDay = new Map((daily?.results ?? []).map((r) => [r.day!, r.n ?? 0]));
  return {
    totals,
    visitorDays: Array.from({ length: days }, (_, i) => ({ day: first + i * dayMs, n: byDay.get(first + i * dayMs) ?? 0 })),
    pages: (pages?.results ?? []).map((r) => ({ key: r.key ?? "", n: r.n ?? 0 })),
    refs: (refs?.results ?? []).map((r) => ({ key: r.key ?? "", n: r.n ?? 0 })),
    api: (api?.results ?? []).map((r) => ({ key: r.key ?? "", n: r.n ?? 0 })),
    servers: (servers?.results ?? []).map((r) => ({ key: r.key ?? "", n: r.n ?? 0 })),
  };
}

/** for the daily cleanup: visitor codes are only needed for the day they were made */
export const statsCleanup = (env: Env, now = Date.now()) => env.DB.prepare("DELETE FROM stat_visitors WHERE day < ?").bind(now - 2 * dayMs);
