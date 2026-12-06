import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import type { Env } from "../src/env";
import { apiKey, countRequest, eventOf, isBot, pageKey, statsSummary } from "../src/lib/stats";

const e = env as unknown as Env;
const base = "http://localhost:8787";
const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36";
const day = Date.UTC(2026, 0, 10, 12);

const get = (path: string, ua = browser, extra: Record<string, string> = {}) =>
  new Request(base + path, { headers: { "User-Agent": ua, "CF-Connecting-IP": "203.0.113.7", ...extra } });

describe("visitor counts", () => {
  it("groups pages and leaves private ones out", () => {
    expect(pageKey("/")).toBe("/");
    expect(pageKey("/check/0f8fad5b-d9cb-469f-a165-70867728950e")).toBe("/check/result");
    expect(pageKey("/v/acme/api")).toBe("/v/repo");
    expect(pageKey("/app/settings")).toBe("");
    expect(pageKey("/admin")).toBe("");
    expect(pageKey("/wp-login.php")).toBe("");
    expect(pageKey("/api")).toBe("/api");
    expect(pageKey("/faq")).toBe("/faq");
    expect(pageKey("/api/v1/coins")).toBe("");
  });

  it("knows bots and events", () => {
    expect(isBot("Googlebot/2.1")).toBe(true);
    expect(isBot("curl/8.0")).toBe(true);
    expect(isBot("")).toBe(true);
    expect(isBot(browser)).toBe(false);
    expect(eventOf("POST", "/check", new URLSearchParams(), 303)).toBe("check");
    expect(eventOf("GET", "/api/v1/coins/BTC", new URLSearchParams(), 200)).toBe("api");
    expect(eventOf("GET", "/coins/BTC/badge.svg", new URLSearchParams(), 200)).toBe("badge");
    expect(eventOf("POST", "/check", new URLSearchParams(), 200)).toBe("");
    expect(eventOf("GET", "/app/report", new URLSearchParams(), 200)).toBe("report");
    expect(eventOf("GET", "/verify", new URLSearchParams("code=QS-AAAA-BBBB"), 200)).toBe("verify");
    expect(eventOf("GET", "/verify", new URLSearchParams(), 200)).toBe("");
    expect(eventOf("GET", "/app/repos/x/statement.json", new URLSearchParams(), 200)).toBe("statement");
  });

  it("counts one visitor a day, views, sites people came from and checks", async () => {
    await countRequest(e, get("/", browser, { Referer: "https://news.example.org/item?id=1" }), 200, "text/html; charset=UTF-8", day);
    await countRequest(e, get("/pricing", browser, { Referer: "http://localhost:8787/" }), 200, "text/html; charset=UTF-8", day + 1000);
    await countRequest(e, get("/", "Googlebot/2.1"), 200, "text/html", day);
    await countRequest(e, new Request(base + "/check", { method: "POST", headers: { "User-Agent": browser } }), 303, "", day);
    await countRequest(e, get("/css/theme.css"), 200, "text/css", day);
    const s = await statsSummary(e, day + 5000);
    expect(s.totals.visitors.today).toBe(1);
    expect(s.totals.views.today).toBe(2);
    expect(s.totals.check.today).toBe(1);
    expect(s.refs).toEqual([{ key: "news.example.org", n: 1 }]);
    expect(s.pages.map((p) => p.key).sort()).toEqual(["/", "/pricing"]);
    expect(s.visitorDays.at(-1)).toEqual({ day: Date.UTC(2026, 0, 10), n: 1 });
    //next day the same person is a new visitor again
    await countRequest(e, get("/"), 200, "text/html", day + 86400000);
    const next = await statsSummary(e, day + 86400000);
    expect(next.totals.visitors.today).toBe(1);
    expect(next.totals.visitors.week).toBe(2);
  });

  it("shows the visitors page to admins only", async () => {
    const worker = (exports as unknown as { default: { fetch: (r: Request) => Promise<Response> } }).default;
    const send = (path: string, init: RequestInit = {}) => worker.fetch(new Request(base + path, { ...init, redirect: "manual" }));
    const r = await send("/admin/visitors");
    expect(r.status).toBe(302);
    const body = new URLSearchParams({ email: "admin@qshift.test" }).toString();
    const h = { "Content-Type": "application/x-www-form-urlencoded", Origin: base };
    const a = await send("/auth/email", { method: "POST", headers: h, body });
    const token = /token=([A-Za-z0-9_-]+)/.exec(await a.text())?.[1];
    const v = await send("/auth/email/verify", { method: "POST", headers: h, body: new URLSearchParams({ token: token! }).toString() });
    const cookie = (v.headers.get("Set-Cookie") ?? "").split(";")[0]!;
    const page = await send("/admin/visitors", { headers: { Cookie: cookie } });
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain("Visitors per day");
    expect(text).toContain("Server checks");
    expect(text).toContain("Came from");
  });
  it("counts API calls by address without ids", () => {
    expect(apiKey("/api/v1/projects/openssl/openssl")).toBe("/api/v1/projects/ID");
    expect(apiKey("/api/v1/projects")).toBe("/api/v1/projects");
    expect(apiKey("/api/v1/top-sites")).toBe("/api/v1/top-sites");
    expect(apiKey("/api/v2/x")).toBe("/api/other");
  });
});
