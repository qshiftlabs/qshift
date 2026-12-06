import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import type { AppEnv } from "../src/env";
import { cacheable, edgeCache } from "../src/lib/edgecache";

class FakeCache {
  store = new Map<string, Response>();
  async match(r: Request) {
    const hit = this.store.get(r.url);
    return hit ? hit.clone() : undefined;
  }
  async put(r: Request, res: Response) {
    this.store.set(r.url, res);
  }
}

describe("edge cache", () => {
  it("covers the weekly public pages and nothing personal", () => {
    for (const p of ["/", "/api/v1/deadlines", "/api/v1/top-sites", "/open-source", "/open-source.json", "/open-source/findings", "/open-source/databases", "/open-source/card.png", "/open-source/databases/card.png", "/open-source/curl/curl", "/open-source/curl/curl/card.png", "/open-source/curl/curl/badge.svg", "/api/v1/projects", "/api/v1/projects/curl/curl", "/api", "/faq", "/deadlines", "/tools/handshake-size", "/api/v1/coins", "/api/v1/coins/BTC", "/coins/BTC/badge.svg", "/top-sites", "/top-sites.json"]) {
      expect(cacheable(p), p).toBe(true);
    }
    for (const p of ["/check", "/app", "/open-source/follow/abc", "/open-source/follow/abc/stop", "/open-source/follow/abc/weekly", "/open-source/curl/curl/follow", "/api/v1/tracker"]) {
      expect(cacheable(p), p).toBe(false);
    }
  });

  it("answers from the cache after the first visit, but not for signed-in visitors or failed pages", async () => {
    const cache = new FakeCache();
    let runs = 0;
    const app = new Hono<AppEnv>();
    app.use("*", edgeCache(() => cache as unknown as Cache));
    app.get("/open-source", (c) => c.html(`<p>run ${++runs}</p>`));
    app.get("/top-sites", (c) => c.html("down", 500));
    const env = { APP_URL: "https://qshiftlabs.com", ENVIRONMENT: "production" };
    const get = (path: string, headers: Record<string, string> = {}) => app.request(`https://qshiftlabs.com${path}`, { headers }, env);

    expect(await (await get("/open-source")).text()).toBe("<p>run 1</p>");
    const hit = await get("/open-source");
    expect(await hit.text()).toBe("<p>run 1</p>");
    expect(hit.headers.get("X-Edge-Cache")).toBe("hit");
    expect(hit.headers.get("Cache-Control")).toBe("public, max-age=300");
    expect(await (await get("/open-source", { Cookie: "__Host-qs_session=x" })).text()).toBe("<p>run 2</p>");
    await get("/top-sites");
    expect(cache.store.has("https://qshiftlabs.com/top-sites")).toBe(false);

    const dev = await app.request("http://localhost:8787/open-source", {}, { APP_URL: "http://localhost:8787", ENVIRONMENT: "dev" });
    expect(await dev.text()).toBe("<p>run 3</p>");
  });
});
