// Short edge cache for the public pages that change once a week (tracker, top sites), so a traffic spike reads D1 a few times a minute, not per visit.
import type { Context, Next } from "hono";
import type { AppEnv } from "../env";
import { isDev } from "../env";

export const edgeCacheSeconds = 300;

const cachedPaths = [
  /^\/open-source(\.json)?$/,
  /^\/open-source\/card\.png$/,
  /^\/open-source\/(?!follow(\/|$))[A-Za-z0-9._-]+(\/card\.png)?$/,
  /^\/open-source\/(?!follow\/)[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+(\/card\.png|\/badge\.svg)?$/,
  /^\/api\/v1\/projects(\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)?$/,
  /^\/api\/v1\/coins(\/[A-Za-z0-9._-]+)?$/,
  /^\/coins\/[A-Za-z0-9._-]+\/badge\.svg$/,
  /^\/$/,
  /^\/(api|faq|deadlines|tools\/handshake-size)$/,
  /^\/top-sites(\.json)?$/,
  /^\/api\/v1\/(deadlines|top-sites)$/,
];

export const cacheable = (path: string) => cachedPaths.some((re) => re.test(path));

/** serves a stored copy when there is one, else stores the answer for edgeCacheSeconds; only plain GETs without a login */
export function edgeCache(cache: () => Cache | null = () => (typeof caches === "undefined" ? null : caches.default)) {
  return async (c: Context<AppEnv>, next: Next) => {
    const store = c.req.method === "GET" && !isDev(c.env) && !c.req.header("Cookie")?.includes("session") && cacheable(c.req.path) ? cache() : null;
    if (!store) return next();
    const key = new Request(new URL(c.req.url).toString(), { method: "GET" });
    const hit = await store.match(key);
    if (hit) {
      c.res = new Response(hit.body, hit);
      c.header("X-Edge-Cache", "hit");
      return;
    }
    await next();
    if (c.res.status !== 200 || c.res.headers.has("Set-Cookie")) return;
    const copy = new Response(c.res.clone().body, c.res);
    copy.headers.set("Cache-Control", `public, max-age=${edgeCacheSeconds}`);
    const put = store.put(key, copy).catch((e) => console.error("edge cache", e));
    try {
      c.executionCtx.waitUntil(put);
    } catch {
      await put;
    }
  };
}
