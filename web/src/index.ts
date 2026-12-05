import { Hono } from "hono";
import type { AppEnv, Env } from "./env";
import { isDev } from "./env";
import { cleanup, cleanupHourUtc } from "./lib/cleanup";
import { sendTrackerAlerts, sendWeeklySummaries } from "./lib/follow";
import { isAdmin, loadUser, loadWorkspace, pickedWorkspace } from "./lib/session";
import { monitor } from "./lib/monitor";
import { survey } from "./lib/survey";
import { countRequest } from "./lib/stats";
import { edgeCache } from "./lib/edgecache";
import { authRoutes } from "./routes/auth";
import { appRoutes } from "./routes/app";
import { adminRoutes } from "./routes/admin";
import { apiRoutes } from "./routes/api";
import { publicRoutes } from "./routes/public";
import { messagePage } from "./views/public";

const app = new Hono<AppEnv>();

const csp = [
  "default-src 'self'",
  "img-src 'self' data: https://avatars.githubusercontent.com https://lh3.googleusercontent.com",
  "style-src 'self'",
  "style-src-attr 'unsafe-inline'",
  "script-src 'self'",
  "font-src 'self'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'self'",
].join("; ");

//pages with the upgrade button load Paddle.js, which opens its checkout in a frame
const paddleCsp = csp
  .replace("script-src 'self'", "script-src 'self' https://cdn.paddle.com")
  //paddle.js adds its own style block for the overlay
  .replace("style-src 'self'", "style-src 'self' 'unsafe-inline' https://cdn.paddle.com https://sandbox-cdn.paddle.com")
  .replace("img-src 'self'", "img-src 'self' https://cdn.paddle.com")
  .replace("connect-src 'self'", "connect-src 'self' https://checkout-service.paddle.com https://sandbox-checkout-service.paddle.com")
  .replace("default-src 'self'", "default-src 'self'; frame-src https://buy.paddle.com https://sandbox-buy.paddle.com");

//www and other names of the same site go to the one address in APP_URL
app.use("*", async (c, next) => {
  const want = new URL(c.env.APP_URL);
  const url = new URL(c.req.url);
  if (url.hostname === `www.${want.hostname}`) return c.redirect(`${want.origin}${url.pathname}${url.search}`, 301);
  await next();
});

app.use("*", async (c, next) => {
  await next();
  c.header("Content-Security-Policy", c.get("paddle") ? paddleCsp : csp);
  c.header("X-Content-Type-Options", "nosniff");
  c.header("Referrer-Policy", "strict-origin-when-cross-origin");
  c.header("X-Frame-Options", "DENY");
  if (c.env.APP_URL.startsWith("https://")) c.header("Strict-Transport-Security", "max-age=31536000");
});

//forms are same origin only; the upload API uses a bearer key instead
app.use("*", async (c, next) => {
  if (c.req.method !== "GET" && c.req.method !== "HEAD" && !c.req.path.startsWith("/api/")) {
    const origin = c.req.header("Origin") ?? originOf(c.req.header("Referer"));
    if (origin !== new URL(c.env.APP_URL).origin) {
      return c.html(messagePage("Request refused", "This form must be sent from the QShift Labs site itself. Reload the page and try again."), 403);
    }
  }
  await next();
});

app.use("*", async (c, next) => {
  c.set("user", null);
  c.set("workspace", null);
  if (!c.req.path.startsWith("/api/") && !c.req.path.startsWith("/badge/")) {
    const user = await loadUser(c);
    c.set("user", user);
    if (user) c.set("workspace", await loadWorkspace(c.env, user.id, pickedWorkspace(c)));
  }
  await next();
});

//visitor and usage counts for the admin page; our own visits are left out
app.use("*", async (c, next) => {
  await next();
  const user = c.get("user");
  if (user && isAdmin(c.env, user.email)) return;
  const req = c.req.raw;
  const status = c.res.status;
  const type = c.res.headers.get("Content-Type") ?? "";
  try {
    c.executionCtx.waitUntil(countRequest(c.env, req, status, type).catch((e) => console.error("stats", e)));
  } catch {
    //no execution context in some tests
  }
});

app.use("*", edgeCache());

app.route("/", publicRoutes);
app.route("/", authRoutes);
app.route("/app", appRoutes);
app.route("/admin", adminRoutes);
app.route("/api", apiRoutes);

app.notFound((c) => c.html(messagePage("Page not found", "There is nothing at this address.", { href: "/", label: "Go to the home page" }), 404));

app.onError((err, c) => {
  console.error(err);
  const detail = isDev(c.env) ? ` (${err.message})` : "";
  return c.html(messagePage("Something went wrong", `The server could not finish this request${detail}. Try again in a minute.`), 500);
});

function originOf(url: string | undefined): string | undefined {
  if (!url) return undefined;
  try {
    return new URL(url).origin;
  } catch {
    return undefined;
  }
}

export default {
  fetch: app.fetch,
  //hourly cron (wrangler.jsonc triggers): monitor takes the servers that are due, survey the next top sites, cleanup once a day
  async scheduled(event: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    if (new Date(event.scheduledTime).getUTCHours() === cleanupHourUtc) {
      ctx.waitUntil(cleanup(env));
      //grade mails left over when the upload's own send failed to start
      ctx.waitUntil(sendTrackerAlerts(env));
    }
    ctx.waitUntil(monitor(env));
    ctx.waitUntil(survey(env));
    ctx.waitUntil(sendWeeklySummaries(env, event.scheduledTime));
  },
} satisfies ExportedHandler<Env>;
