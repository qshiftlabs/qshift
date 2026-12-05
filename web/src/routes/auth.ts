import { Hono, type Context } from "hono";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";
import { html } from "hono/html";
import type { AppEnv } from "../env";
import { isDev } from "../env";
import { randomToken, sha256, visitorKey } from "../lib/crypto";
import { sendMail } from "../lib/mail";
import { acceptInvites, endSession, linkMinutes, pickWorkspace, startSession, upsertUser, type Profile } from "../lib/session";
import { brand, page, themeToggle } from "../views/layout";
import { checkMailPage, loginPage, messagePage } from "../views/public";

export const authRoutes = new Hono<AppEnv>();

export const linksPerHour = 5;
/** sign-in mails one visitor (IPv6 by /64) and the whole site may send in an hour */
export const linksPerIpPerHour = 20;
export const linksAllPerHour = 500;
const stateCookie = "qs_oauth_state";
//plain addresses only: no names, brackets, quotes or spaces that a mail service might read differently
export const emailRe = /^[a-z0-9.!#$%&*+\/=?^_{|}~-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,63}$/;

const providers = (env: AppEnv["Bindings"]) => ({
  github: !!(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET),
  google: !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET),
});

authRoutes.get("/login", (c) => {
  if (c.get("user")) return c.redirect("/app");
  const errors: Record<string, string> = {
    state: "The sign-in took too long or was opened in another tab. Please try again.",
    github: "GitHub did not confirm the sign-in. Please try again.",
    google: "Google did not confirm the sign-in. Please try again.",
    noemail: "Your account has no verified email address. Add one there, or sign in with an email link.",
  };
  const email = (c.req.query("email") ?? "").trim().toLowerCase();
  return c.html(loginPage({ ...providers(c.env), error: errors[c.req.query("error") ?? ""], email: emailRe.test(email) ? email : undefined }));
});

authRoutes.post("/logout", async (c) => {
  await endSession(c);
  return c.redirect("/");
});

// email link

authRoutes.post("/auth/email", async (c) => {
  const form = await c.req.parseBody();
  const email = String(form.email ?? "").trim().toLowerCase();
  if (!emailRe.test(email)) {
    return c.html(loginPage({ ...providers(c.env), error: "That email address does not look right. Please check it." }), 400);
  }
  const now = Date.now();
  const since = now - 3600000;
  //Cloudflare always sets the header; without it (local dev, tests) only the address and site limits apply
  const ip = c.req.header("CF-Connecting-IP");
  const ipHash = ip ? await sha256("mail:" + visitorKey(ip)) : "";
  const [byAddr, byIp, all] = await c.env.DB.batch<{ n: number }>([
    c.env.DB.prepare("SELECT COUNT(*) AS n FROM login_links WHERE email = ? AND created_at > ?").bind(email, since),
    c.env.DB.prepare("SELECT COUNT(*) AS n FROM login_links WHERE ip_hash = ? AND created_at > ?").bind(ipHash, since),
    c.env.DB.prepare("SELECT COUNT(*) AS n FROM login_links WHERE created_at > ?").bind(since),
  ]);
  const n = (r: D1Result<{ n: number }> | undefined) => r?.results[0]?.n ?? 0;
  if (n(byAddr) >= linksPerHour) {
    return c.html(loginPage({ ...providers(c.env), error: "Too many sign-in links for this address in the last hour. Use the newest one or wait a bit." }), 429);
  }
  if ((ipHash && n(byIp) >= linksPerIpPerHour) || n(all) >= linksAllPerHour) {
    return c.html(loginPage({ ...providers(c.env), error: "Too many sign-in links were asked for just now. Wait a bit, or sign in with GitHub or Google." }), 429);
  }
  const token = randomToken();
  await c.env.DB.prepare("INSERT INTO login_links (token_hash, email, created_at, expires_at, ip_hash) VALUES (?, ?, ?, ?, ?)")
    .bind(await sha256(token), email, now, now + linkMinutes * 60000, ipHash)
    .run();
  const link = `${c.env.APP_URL}/auth/email/verify?token=${encodeURIComponent(token)}`;
  await sendMail(c.env, {
    to: email,
    kind: "login",
    subject: "Your QShift Labs sign-in link",
    button: { label: "Sign in", url: link },
    text: `Open this link to sign in to QShift Labs:\n\n${link}\n\nIt works once and for ${linkMinutes} minutes. If you did not ask for it, ignore this mail.`,
  });
  return c.html(checkMailPage(email, isDev(c.env) ? link : undefined));
});

//GET only shows a button, so mail scanners that open links do not use them up
authRoutes.get("/auth/email/verify", (c) => {
  const token = c.req.query("token") ?? "";
  return c.html(
    page(
      "Sign in - QShift Labs",
      html`<main class="auth"><div class="auth-top">${brand()}${themeToggle()}</div>
<section class="panel auth-card"><h1>Sign in</h1><p class="muted">Press the button to finish signing in.</p>
<form method="post" action="/auth/email/verify"><input type="hidden" name="token" value="${token}"><button class="btn pri wide" type="submit" autofocus>Sign in to QShift Labs</button></form></section></main>`,
      { bodyClass: "site", meta: { noindex: true } },
    ),
  );
});

authRoutes.post("/auth/email/verify", async (c) => {
  const form = await c.req.parseBody();
  const hash = await sha256(String(form.token ?? ""));
  const now = Date.now();
  const used = await c.env.DB.prepare("UPDATE login_links SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? RETURNING email")
    .bind(now, hash, now)
    .first<{ email: string }>();
  if (!used) {
    return c.html(messagePage("Link expired", `This sign-in link was already used or is older than ${linkMinutes} minutes. Ask for a new one.`, { href: "/login", label: "Get a new link" }), 400);
  }
  return finish(c, { provider: "email", providerUserId: used.email, email: used.email, name: "", avatarUrl: "" });
});

// OAuth

function beginOAuth(c: Context<AppEnv>, provider: string, authorizeUrl: string): Response {
  const state = randomToken(16);
  setCookie(c, stateCookie, `${provider}.${state}`, {
    path: "/auth",
    httpOnly: true,
    secure: c.env.APP_URL.startsWith("https://"),
    sameSite: "Lax",
    maxAge: 600,
  });
  return c.redirect(`${authorizeUrl}&state=${state}`);
}

function checkState(c: Context<AppEnv>, provider: string): boolean {
  const saved = getCookie(c, stateCookie) ?? "";
  deleteCookie(c, stateCookie, { path: "/auth" });
  const state = c.req.query("state") ?? "";
  return state !== "" && saved === `${provider}.${state}`;
}

//an invite for the address turns into a membership here, and that workspace opens first
async function finish(c: Context<AppEnv>, p: Profile): Promise<Response> {
  const userId = await upsertUser(c.env, p);
  const joined = await acceptInvites(c.env, userId, p.email);
  await startSession(c, userId);
  if (joined) pickWorkspace(c, joined);
  return c.redirect("/app");
}

authRoutes.get("/auth/github", (c) => {
  if (!providers(c.env).github) return c.redirect("/login");
  const redirect = encodeURIComponent(`${c.env.APP_URL}/auth/github/callback`);
  return beginOAuth(c, "github", `https://github.com/login/oauth/authorize?client_id=${c.env.GITHUB_CLIENT_ID}&redirect_uri=${redirect}&scope=read:user%20user:email&allow_signup=true`);
});

authRoutes.get("/auth/github/callback", async (c) => {
  if (!checkState(c, "github")) return c.redirect("/login?error=state");
  const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify({
      client_id: c.env.GITHUB_CLIENT_ID,
      client_secret: c.env.GITHUB_CLIENT_SECRET,
      code: c.req.query("code") ?? "",
      redirect_uri: `${c.env.APP_URL}/auth/github/callback`,
    }),
  });
  const tok = (await tokenRes.json().catch(() => ({}))) as { access_token?: string };
  if (!tok.access_token) return c.redirect("/login?error=github");
  const gh = { Authorization: `Bearer ${tok.access_token}`, Accept: "application/vnd.github+json", "User-Agent": "qshift-web" };
  const [userRes, emailsRes] = await Promise.all([fetch("https://api.github.com/user", { headers: gh }), fetch("https://api.github.com/user/emails", { headers: gh })]);
  if (!userRes.ok) return c.redirect("/login?error=github");
  const u = (await userRes.json()) as { id: number; login: string; name?: string; avatar_url?: string };
  const emails = emailsRes.ok ? ((await emailsRes.json()) as { email: string; primary: boolean; verified: boolean }[]) : [];
  const email = emails.find((e) => e.primary && e.verified)?.email ?? emails.find((e) => e.verified)?.email;
  if (!email) return c.redirect("/login?error=noemail");
  return finish(c, { provider: "github", providerUserId: String(u.id), email, name: u.name || u.login, avatarUrl: u.avatar_url ?? "" });
});

authRoutes.get("/auth/google", (c) => {
  if (!providers(c.env).google) return c.redirect("/login");
  const redirect = encodeURIComponent(`${c.env.APP_URL}/auth/google/callback`);
  return beginOAuth(
    c,
    "google",
    `https://accounts.google.com/o/oauth2/v2/auth?client_id=${c.env.GOOGLE_CLIENT_ID}&redirect_uri=${redirect}&response_type=code&scope=openid%20email%20profile&prompt=select_account`,
  );
});

authRoutes.get("/auth/google/callback", async (c) => {
  if (!checkState(c, "google")) return c.redirect("/login?error=state");
  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: c.env.GOOGLE_CLIENT_ID ?? "",
      client_secret: c.env.GOOGLE_CLIENT_SECRET ?? "",
      code: c.req.query("code") ?? "",
      grant_type: "authorization_code",
      redirect_uri: `${c.env.APP_URL}/auth/google/callback`,
    }),
  });
  const tok = (await tokenRes.json().catch(() => ({}))) as { access_token?: string };
  if (!tok.access_token) return c.redirect("/login?error=google");
  const infoRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", { headers: { Authorization: `Bearer ${tok.access_token}` } });
  if (!infoRes.ok) return c.redirect("/login?error=google");
  const u = (await infoRes.json()) as { sub: string; email?: string; email_verified?: boolean; name?: string; picture?: string };
  if (!u.email || !u.email_verified) return c.redirect("/login?error=noemail");
  return finish(c, { provider: "google", providerUserId: u.sub, email: u.email, name: u.name ?? "", avatarUrl: u.picture ?? "" });
});
