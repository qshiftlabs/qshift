import type { Context } from "hono";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";
import type { AppEnv, Env, User, Workspace } from "../env";
import { dayMs } from "./admin";
import { newId, randomToken, sha256 } from "./crypto";

export const sessionDays = 30;
/** how long an email sign-in link works */
export const linkMinutes = 15;

function cookieName(env: Env): string {
  return env.APP_URL.startsWith("https://") ? "__Host-qs_session" : "qs_session";
}

export async function startSession(c: Context<AppEnv>, userId: string): Promise<void> {
  const token = randomToken();
  const now = Date.now();
  await c.env.DB.prepare("INSERT INTO sessions (id_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)")
    .bind(await sha256(token), userId, now, now + sessionDays * dayMs)
    .run();
  await c.env.DB.prepare("UPDATE users SET last_login_at = ? WHERE id = ?").bind(now, userId).run();
  setCookie(c, cookieName(c.env), token, {
    path: "/",
    httpOnly: true,
    secure: c.env.APP_URL.startsWith("https://"),
    sameSite: "Lax",
    maxAge: sessionDays * 86400,
  });
}

export async function endSession(c: Context<AppEnv>): Promise<void> {
  const token = getCookie(c, cookieName(c.env));
  if (token) {
    await c.env.DB.prepare("DELETE FROM sessions WHERE id_hash = ?").bind(await sha256(token)).run();
  }
  deleteCookie(c, cookieName(c.env), { path: "/", secure: c.env.APP_URL.startsWith("https://") });
}

export async function loadUser(c: Context<AppEnv>): Promise<User | null> {
  const token = getCookie(c, cookieName(c.env));
  if (!token) return null;
  const user = await c.env.DB.prepare(
    `SELECT u.id, u.email, u.name, u.avatar_url FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.id_hash = ? AND s.expires_at > ?`,
  )
    .bind(await sha256(token), Date.now())
    .first<Omit<User, "is_admin">>();
  //admin comes from ADMIN_EMAILS on every request, so taking an address out of it takes effect at once
  return user ? { ...user, is_admin: isAdmin(c.env, user.email) ? 1 : 0 } : null;
}

export function isAdmin(env: Env, email: string): boolean {
  return adminEmails(env).includes(email.trim().toLowerCase());
}

/** the workspace the user picked last (cookie), else the first one they joined */
export async function loadWorkspace(env: Env, userId: string, preferred = ""): Promise<Workspace | null> {
  return env.DB.prepare(
    `SELECT w.id, w.slug, w.name, w.plan, w.disabled, w.store_snippets, m.role, (SELECT COUNT(*) FROM members WHERE user_id = m.user_id) AS count
     FROM members m JOIN workspaces w ON w.id = m.workspace_id
     WHERE m.user_id = ? ORDER BY m.workspace_id = ? DESC, m.created_at LIMIT 1`,
  )
    .bind(userId, preferred)
    .first<Workspace>();
}

const wsCookie = "qs_ws";

export function pickedWorkspace(c: Context<AppEnv>): string {
  return getCookie(c, wsCookie) ?? "";
}

/** only a choice: membership is checked again on every request */
export function pickWorkspace(c: Context<AppEnv>, id: string): void {
  setCookie(c, wsCookie, id, { path: "/", httpOnly: true, secure: c.env.APP_URL.startsWith("https://"), sameSite: "Lax", maxAge: 365 * 86400 });
}

/** how long an invite works */
export const inviteDays = 14;

/** makes open invites for the address into memberships; returns the workspace joined last */
export async function acceptInvites(env: Env, userId: string, email: string, now = Date.now()): Promise<string | null> {
  const list = await env.DB.prepare("SELECT id, workspace_id FROM invites WHERE email = ? AND expires_at > ? ORDER BY created_at")
    .bind(email.trim().toLowerCase(), now)
    .all<{ id: string; workspace_id: string }>();
  let joined: string | null = null;
  for (const inv of list.results) {
    await env.DB.batch([
      env.DB.prepare("INSERT OR IGNORE INTO members (workspace_id, user_id, role, created_at) VALUES (?, ?, 'member', ?)").bind(inv.workspace_id, userId, now),
      env.DB.prepare("DELETE FROM invites WHERE id = ?").bind(inv.id),
    ]);
    await audit(env, userId, "member.join", inv.workspace_id);
    joined = inv.workspace_id;
  }
  return joined;
}

/** a new workspace with the user as owner */
export async function createWorkspace(env: Env, userId: string, name: string, now = Date.now()): Promise<string> {
  const wsId = newId();
  await env.DB.batch(workspaceInserts(env, wsId, await uniqueSlug(env, name), name, userId, now));
  return wsId;
}

function workspaceInserts(env: Env, wsId: string, slug: string, name: string, userId: string, now: number): D1PreparedStatement[] {
  return [
    env.DB.prepare("INSERT INTO workspaces (id, slug, name, created_at) VALUES (?, ?, ?, ?)").bind(wsId, slug, name, now),
    env.DB.prepare("INSERT INTO members (workspace_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)").bind(wsId, userId, now),
  ];
}

export interface Profile {
  provider: "github" | "google" | "email";
  providerUserId: string;
  email: string;
  name: string;
  avatarUrl: string;
}

/** finds the user by identity, then by email, else creates user plus personal workspace (none when an invite waits for the address) */
export async function upsertUser(env: Env, p: Profile): Promise<string> {
  const email = p.email.trim().toLowerCase();
  p = { ...p, name: p.name.replace(/\s+/g, " ").trim().slice(0, 100) };
  const now = Date.now();
  //only a record for the admin list; access is checked against ADMIN_EMAILS each time
  const admin = isAdmin(env, email) ? 1 : 0;

  const byIdentity = await env.DB.prepare("SELECT user_id FROM identities WHERE provider = ? AND provider_user_id = ?")
    .bind(p.provider, p.providerUserId)
    .first<{ user_id: string }>();
  let userId = byIdentity?.user_id;
  if (!userId) {
    userId = (await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first<{ id: string }>())?.id;
  }
  if (userId) {
    await env.DB.batch([
      env.DB.prepare(
        `UPDATE users SET name = CASE WHEN name = '' THEN ? ELSE name END,
         avatar_url = CASE WHEN ? <> '' THEN ? ELSE avatar_url END, is_admin = ? WHERE id = ?`,
      ).bind(p.name, p.avatarUrl, p.avatarUrl, admin, userId),
      env.DB.prepare("INSERT OR IGNORE INTO identities (provider, provider_user_id, user_id, created_at) VALUES (?, ?, ?, ?)").bind(
        p.provider,
        p.providerUserId,
        userId,
        now,
      ),
    ]);
    return userId;
  }

  userId = newId();
  const wsName = p.name || email.split("@")[0] || "My workspace";
  const invited = await env.DB.prepare("SELECT 1 FROM invites WHERE email = ? AND expires_at > ?").bind(email, now).first();
  await env.DB.batch([
    env.DB.prepare("INSERT INTO users (id, email, name, avatar_url, is_admin, created_at) VALUES (?, ?, ?, ?, ?, ?)").bind(
      userId,
      email,
      p.name,
      p.avatarUrl,
      admin,
      now,
    ),
    env.DB.prepare("INSERT INTO identities (provider, provider_user_id, user_id, created_at) VALUES (?, ?, ?, ?)").bind(
      p.provider,
      p.providerUserId,
      userId,
      now,
    ),
    ...(invited ? [] : workspaceInserts(env, newId(), await uniqueSlug(env, wsName), wsName, userId, now)),
  ]);
  await audit(env, userId, "signup", email, p.provider);
  return userId;
}

export function adminEmails(env: Env): string[] {
  return env.ADMIN_EMAILS.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
}

export function slugify(s: string): string {
  const slug = s
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return slug || "workspace";
}

//always a random tail, so nobody gets a bare company name in public URLs by signing up first
async function uniqueSlug(env: Env, name: string): Promise<string> {
  const base = slugify(name).slice(0, 34);
  for (;;) {
    const tail = Array.from(crypto.getRandomValues(new Uint8Array(5)), (x) => "abcdefghjkmnpqrstuvwxyz23456789"[x % 31]).join("");
    const s = `${base}-${tail}`;
    if (!(await env.DB.prepare("SELECT 1 FROM workspaces WHERE slug = ?").bind(s).first())) return s;
  }
}

export async function audit(env: Env, actor: string | null, action: string, target = "", detail = ""): Promise<void> {
  await env.DB.prepare("INSERT INTO audit_log (id, at, actor_user_id, action, target, detail) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(newId(), Date.now(), actor, action, target, detail)
    .run();
}
