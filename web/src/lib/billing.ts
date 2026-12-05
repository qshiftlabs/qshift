// Team plan through Paddle Billing: checkout settings, webhook events and the customer portal.
import type { Env, Workspace } from "../env";
import { customersOnly } from "./admin";
import { audit } from "./session";

/** US dollars a month per workspace */
export const teamPrice = 49;
/** people in a Team workspace, owner included; open invites count too */
export const maxMembers = 10;
/** servers a Team workspace can have checked every day */
export const maxServers = 10;
/** a signed webhook older or newer than this is refused */
export const webhookToleranceMs = 5 * 60000;

/** statuses that keep Team on; past_due is the grace time while Paddle retries the payment */
export const teamStatuses = ["active", "trialing", "past_due"];
export const subscriptionEvents = ["subscription.created", "subscription.activated", "subscription.updated", "subscription.canceled", "subscription.past_due"];

export const isTeam = (ws: Pick<Workspace, "plan">) => ws.plan === "team";

export interface Checkout {
  sandbox: boolean;
  token: string;
  priceId: string;
}

/** what the upgrade button needs; null hides it everywhere */
export function checkoutConfig(env: Env): Checkout | null {
  if (!env.PADDLE_PRICE_ID || !env.PADDLE_CLIENT_TOKEN) return null;
  return { sandbox: env.PADDLE_ENV !== "live", token: env.PADDLE_CLIENT_TOKEN, priceId: env.PADDLE_PRICE_ID };
}

export const paddleApi = (env: Env) => (env.PADDLE_ENV === "live" ? "https://api.paddle.com" : "https://sandbox-api.paddle.com");

const hexBytes = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));

/** Paddle-Signature: ts=UNIX;h1=HEX, where h1 is HMAC-SHA256 of "ts:body"; there can be several h1 while a secret is rotated */
export async function verifySignature(secret: string, header: string, body: string, now = Date.now()): Promise<boolean> {
  let ts = 0;
  const sigs: string[] = [];
  for (const part of header.split(";")) {
    const [k, v] = part.split("=", 2).map((x) => x.trim());
    if (k === "ts" && /^\d{1,12}$/.test(v ?? "")) ts = Number(v);
    if (k === "h1" && /^[0-9a-f]{64}$/i.test(v ?? "")) sigs.push(v!.toLowerCase());
  }
  if (!ts || !sigs.length || Math.abs(now - ts * 1000) > webhookToleranceMs) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const data = new TextEncoder().encode(`${ts}:${body}`);
  //subtle.verify compares in constant time
  for (const s of sigs) if (await crypto.subtle.verify("HMAC", key, hexBytes(s), data)) return true;
  return false;
}

export interface PaddleEvent {
  event_id?: string;
  event_type?: string;
  occurred_at?: string;
  data?: {
    id?: string;
    status?: string;
    customer_id?: string;
    next_billed_at?: string | null;
    scheduled_change?: { action?: string; effective_at?: string } | null;
    custom_data?: { workspace_id?: unknown } | null;
  };
}

const time = (s: string | null | undefined) => (s ? Date.parse(s) || null : null);

/** applies one subscription event; the same event id twice, or an event older than the last one applied, changes nothing */
export async function handleEvent(env: Env, ev: PaddleEvent, now = Date.now()): Promise<"done" | "seen" | "ignored"> {
  const type = ev.event_type ?? "";
  const id = ev.event_id ?? "";
  if (!id || !subscriptionEvents.includes(type)) return "ignored";
  if (await env.DB.prepare("SELECT 1 FROM paddle_events WHERE event_id = ?").bind(id).first()) return "seen";
  const d = ev.data ?? {};
  const subId = d.id ?? "";
  const status = d.status ?? "";
  if (!subId || !status) return "ignored";
  const team = teamStatuses.includes(status);
  const wanted = typeof d.custom_data?.workspace_id === "string" ? d.custom_data.workspace_id : "";
  let ws = await env.DB.prepare("SELECT id, plan, paddle_subscription_id, sub_status FROM workspaces WHERE paddle_subscription_id = ?")
    .bind(subId)
    .first<{ id: string; plan: string; paddle_subscription_id: string | null; sub_status: string }>();
  if (!ws && wanted) {
    ws = await env.DB.prepare("SELECT id, plan, paddle_subscription_id, sub_status FROM workspaces WHERE id = ?").bind(wanted).first();
    //a late event of an old subscription must not end a newer one that still runs
    if (ws?.paddle_subscription_id && ws.paddle_subscription_id !== subId && teamStatuses.includes(ws.sub_status) && !team) ws = null;
  }
  if (ws) {
    const occurred = time(ev.occurred_at) ?? now;
    const cancelAt = d.scheduled_change?.action === "cancel" ? time(d.scheduled_change.effective_at) : null;
    const r = await env.DB.prepare(
      `UPDATE workspaces SET plan = ?, paddle_customer_id = COALESCE(?, paddle_customer_id), paddle_subscription_id = ?, sub_status = ?,
       next_billed_at = ?, cancel_at = ?, sub_updated_at = ? WHERE id = ? AND sub_updated_at <= ?`,
    )
      .bind(team ? "team" : "free", d.customer_id ?? null, subId, status, time(d.next_billed_at), cancelAt, occurred, ws.id, occurred)
      .run();
    if (r.meta.changes && ws.plan !== (team ? "team" : "free")) await audit(env, null, "billing", ws.id, `${team ? "Team" : "Free"}, ${status}`);
  } else {
    console.error("paddle event for unknown workspace", id, subId);
  }
  await env.DB.prepare("INSERT OR IGNORE INTO paddle_events (event_id, type, received_at) VALUES (?, ?, ?)").bind(id, type, now).run();
  return "done";
}

/** a short-lived link to Paddle's customer portal, null when Paddle cannot give one */
export async function portalUrl(env: Env, customerId: string, subscriptionId: string | null): Promise<string | null> {
  if (!env.PADDLE_API_KEY) return null;
  const r = await fetch(`${paddleApi(env)}/customers/${encodeURIComponent(customerId)}/portal-sessions`, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.PADDLE_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify(subscriptionId ? { subscription_ids: [subscriptionId] } : {}),
  });
  if (!r.ok) {
    console.error("paddle portal session", r.status);
    return null;
  }
  const j = (await r.json().catch(() => ({}))) as { data?: { urls?: { general?: { overview?: string } } } };
  const url = j.data?.urls?.general?.overview ?? "";
  return url.startsWith("https://") ? url : null;
}

export interface Subscription {
  sub_status: string;
  next_billed_at: number | null;
  cancel_at: number | null;
  paddle_customer_id: string | null;
  paddle_subscription_id: string | null;
}

export async function subscriptionOf(env: Env, wsId: string): Promise<Subscription | null> {
  return env.DB.prepare("SELECT sub_status, next_billed_at, cancel_at, paddle_customer_id, paddle_subscription_id FROM workspaces WHERE id = ?").bind(wsId).first<Subscription>();
}

/** customer workspaces that pay for Team now (trials and the team's own not counted) */
export async function payingTeams(env: Env): Promise<number> {
  const only = customersOnly(env);
  const r = await env.DB.prepare(`SELECT COUNT(*) AS n FROM workspaces w WHERE w.plan = 'team' AND w.sub_status IN ('active', 'past_due') AND ${only.sql}`)
    .bind(...only.binds)
    .first<{ n: number }>();
  return r?.n ?? 0;
}

export const planLabel = (plan: string, status: string) => `${plan === "team" ? "Team" : "Free"}${status && !(plan === "free" && status === "canceled") ? `, ${status.replace("_", " ")}` : ""}`;
