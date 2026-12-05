import { exports } from "cloudflare:workers";
import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { checkoutConfig, handleEvent, verifySignature } from "../src/lib/billing";
import { monitor, sendAlerts } from "../src/lib/monitor";

const base = "http://localhost:8787";
const e = env as unknown as { DB: D1Database; PADDLE_PRICE_ID?: string; PADDLE_CLIENT_TOKEN?: string; PADDLE_WEBHOOK_SECRET?: string; PADDLE_API_KEY?: string };
const secret = "pdl_ntfset_test_secret";

async function req(path: string, init: RequestInit & { cookie?: string } = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.cookie) headers.set("Cookie", init.cookie);
  if (init.method && init.method !== "GET" && !headers.has("Origin") && !path.startsWith("/api/")) headers.set("Origin", base);
  return (exports as unknown as { default: { fetch: (r: Request) => Promise<Response> } }).default.fetch(new Request(base + path, { ...init, headers, redirect: "manual" }));
}

const form = (o: Record<string, string>) => ({
  method: "POST",
  headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(o).toString(),
});

async function login(email: string): Promise<string> {
  const r = await req("/auth/email", form({ email }));
  expect(r.status).toBe(200);
  const token = /token=([A-Za-z0-9_-]+)/.exec(await r.text())![1]!;
  const v = await req("/auth/email/verify", form({ token }));
  expect(v.status).toBe(302);
  return (v.headers.get("Set-Cookie") ?? "").split(";")[0]!;
}

const wsOf = (email: string) =>
  e.DB.prepare("SELECT w.id, w.slug, w.plan FROM workspaces w JOIN members m ON m.workspace_id = w.id JOIN users u ON u.id = m.user_id WHERE u.email = ? AND m.role = 'owner'")
    .bind(email)
    .first<{ id: string; slug: string; plan: string }>();

async function teamOwner(email: string): Promise<{ cookie: string; ws: string }> {
  const cookie = await login(email);
  const ws = (await wsOf(email))!.id;
  await e.DB.prepare("UPDATE workspaces SET plan = 'team' WHERE id = ?").bind(ws).run();
  return { cookie, ws };
}

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

async function sign(body: string, ts = Math.floor(Date.now() / 1000), key = secret): Promise<string> {
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(`${ts}:${body}`)));
  return `ts=${ts};h1=${Array.from(mac, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

function event(type: string, data: Record<string, unknown>, id = crypto.randomUUID(), occurred = new Date().toISOString()) {
  return { event_id: `evt_${id}`, event_type: type, occurred_at: occurred, notification_id: "ntf_1", data };
}

const webhook = async (body: string, sig?: string) =>
  req("/api/paddle/webhook", { method: "POST", headers: { "Content-Type": "application/json", "Paddle-Signature": sig ?? (await sign(body)) }, body });

/** Paddle settings for one test, taken out again afterwards */
function withPaddle(o: Partial<typeof e>) {
  const old = { ...e };
  Object.assign(e, o);
  return () => {
    for (const k of ["PADDLE_PRICE_ID", "PADDLE_CLIENT_TOKEN", "PADDLE_WEBHOOK_SECRET", "PADDLE_API_KEY"] as const) {
      if (old[k] === undefined) delete e[k];
      else e[k] = old[k];
    }
  };
}

let undo: (() => void) | null = null;
afterEach(() => {
  vi.restoreAllMocks();
  undo?.();
  undo = null;
});

describe("Team plan pages", () => {
  it("says write to us for Team while Paddle is not set up, and promises only what is built", async () => {
    const r = await req("/pricing");
    const text = await r.text();
    expect(text).toContain("<h2>Team</h2>");
    expect(text).toContain("$49");
    expect(text).toContain('Team: write to <a href="mailto:hello@qshiftlabs.com">');
    expect(text).toContain("Verified report");
    expect(text).not.toContain("Upgrade to Team");
    expect(text).not.toMatch(/coming soon|certified|certification|quantum safe|NSA approved|NIST compliant/i);
    expect(r.headers.get("Content-Security-Policy")).not.toContain("paddle");
  });

  it("shows the upgrade button and lets Paddle in only when price and client token are set", async () => {
    expect(checkoutConfig({ PADDLE_PRICE_ID: "pri_1" } as never)).toBeNull();
    expect(checkoutConfig({ PADDLE_PRICE_ID: "pri_1", PADDLE_CLIENT_TOKEN: "test_tok" } as never)).toEqual({ sandbox: true, token: "test_tok", priceId: "pri_1" });
    expect(checkoutConfig({ PADDLE_PRICE_ID: "pri_1", PADDLE_CLIENT_TOKEN: "live_tok", PADDLE_ENV: "live" } as never)?.sandbox).toBe(false);

    const cookie = await login("upgrade-me@example.com");
    const free = await req("/app/settings", { cookie });
    const freeText = await free.text();
    expect(freeText).toContain("Team adds");
    expect(freeText).toContain("To get Team, write to");
    expect(freeText).not.toContain("data-paddle-checkout");

    undo = withPaddle({ PADDLE_PRICE_ID: "pri_test", PADDLE_CLIENT_TOKEN: "test_token" });
    const r = await req("/app/settings", { cookie });
    const text = await r.text();
    expect(text).toContain("data-paddle-checkout");
    expect(text).toContain('data-price="pri_test"');
    expect(text).toContain('data-email="upgrade-me@example.com"');
    expect(text).toContain('data-env="sandbox"');
    expect(text).toContain('src="https://cdn.paddle.com/paddle/v2/paddle.js"');
    const csp = r.headers.get("Content-Security-Policy")!;
    expect(csp).toContain("script-src 'self' https://cdn.paddle.com");
    expect(csp).toContain("frame-src https://buy.paddle.com https://sandbox-buy.paddle.com");
    expect((await req("/", {})).headers.get("Content-Security-Policy")).not.toContain("paddle");
    expect(await (await req("/pricing")).text()).toContain('href="/app/settings#plan">Upgrade to Team');
  });

  it("explains the paid plan in the terms and Paddle in the privacy page", async () => {
    const terms = await (await req("/terms")).text();
    expect(terms).toContain("merchant of record");
    expect(terms).toContain("Manage billing");
    expect(terms).toContain("refund policy");
    expect(await (await req("/privacy")).text()).toContain("Paddle");
  });

  it("keeps People and Servers closed on Free", async () => {
    const cookie = await login("free-gate@example.com");
    const servers = await (await req("/app/servers", { cookie })).text();
    expect(servers).toContain("Daily server monitoring comes with Team");
    expect(servers).not.toContain('action="/app/servers"');
    const spy = vi.spyOn(globalThis, "fetch");
    expect((await req("/app/servers", { ...form({ target: "example.org", profile: "cnsa2" }), cookie })).status).toBe(403);
    expect((await req("/app/invites", { ...form({ email: "x@example.com" }), cookie })).status).toBe(403);
    expect(spy).not.toHaveBeenCalled();
    expect(await (await req("/app/settings", { cookie })).text()).toContain("Invite colleagues with Team");
  });

  it("prefills the address on the sign-in page from an invite link", async () => {
    expect(await (await req("/login?email=Invited%40Example.com")).text()).toContain('value="invited@example.com"');
    expect(await (await req("/login?email=%22%3E%3Cscript%3E")).text()).not.toContain("<script>");
  });
});

describe("people", () => {
  it("invites by mail, joins on sign-in without a workspace of their own, and gives members read access only", async () => {
    const { cookie: owner, ws } = await teamOwner("team-owner@example.com");
    expect((await req("/app/invites", { ...form({ email: "Colleague@Example.com" }), cookie: owner })).status).toBe(302);
    const mail = await e.DB.prepare("SELECT subject, body FROM mail_log WHERE to_addr = 'colleague@example.com' AND kind = 'invite'").first<{ subject: string; body: string }>();
    expect(mail?.subject).toContain("invited you to");
    expect(mail?.body).toContain("/login?email=colleague%40example.com");
    expect(await (await req("/app/settings", { cookie: owner })).text()).toContain("not joined yet");

    const member = await login("colleague@example.com");
    const own = await e.DB.prepare("SELECT COUNT(*) AS n FROM members m JOIN users u ON u.id = m.user_id WHERE u.email = 'colleague@example.com'").first<{ n: number }>();
    expect(own?.n).toBe(1);
    const row = await e.DB.prepare("SELECT m.role, m.workspace_id FROM members m JOIN users u ON u.id = m.user_id WHERE u.email = 'colleague@example.com'").first<{ role: string; workspace_id: string }>();
    expect(row).toEqual({ role: "member", workspace_id: ws });
    expect(await e.DB.prepare("SELECT 1 FROM invites WHERE email = 'colleague@example.com'").first()).toBeNull();

    const settings = await (await req("/app/settings", { cookie: member })).text();
    expect(settings).toContain("team-owner@example.com");
    expect(settings).toContain("Leave workspace");
    expect(settings).not.toContain("Delete workspace and account");
    expect(settings).not.toContain('action="/app/invites"');
    expect((await req("/app/invites", { ...form({ email: "more@example.com" }), cookie: member })).status).toBe(403);
    expect((await req("/app/settings/delete", { ...form({ confirm: "x" }), cookie: member })).status).toBe(403);
    expect((await req("/app/billing/portal", { cookie: member })).status).toBe(403);

    const uid = (await e.DB.prepare("SELECT id FROM users WHERE email = 'colleague@example.com'").first<{ id: string }>())!.id;
    expect((await req(`/app/members/${uid}/remove`, { method: "POST", cookie: member })).status).toBe(403);
    expect((await req(`/app/members/${uid}/remove`, { method: "POST", cookie: owner })).status).toBe(302);
    //removed from their only workspace: they get a fresh one of their own
    const after = await req("/app", { cookie: member });
    expect(after.status).toBe(200);
    expect(await after.text()).toContain("let's run your first scan");
    const mine = await e.DB.prepare("SELECT m.role FROM members m JOIN users u ON u.id = m.user_id WHERE u.email = 'colleague@example.com'").first<{ role: string }>();
    expect(mine?.role).toBe("owner");
  });

  it("lets someone with a workspace join another one and switch between them", async () => {
    const { cookie: owner } = await teamOwner("switch-owner@example.com");
    const other = await login("switcher@example.com");
    await req("/app/invites", { ...form({ email: "switcher@example.com" }), cookie: owner });
    const r = await req("/auth/email", form({ email: "switcher@example.com" }));
    const token = /token=([A-Za-z0-9_-]+)/.exec(await r.text())![1]!;
    const v = await req("/auth/email/verify", form({ token }));
    const cookies = v.headers.getSetCookie().map((x) => x.split(";")[0]!);
    const both = cookies.join("; ");
    expect(both).toContain("qs_ws=");
    //the joined workspace opens first
    const page = await (await req("/app/settings", { cookie: both })).text();
    expect(page).toContain("Your workspaces");
    expect(page).toContain("Switch workspace");
    expect(page).toContain("Leave workspace");

    const own = (await wsOf("switcher@example.com"))!.id;
    const sw = await req("/app/workspace", { ...form({ id: own }), cookie: other });
    expect(sw.status).toBe(302);
    const wsCookie = sw.headers.get("Set-Cookie")!.split(";")[0]!;
    expect(await (await req("/app/settings", { cookie: `${other}; ${wsCookie}` })).text()).toContain("Delete workspace and account");
    const stranger = (await wsOf("switch-owner@example.com"))!.id;
    const bad = await login("not-a-member@example.com");
    expect((await req("/app/workspace", { ...form({ id: stranger }), cookie: bad })).status).toBe(404);
  });

  it("stops at ten people with open invites counted, and lets the owner cancel an invite", async () => {
    const { cookie, ws } = await teamOwner("full-house@example.com");
    for (let i = 1; i <= 9; i++) expect((await req("/app/invites", { ...form({ email: `p${i}@full.example.com` }), cookie })).status).toBe(302);
    const r = await req("/app/invites", { ...form({ email: "p10@full.example.com" }), cookie });
    expect(r.status).toBe(400);
    expect(await r.text()).toContain("room for 10 people");
    expect((await req("/app/invites", { ...form({ email: "full-house@example.com" }), cookie })).status).toBe(400);
    const inv = await e.DB.prepare("SELECT id FROM invites WHERE workspace_id = ? LIMIT 1").bind(ws).first<{ id: string }>();
    expect((await req(`/app/invites/${inv!.id}/cancel`, { method: "POST", cookie })).status).toBe(302);
    expect((await req("/app/invites", { ...form({ email: "p10@full.example.com" }), cookie })).status).toBe(302);
  });

  it("keeps members after a drop to Free but blocks new invites", async () => {
    const { cookie, ws } = await teamOwner("downgrade@example.com");
    await req("/app/invites", { ...form({ email: "stays@example.com" }), cookie });
    const member = await login("stays@example.com");
    await e.DB.prepare("UPDATE workspaces SET plan = 'free' WHERE id = ?").bind(ws).run();
    expect((await req("/app", { cookie: member })).status).toBe(200);
    expect((await req("/app/invites", { ...form({ email: "new@example.com" }), cookie })).status).toBe(403);
    expect(await (await req("/app/settings", { cookie })).text()).toContain("Everyone here keeps access");
  });
});

describe("Paddle billing", () => {
  it("checks the webhook signature, its age, and handles each event once", async () => {
    undo = withPaddle({ PADDLE_WEBHOOK_SECRET: secret });
    await login("payer@example.com");
    const ws = (await wsOf("payer@example.com"))!.id;
    const created = JSON.stringify(
      event("subscription.created", {
        id: "sub_01",
        status: "active",
        customer_id: "ctm_01",
        next_billed_at: "2027-01-04T10:00:00Z",
        scheduled_change: null,
        custom_data: { workspace_id: ws },
      }),
    );
    expect((await webhook(created, "ts=1;h1=00")).status).toBe(401);
    expect((await webhook(created, await sign(created, Math.floor(Date.now() / 1000) - 400))).status).toBe(401);
    expect((await webhook(created, await sign(created, undefined, "wrong"))).status).toBe(401);
    expect((await webhook(created + " ", await sign(created))).status).toBe(401);
    expect((await webhook("[1", await sign("[1"))).status).toBe(400);

    const ok = await webhook(created);
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ ok: true, result: "done" });
    let row = await e.DB.prepare("SELECT plan, paddle_customer_id, paddle_subscription_id, sub_status, next_billed_at FROM workspaces WHERE id = ?").bind(ws).first();
    expect(row).toEqual({ plan: "team", paddle_customer_id: "ctm_01", paddle_subscription_id: "sub_01", sub_status: "active", next_billed_at: Date.parse("2027-01-04T10:00:00Z") });
    expect(await (await webhook(created)).json()).toEqual({ ok: true, result: "seen" });

    //grace while Paddle retries the card
    await webhook(JSON.stringify(event("subscription.past_due", { id: "sub_01", status: "past_due", customer_id: "ctm_01" })));
    expect((await wsOf("payer@example.com"))!.plan).toBe("team");

    //a planned cancel keeps Team until it takes effect
    await webhook(
      JSON.stringify(event("subscription.updated", { id: "sub_01", status: "active", customer_id: "ctm_01", scheduled_change: { action: "cancel", effective_at: "2027-01-04T10:00:00Z" } })),
    );
    expect(await (await req("/app/settings", { cookie: await login("payer@example.com") })).text()).toContain("Team stays on until 4 Jan 2027");

    //an older event that arrives late changes nothing
    await webhook(JSON.stringify(event("subscription.canceled", { id: "sub_01", status: "canceled" }, undefined, "2020-01-01T00:00:00Z")));
    expect((await wsOf("payer@example.com"))!.plan).toBe("team");

    await webhook(JSON.stringify(event("subscription.canceled", { id: "sub_01", status: "canceled", customer_id: "ctm_01" })));
    row = await e.DB.prepare("SELECT plan, sub_status FROM workspaces WHERE id = ?").bind(ws).first();
    expect(row).toEqual({ plan: "free", sub_status: "canceled" });
    expect(await (await webhook(JSON.stringify(event("transaction.completed", { id: "txn_1" })))).json()).toEqual({ ok: true, result: "ignored" });
  });

  it("refuses webhooks while no secret is set, and verifies with any h1 during a secret change", async () => {
    expect((await webhook("{}", "ts=1;h1=00")).status).toBe(503);
    const body = '{"a":1}';
    const now = Date.now();
    const good = (await sign(body, Math.floor(now / 1000))).split(";h1=")[1]!;
    expect(await verifySignature(secret, `ts=${Math.floor(now / 1000)};h1=${"0".repeat(64)};h1=${good}`, body, now)).toBe(true);
    expect(await verifySignature(secret, `ts=${Math.floor(now / 1000)};h1=${good}`, body, now + 6 * 60000)).toBe(false);
  });

  it("does not let a late event of an old subscription end a newer one", async () => {
    await login("resub@example.com");
    const ws = (await wsOf("resub@example.com"))!.id;
    await handleEvent(env as never, event("subscription.created", { id: "sub_new", status: "active", customer_id: "ctm_2", custom_data: { workspace_id: ws } }));
    await handleEvent(env as never, event("subscription.canceled", { id: "sub_old", status: "canceled", customer_id: "ctm_2", custom_data: { workspace_id: ws } }));
    expect((await wsOf("resub@example.com"))!.plan).toBe("team");
  });

  it("opens the Paddle customer portal for the owner", async () => {
    undo = withPaddle({ PADDLE_API_KEY: "pdl_sdbx_apikey_test" });
    const cookie = await login("portal@example.com");
    const ws = (await wsOf("portal@example.com"))!.id;
    await e.DB.prepare("UPDATE workspaces SET plan = 'team', sub_status = 'active', paddle_customer_id = 'ctm_9', paddle_subscription_id = 'sub_9', next_billed_at = ? WHERE id = ?")
      .bind(Date.parse("2027-01-01T00:00:00Z"), ws)
      .run();
    const settings = await (await req("/app/settings", { cookie })).text();
    expect(settings).toContain("next bill on 1 Jan 2027");
    expect(settings).toContain('href="/app/billing/portal"');
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(201, { data: { id: "cpls_1", urls: { general: { overview: "https://sandbox-customer-portal.paddle.com/cpl_1?token=x" } } } }));
    const r = await req("/app/billing/portal", { cookie });
    expect(r.status).toBe(302);
    expect(r.headers.get("Location")).toBe("https://sandbox-customer-portal.paddle.com/cpl_1?token=x");
    expect(String(spy.mock.calls[0]![0])).toBe("https://sandbox-api.paddle.com/customers/ctm_9/portal-sessions");
    const init = spy.mock.calls[0]![1] as RequestInit;
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer pdl_sdbx_apikey_test");
    expect(JSON.parse(String(init.body))).toEqual({ subscription_ids: ["sub_9"] });
    spy.mockImplementation(async () => json(500, {}));
    expect((await req("/app/billing/portal", { cookie })).status).toBe(502);
    //no deleting a workspace Paddle still bills
    const slug = (await wsOf("portal@example.com"))!.slug;
    const del = await req("/app/settings/delete", { ...form({ confirm: slug }), cookie });
    expect(del.status).toBe(400);
    expect(await del.text()).toContain("Cancel the Team subscription");
  });

  it("shows plan and paying workspaces in the admin", async () => {
    await login("admin-sees-team@example.com");
    const ws = (await wsOf("admin-sees-team@example.com"))!.id;
    await e.DB.prepare("UPDATE workspaces SET plan = 'team', sub_status = 'active' WHERE id = ?").bind(ws).run();
    const admin = await login("admin@qshift.test");
    const today = await (await req("/admin", { cookie: admin })).text();
    expect(today).toContain("<span>Team</span>");
    expect(today).toMatch(/paying workspaces, \$\d+ a month/);
    expect(await (await req("/admin/customers?q=admin-sees-team", { cookie: admin })).text()).toContain("Team, active");
    expect(await (await req(`/admin/customers/${ws}`, { cookie: admin })).text()).toContain("Team, active");
    expect(await (await req("/admin/customers.csv", { cookie: admin })).text()).toContain('"Team, active"');
  });
});

describe("server monitoring", () => {
  const ep = (host: string) => `tls://${host}:443`;
  const answer = (host: string, o: { findings?: unknown[]; notAfter?: string } = {}) => ({
    tool: "qshift",
    root: ep(host),
    findings: o.findings ?? [{ ruleId: "tls-no-pq-kex", kind: "endpoint", location: { endpoint: ep(host) }, algorithm: "x25519", level: "critical", description: "Classic key exchange only", fix: "Offer X25519MLKEM768" }],
    endpoints: [{ address: `${host}:443`, versions: ["TLS 1.3"], certificates: [{ subject: host, notAfter: o.notAfter ?? "2030-01-01T00:00:00Z" }] }],
  });
  const add = (cookie: string, target: string) => req("/app/servers", { ...form({ target, profile: "cnsa2" }), cookie });

  it("adds a server with the check page's rules, checks it at once and shows it", async () => {
    const { cookie } = await teamOwner("watcher@example.com");
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, answer("shop.example.org")));
    for (const [target, text] of [
      ["ftp://example.org", "https://"],
      ["example.org:2525", "Port 2525"],
      ["not a host", "host name"],
    ]) {
      const r = await add(cookie, target!);
      expect(r.status, target).toBe(400);
      expect(await r.text()).toContain(text!);
    }
    expect(spy).not.toHaveBeenCalled();
    expect((await add(cookie, "https://Shop.example.org/x")).status).toBe(302);
    expect(String(spy.mock.calls[0]![0])).toBe("http://probe.test/v1/probe?target=tls%3A%2F%2Fshop.example.org%3A443&profile=cnsa2");
    expect((await add(cookie, "shop.example.org")).status).toBe(400);
    const page = await (await req("/app/servers", { cookie })).text();
    expect(page).toContain("shop.example.org");
    expect(page).toContain('title="Grade C"');
    expect(page).toContain("1 thing to fix");
    expect(page).toContain("certificate until 1 Jan 2030");
    expect(page).toContain("1 of 10 servers");
  });

  it("stops at ten servers and lets only the owner remove one", async () => {
    const { cookie, ws } = await teamOwner("ten-servers@example.com");
    const now = Date.now();
    for (let i = 0; i < 10; i++) {
      await e.DB.prepare("INSERT INTO servers (id, workspace_id, target, profile, created_at) VALUES (?, ?, ?, 'cnsa2', ?)").bind(`ten-${i}`, ws, `tls://s${i}.example.org:443`, now).run();
    }
    const r = await add(cookie, "s10.example.org");
    expect(r.status).toBe(400);
    expect(await r.text()).toContain("already watch 10 servers");
    await req("/app/invites", { ...form({ email: "ten-member@example.com" }), cookie });
    const member = await login("ten-member@example.com");
    expect((await req("/app/servers/ten-0/delete", { method: "POST", cookie: member })).status).toBe(403);
    expect((await req("/app/servers/ten-0/delete", { method: "POST", cookie })).status).toBe(302);
    expect(await e.DB.prepare("SELECT 1 FROM servers WHERE id = 'ten-0'").first()).toBeNull();
  });

  it("checks Team servers once a day and mails every member once about what got worse", async () => {
    const { cookie, ws } = await teamOwner("alerts@example.com");
    await req("/app/invites", { ...form({ email: "alerts-member@example.com" }), cookie });
    await login("alerts-member@example.com");
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, answer("a.example.org")));
    await add(cookie, "a.example.org");
    await add(cookie, "b.example.org");
    //a Free workspace's server is never checked by the cron
    const free = await login("alerts-free@example.com");
    const freeWs = (await wsOf("alerts-free@example.com"))!.id;
    await e.DB.prepare("INSERT INTO servers (id, workspace_id, target, profile, created_at) VALUES ('free-srv', ?, 'tls://free.example.org:443', 'cnsa2', 0)").bind(freeWs).run();
    expect(free).toBeTruthy();

    const soon = new Date(Date.now() + 10 * 86400000).toISOString();
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async (u) => {
      const url = decodeURIComponent(String(u));
      if (url.includes("free.example.org")) throw new Error("free server must not be checked");
      if (url.includes("a.example.org")) {
        return json(
          200,
          answer("a.example.org", {
            notAfter: soon,
            findings: [{ ruleId: "tls-old-version", kind: "endpoint", location: { endpoint: ep("a.example.org") }, algorithm: "TLS 1.0", level: "high", description: "TLS 1.0 accepted", fix: "Turn off TLS 1.0" }],
          }),
        );
      }
      return json(422, { error: "could not check this server: no answer" });
    });
    //a day passes
    const dayLater = async () => {
      await e.DB.prepare("UPDATE servers SET last_checked_at = last_checked_at - 86400000 WHERE workspace_id = ?").bind(ws).run();
      await e.DB.prepare("UPDATE mail_log SET created_at = created_at - 86400000 WHERE ref = ?").bind(ws).run();
    };
    const count = async () => (await e.DB.prepare("SELECT COUNT(*) AS n FROM mail_log WHERE kind = 'server_alert' AND ref = ? AND to_addr = 'alerts@example.com'").bind(ws).first<{ n: number }>())!.n;
    await dayLater();
    //other workspaces' servers from earlier tests may be due too; only ours matter here
    const run = await monitor(env as never);
    expect(run.checked).toBeGreaterThanOrEqual(2);
    expect(spy.mock.calls.some((c) => String(c[0]).includes("free.example.org"))).toBe(false);

    const a = await e.DB.prepare("SELECT grade, fails FROM servers WHERE workspace_id = ? AND target = 'tls://a.example.org:443'").bind(ws).first();
    expect(a).toEqual({ grade: "F", fails: 0 });
    const mails = await e.DB.prepare("SELECT to_addr, body FROM mail_log WHERE kind = 'server_alert' AND ref = ? ORDER BY to_addr").bind(ws).all<{ to_addr: string; body: string }>();
    expect(mails.results.map((m) => m.to_addr)).toEqual(["alerts-member@example.com", "alerts@example.com"]);
    const body = mails.results[0]!.body;
    expect(body).toContain("Grade went from C to F.");
    expect(body).toContain("New finding, Weak today: TLS 1.0.");
    expect(body).toContain("The certificate expires on");
    //b did not answer once: not yet worth a mail
    expect(body).not.toContain("b.example.org");
    //checked today already: the next run leaves them alone
    expect((await monitor(env as never)).checked).toBe(0);

    //the next day b fails again; a's certificate warning is not repeated
    await dayLater();
    await monitor(env as never);
    const mails2 = await e.DB.prepare("SELECT body FROM mail_log WHERE kind = 'server_alert' AND ref = ? AND to_addr = 'alerts@example.com' ORDER BY created_at").bind(ws).all<{ body: string }>();
    expect(mails2.results).toHaveLength(2);
    expect(mails2.results[1]!.body).toContain("b.example.org\n- No answer in the last 2 checks.");
    expect(mails2.results[1]!.body).not.toContain("certificate");

    //at most one mail a day: a change found later the same day waits for the next day
    await e.DB.prepare("UPDATE servers SET last_checked_at = 0, grade = 'A', findings = '[]' WHERE workspace_id = ? AND target = 'tls://a.example.org:443'").bind(ws).run();
    await monitor(env as never);
    expect(await count()).toBe(2);
    await dayLater();
    await sendAlerts(env as never);
    expect(await count()).toBe(3);

    const page = await (await req("/app/servers", { cookie })).text();
    expect(page).toContain("No answer");
    expect(page).toContain("Last checks:");
  });

  it("leaves servers due when the probe service is down, and stops monitoring after a drop to Free", async () => {
    const { cookie, ws } = await teamOwner("probe-down@example.com");
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, answer("down.example.org")));
    await add(cookie, "down.example.org");
    await e.DB.prepare("UPDATE servers SET last_checked_at = last_checked_at - 86400000 WHERE workspace_id = ?").bind(ws).run();
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      throw new TypeError("network down");
    });
    spy.mockClear();
    await monitor(env as never);
    expect(spy).toHaveBeenCalledTimes(1);
    const row = await e.DB.prepare("SELECT fails, error FROM servers WHERE workspace_id = ?").bind(ws).first();
    expect(row).toEqual({ fails: 0, error: null });

    await e.DB.prepare("UPDATE workspaces SET plan = 'free' WHERE id = ?").bind(ws).run();
    const page = await (await req("/app/servers", { cookie })).text();
    expect(page).toContain("no longer checked");
    expect(page).toContain("down.example.org");
    expect((await req(`/app/servers`, { ...form({ target: "x.example.org", profile: "cnsa2" }), cookie })).status).toBe(403);
  });

  it("cleans up old check history once a day", async () => {
    const { cleanup } = await import("../src/lib/cleanup");
    const { ws } = await teamOwner("old-history@example.com");
    await e.DB.prepare("INSERT INTO servers (id, workspace_id, target, profile, created_at) VALUES ('hist-srv', ?, 'tls://h.example.org:443', 'cnsa2', 0)").bind(ws).run();
    await e.DB.prepare("INSERT INTO server_results (id, server_id, workspace_id, created_at, mailed) VALUES ('old-result', 'hist-srv', ?, ?, 1)").bind(ws, Date.now() - 100 * 86400000).run();
    await cleanup(env as never);
    expect(await e.DB.prepare("SELECT 1 FROM server_results WHERE id = 'old-result'").first()).toBeNull();
  });
});
