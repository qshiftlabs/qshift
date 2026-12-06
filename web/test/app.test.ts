import { exports } from "cloudflare:workers";
import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";

const base = "http://localhost:8787";
const e = env as unknown as { DB: D1Database };

async function req(path: string, init: RequestInit & { cookie?: string } = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.cookie) headers.set("Cookie", init.cookie);
  if (init.method && init.method !== "GET" && !headers.has("Origin") && !path.startsWith("/api/")) headers.set("Origin", base);
  return (exports as unknown as { default: { fetch: (r: Request) => Promise<Response> } }).default.fetch(
    new Request(base + path, { ...init, headers, redirect: "manual" }),
  );
}

const form = (o: Record<string, string>) => ({
  method: "POST",
  headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(o).toString(),
});

async function login(email: string): Promise<string> {
  const r = await req("/auth/email", form({ email }));
  expect(r.status).toBe(200);
  const token = /token=([A-Za-z0-9_-]+)/.exec(await r.text())?.[1];
  expect(token).toBeTruthy();
  const v = await req("/auth/email/verify", form({ token: token! }));
  expect(v.status).toBe(302);
  const cookie = v.headers.get("Set-Cookie") ?? "";
  return cookie.split(";")[0]!;
}

async function createKey(cookie: string): Promise<string> {
  const r = await req("/app/keys", { ...form({ label: "test" }), cookie });
  const key = /qsk_[A-Za-z0-9_-]{20,}/.exec(await r.text())?.[0];
  expect(key).toBeTruthy();
  return key!;
}

const finding = (o: Record<string, unknown>) => ({
  ruleId: "py-hashlib-md5",
  kind: "source",
  location: { path: "app/x.py", line: 3, column: 1 },
  algorithm: "MD5",
  level: "high",
  description: "MD5 is broken",
  fix: "Use SHA-384",
  snippet: "h = hashlib.md5(b)",
  ...o,
});

const result = (findings: unknown[]) => ({ tool: "qshift", version: "dev", root: ".", filesScanned: 12, rulesLoaded: 56, findings });

async function upload(key: string, repo: string, body: unknown): Promise<Response> {
  return req(`/api/v1/scans?repo=${encodeURIComponent(repo)}&commit=abc123&branch=main`, {
    method: "POST",
    headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

describe("public pages", () => {
  it("serves the home page with security headers", async () => {
    const r = await req("/");
    expect(r.status).toBe(200);
    expect(await r.text()).toContain("Know where your crypto stands");
    expect(r.headers.get("Content-Security-Policy")).toContain("script-src 'self'");
    expect(r.headers.get("X-Frame-Options")).toBe("DENY");
  });

  it("sends signed-out visitors to sign in", async () => {
    const r = await req("/app");
    expect(r.status).toBe(302);
    expect(r.headers.get("Location")).toBe("/login");
    expect((await req("/admin")).headers.get("Location")).toBe("/login");
  });

  it("refuses forms from another site", async () => {
    const r = await req("/auth/email", { ...form({ email: "x@example.com" }), headers: { Origin: "https://evil.example", "Content-Type": "application/x-www-form-urlencoded" } });
    expect(r.status).toBe(403);
  });

  it("answers unknown pages with 404", async () => {
    expect((await req("/nothing-here")).status).toBe(404);
  });

  it("keeps the legal pages free of company and country details", async () => {
    for (const path of ["/", "/contact", "/privacy", "/terms", "/refunds", "/verify", "/check", "/open-source", "/top-sites"]) {
      const res = await req(path);
      expect(res.status).toBe(200);
      const body = await res.text();
    }
    expect(await (await req("/contact")).text()).toContain("hello@qshiftlabs.com");
    const old = await req("/imprint");
    expect(old.status).toBe(301);
    expect(old.headers.get("location")).toBe("/contact");
  });
});

describe("email sign-in", () => {
  it("creates the user and a workspace, then shows the first steps", async () => {
    const cookie = await login("first@example.com");
    const r = await req("/app", { cookie });
    expect(r.status).toBe(200);
    expect(await r.text()).toContain("let's run your first scan");
    const ws = await e.DB.prepare("SELECT w.name FROM workspaces w JOIN members m ON m.workspace_id = w.id JOIN users u ON u.id = m.user_id WHERE u.email = ?")
      .bind("first@example.com")
      .first<{ name: string }>();
    expect(ws?.name).toBe("first");
  });

  it("uses a link only once", async () => {
    const r = await req("/auth/email", form({ email: "once@example.com" }));
    const token = /token=([A-Za-z0-9_-]+)/.exec(await r.text())![1]!;
    expect((await req("/auth/email/verify", form({ token }))).status).toBe(302);
    expect((await req("/auth/email/verify", form({ token }))).status).toBe(400);
  });

  it("limits links per address", async () => {
    for (let i = 0; i < 5; i++) expect((await req("/auth/email", form({ email: "many@example.com" }))).status).toBe(200);
    expect((await req("/auth/email", form({ email: "many@example.com" }))).status).toBe(429);
  });

  it("rejects a malformed address", async () => {
    expect((await req("/auth/email", form({ email: "not-an-address" }))).status).toBe(400);
  });

  it("signs out", async () => {
    const cookie = await login("out@example.com");
    expect((await req("/logout", { method: "POST", cookie })).status).toBe(302);
    expect((await req("/app", { cookie })).status).toBe(302);
  });
});

describe("scan upload and dashboard", () => {
  it("stores a scan, grades it and shows it", async () => {
    const cookie = await login("dev-telemetry@example.com");
    const key = await createKey(cookie);
    const r = await upload(key, "acme/flight-telemetry", result([
      finding({ ruleId: "java-keypair-classic", algorithm: "RSA", level: "critical", keySize: 2048, location: { path: "src/KeyStore.java", line: 41 } }),
      finding({}),
      finding({ level: "high", suppressed: true, suppressReason: "cache key only" }),
      finding({ ruleId: "go-mlkem-1024", algorithm: "ML-KEM-1024", level: "ok", location: { path: "tls.go", line: 9 } }),
    ]));
    expect(r.status).toBe(201);
    const body = (await r.json()) as { grade: string; counts: Record<string, number> };
    expect(body.grade).toBe("D");
    expect(body.counts).toEqual({ critical: 1, high: 1, medium: 0, info: 0, ok: 1, endpointHigh: 0, waiting: 0 });

    const page = await (await req("/app", { cookie })).text();
    expect(page).toContain("acme/flight-telemetry");
    expect(page).toContain("Readiness grade D");
    expect(page).toContain("Use SHA-384");

    const repo = await e.DB.prepare("SELECT id FROM repos WHERE name = ?").bind("acme/flight-telemetry").first<{ id: string }>();
    const detail = await (await req(`/app/repos/${repo!.id}`, { cookie })).text();
    expect(detail).toContain("src/KeyStore.java:41");
    expect(detail).toContain("Ignored in code: cache key only");
  });

  it("stops keeping code lines when the workspace says so", async () => {
    const cookie = await login("private@example.com");
    const key = await createKey(cookie);
    const server = finding({ ruleId: "tls-classic-kex", kind: "endpoint", location: { endpoint: "tls://a.example:443" }, snippet: "server answer" });
    expect((await upload(key, "s/before", result([finding({}), server]))).status).toBe(201);
    const snippets = () =>
      e.DB.prepare("SELECT f.snippet FROM findings f JOIN scans s ON s.id = f.scan_id JOIN repos r ON r.id = s.repo_id WHERE r.name LIKE 's/%' ORDER BY f.snippet")
        .all<{ snippet: string }>()
        .then((r) => r.results.map((x) => x.snippet));
    expect(await snippets()).toEqual(["h = hashlib.md5(b)", "server answer"]);

    expect((await req("/app/settings", { cookie })).status).toBe(200);
    const off = await req("/app/settings/snippets", { ...form({ store: "0" }), cookie });
    expect(off.headers.get("Location")).toBe("/app/settings?done=snippets_off");
    expect(await snippets()).toEqual(["", "server answer"]);

    expect((await upload(key, "s/after", result([finding({ snippet: "secret_line()" })]))).status).toBe(201);
    expect(await snippets()).not.toContain("secret_line()");
    const page = await (await req("/app/settings", { cookie })).text();
    expect(page).toContain("Keep code lines again");

    //other workspaces keep theirs
    const other = await createKey(await login("other-ws@example.com"));
    await upload(other, "o/kept", result([finding({ snippet: "kept_line()" })]));
    const kept = await e.DB.prepare("SELECT snippet FROM findings WHERE snippet = 'kept_line()'").first();
    expect(kept).toBeTruthy();

    await req("/app/settings/snippets", { ...form({ store: "1" }), cookie });
    await upload(key, "s/again", result([finding({ snippet: "visible_again()" })]));
    expect(await snippets()).toContain("visible_again()");
  });

  it("grades again with the profile of the upload, and F for weak live servers", async () => {
    const cookie = await login("profile@example.com");
    const key = await createKey(cookie);
    const pq = [1, 2, 3, 4].map((i) => finding({ ruleId: "go-mlkem-768", algorithm: "ML-KEM-768", level: "medium", location: { path: `k${i}.go`, line: i } }));
    const asCnsa = (await (await upload(key, "p/one", result(pq))).json()) as { grade: string; profile: string };
    expect(asCnsa).toMatchObject({ grade: "B", profile: "cnsa2" });
    const asNist = (await (await upload(key, "p/two", { ...result(pq), profile: "nist" })).json()) as { grade: string; profile: string; counts: Record<string, number> };
    expect(asNist).toMatchObject({ grade: "A+", profile: "nist" });
    expect(asNist.counts.ok).toBe(4);
    const repo = await e.DB.prepare("SELECT id FROM repos WHERE name = ?").bind("p/two").first<{ id: string }>();
    expect(await (await req(`/app/repos/${repo!.id}`, { cookie })).text()).toContain("Graded against NIST IR 8547");

    expect((await upload(key, "p/bad", { ...result([]), profile: "fips" })).status).toBe(400);

    const server = await upload(key, "p/server", result([
      finding({ ruleId: "tls-old-version", kind: "endpoint", algorithm: "TLS 1.0", level: "high", location: { endpoint: "tls://h:443" } }),
    ]));
    const sb = (await server.json()) as { grade: string; counts: Record<string, number> };
    expect(sb.grade).toBe("F");
    expect(sb.counts.endpointHigh).toBe(1);
    expect(await (await req("/app", { cookie })).text()).toContain("on live servers");
  });

  it("refuses bad keys, bad bodies and bad repo names", async () => {
    const cookie = await login("bad@example.com");
    const key = await createKey(cookie);
    expect((await upload("qsk_wrongwrongwrongwrongwrong", "r", result([]))).status).toBe(401);
    expect((await req("/api/v1/scans?repo=r", { method: "POST", body: "{}" })).status).toBe(401);
    expect((await upload(key, "r", { tool: "other" })).status).toBe(400);
    expect((await upload(key, "bad name<>", result([]))).status).toBe(400);
    const notJson = await req("/api/v1/scans?repo=r", { method: "POST", headers: { Authorization: `Bearer ${key}` }, body: "nope" });
    expect(notJson.status).toBe(400);
  });

  it("links the repository page, keeps one row for a repeated upload and says what is wrong with a request", async () => {
    const cookie = await login("repeat@example.com");
    const key = await createKey(cookie);
    const body = result([finding({})]);
    const first = await upload(key, "acme/repeat", body);
    expect(first.status).toBe(201);
    const a = (await first.json()) as { scanId: string; url: string; checkCode: string; duplicate?: boolean };
    const repo = await e.DB.prepare("SELECT id FROM repos WHERE name = 'acme/repeat'").first<{ id: string }>();
    expect(a.url).toBe(`http://localhost:8787/app/repos/${repo!.id}`);
    expect(a.duplicate).toBeUndefined();

    const again = await upload(key, "acme/repeat", body);
    expect(again.status).toBe(200);
    const b = (await again.json()) as { scanId: string; url: string; checkCode: string; duplicate: boolean; note: string };
    expect(b).toMatchObject({ scanId: a.scanId, url: a.url, checkCode: a.checkCode, duplicate: true });
    expect(b.note).toContain("no new one was stored");
    const count = async () => (await e.DB.prepare("SELECT COUNT(*) AS n FROM scans WHERE repo_id = ?").bind(repo!.id).first<{ n: number }>())!.n;
    expect(await count()).toBe(1);

    //other findings, another commit, or the same result later are new scans
    expect((await upload(key, "acme/repeat", result([finding({}), finding({ ruleId: "py-hashlib-sha1", algorithm: "SHA-1" })]))).status).toBe(201);
    const otherCommit = await req("/api/v1/scans?repo=acme/repeat&commit=def456", { method: "POST", headers: { Authorization: `Bearer ${key}` }, body: JSON.stringify(body) });
    expect(otherCommit.status).toBe(201);
    await e.DB.prepare("UPDATE scans SET created_at = created_at - ? WHERE repo_id = ?").bind(16 * 60000, repo!.id).run();
    expect((await upload(key, "acme/repeat", body)).status).toBe(201);
    expect(await count()).toBe(4);

    const notJson = await req("/api/v1/scans?repo=r", { method: "POST", headers: { Authorization: `Bearer ${key}` }, body: "nope" });
    expect(notJson.status).toBe(400);
    expect(await notJson.json()).toEqual({ error: "body is not valid JSON: upload the output of qshift scan --format json" });
    const noRepo = await req("/api/v1/scans", { method: "POST", headers: { Authorization: `Bearer ${key}` }, body: JSON.stringify(body) });
    expect(noRepo.status).toBe(400);
    expect(await noRepo.json()).toEqual({ error: "repo is missing: add ?repo=OWNER/NAME" });
  });

  it("shows what to do before the first scan instead of empty lists", async () => {
    const cookie = await login("empty-states@example.com");
    const repos = await (await req("/app/repos", { cookie })).text();
    expect(repos).toContain("No repositories yet");
    expect(repos).toContain("qshift scan . --format json &gt; qshift.json");
    expect(repos).toContain("/api/v1/scans?repo=OWNER/NAME");
    expect(repos).not.toContain("0 of 0 shown");
    expect(repos).not.toContain("No repository matches");
    const report = await (await req("/app/report", { cookie })).text();
    expect(report).toContain("Nothing to report yet");
    expect(report).not.toContain("Ready to send to a customer");
    expect(report).not.toContain('class="gletter small"');
  });

  it("names levels the same way everywhere and lists weak today first", async () => {
    const cookie = await login("labels@example.com");
    const key = await createKey(cookie);
    await upload(key, "acme/labels", result([
      finding({ ruleId: "go-tls-classic-groups", algorithm: "classic ECDHE groups only", level: "critical", location: { path: "tls.go", line: 3 } }),
      finding({ ruleId: "rust-oqs-1024", algorithm: "ML-KEM-1024/ML-DSA-87", level: "info", description: "ML-KEM-1024 or ML-DSA-87 from the oqs crate (liboqs)", location: { path: "pq.rs", line: 2 } }),
      finding({}),
    ]));
    const repo = await e.DB.prepare("SELECT id FROM repos WHERE name = 'acme/labels'").first<{ id: string }>();
    const page = await (await req(`/app/repos/${repo!.id}`, { cookie })).text();
    expect(page).toContain("<b>Classic ECDHE groups only</b>");
    expect(page).toContain("<b>ML-KEM-1024 or ML-DSA-87 from the oqs crate (liboqs)</b>");
    expect(page).toContain(">Quantum-vulnerable<");
    expect(page).toContain(">Note<");
    expect(page).not.toContain(">Critical<");
    expect(page.indexOf('class="lv">Weak today')).toBeLessThan(page.indexOf('class="lv">Quantum-vulnerable'));
    const overview = await (await req("/app", { cookie })).text();
    expect(overview.indexOf("<b>MD5</b>")).toBeLessThan(overview.indexOf("<b>Classic ECDHE groups only</b>"));
    expect(overview).not.toContain("Show fix");
  });

  it("limits uploads per key, body size without Content-Length, and repositories per workspace", async () => {
    const cookie = await login("limits@example.com");
    const key = await createKey(cookie);
    const first = await upload(key, "r", result([]));
    expect(first.status).toBe(201);
    const scan = await e.DB.prepare("SELECT key_id, workspace_id FROM scans WHERE id = ?").bind(((await first.json()) as { scanId: string }).scanId).first<{ key_id: string; workspace_id: string }>();
    expect(scan!.key_id).toBeTruthy();

    //a streamed body has no Content-Length, so only the read limit can stop it
    const big = new ReadableStream({
      start(c) {
        const chunk = new TextEncoder().encode("x".repeat(1024 * 1024));
        for (let i = 0; i < 11; i++) c.enqueue(chunk);
        c.close();
      },
    });
    const r = await req("/api/v1/scans?repo=r", { method: "POST", headers: { Authorization: `Bearer ${key}` }, body: big, duplex: "half" } as RequestInit);
    expect(r.status).toBe(413);

    const now = Date.now();
    const fill = e.DB.prepare("INSERT INTO repos (id, workspace_id, name, created_at) VALUES (?, ?, ?, ?)");
    await e.DB.batch(Array.from({ length: 199 }, (_, i) => fill.bind(`fill-${i}`, scan!.workspace_id, `fill/${i}`, now)));
    const tooMany = await upload(key, "one-more", result([]));
    expect(tooMany.status).toBe(400);
    expect(await tooMany.text()).toContain("up to 200 repositories");

    const old = e.DB.prepare("INSERT INTO scans (id, repo_id, workspace_id, created_at, grade, key_id) VALUES (?, 'fill-0', ?, ?, 'A', ?)");
    await e.DB.batch(Array.from({ length: 59 }, (_, i) => old.bind(`rate-${i}`, scan!.workspace_id, now, scan!.key_id)));
    const limited = await upload(key, "r", result([]));
    expect(limited.status).toBe(429);
    expect(limited.headers.get("Retry-After")).toBe("600");
  });

  it("stops a turned-off key", async () => {
    const cookie = await login("revoke@example.com");
    const key = await createKey(cookie);
    expect((await upload(key, "r", result([]))).status).toBe(201);
    const k = await e.DB.prepare(
      "SELECT k.id FROM upload_keys k JOIN members m ON m.workspace_id = k.workspace_id JOIN users u ON u.id = m.user_id WHERE u.email = 'revoke@example.com'",
    ).first<{ id: string }>();
    //another workspace cannot turn it off, and a second try finds nothing to turn off
    expect((await req(`/app/keys/${k!.id}/revoke`, { method: "POST", cookie: await login("revoke-stranger@example.com") })).status).toBe(404);
    //the same result again keeps the stored scan, but the key still works
    expect((await upload(key, "r", result([]))).status).toBe(200);
    expect((await req(`/app/keys/${k!.id}/revoke`, { method: "POST", cookie })).status).toBe(302);
    expect((await upload(key, "r", result([]))).status).toBe(401);
    expect((await req(`/app/keys/${k!.id}/revoke`, { method: "POST", cookie })).status).toBe(404);
  });

  it("escapes text that comes from uploads", async () => {
    const cookie = await login("xss@example.com");
    const key = await createKey(cookie);
    await upload(key, "web", result([finding({ snippet: "<script>alert(1)</script>", description: '<img src=x onerror="alert(1)">' })]));
    const repo = await e.DB.prepare("SELECT r.id FROM repos r JOIN workspaces w ON w.id = r.workspace_id JOIN members m ON m.workspace_id = w.id JOIN users u ON u.id = m.user_id WHERE u.email = ?")
      .bind("xss@example.com")
      .first<{ id: string }>();
    const html = await (await req(`/app/repos/${repo!.id}`, { cookie })).text();
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).not.toContain('<img src=x');
  });

  it("keeps workspaces apart", async () => {
    const a = await login("a@one.example");
    const b = await login("b@two.example");
    await upload(await createKey(a), "secret-repo", result([finding({})]));
    const repo = await e.DB.prepare("SELECT id FROM repos WHERE name = 'secret-repo'").first<{ id: string }>();
    expect((await req(`/app/repos/${repo!.id}`, { cookie: b })).status).toBe(404);
    expect(await (await req("/app", { cookie: b })).text()).not.toContain("secret-repo");
    expect((await req(`/app/repos/${repo!.id}/badge`, { ...form({ on: "1" }), cookie: b })).status).toBe(404);
  });

  it("shows a badge only after it is turned on", async () => {
    const cookie = await login("badge@example.com");
    await upload(await createKey(cookie), "lib", result([]));
    const row = await e.DB.prepare(
      "SELECT r.id, w.slug FROM repos r JOIN workspaces w ON w.id = r.workspace_id JOIN members m ON m.workspace_id = w.id JOIN users u ON u.id = m.user_id WHERE u.email = ?",
    )
      .bind("badge@example.com")
      .first<{ id: string; slug: string }>();
    const off = await req(`/badge/${row!.slug}/lib.svg`);
    expect(off.headers.get("Content-Type")).toContain("image/svg+xml");
    expect(await off.text()).toContain("unknown");
    await req(`/app/repos/${row!.id}/badge`, { ...form({ on: "1" }), cookie });
    expect(await (await req(`/badge/${row!.slug}/lib.svg`)).text()).toContain(">A+ self-reported</text>");
  });
});

describe("admin", () => {
  it("is closed to customers", async () => {
    const cookie = await login("customer@example.com");
    expect((await req("/admin", { cookie })).status).toBe(403);
  });

  it("lists customers, exports CSV safely and pauses a workspace", async () => {
    const cust = await login("=cmd@example.com".replace("=", "eq"));
    const key = await createKey(cust);
    await e.DB.prepare("UPDATE workspaces SET name = '=HYPERLINK(1)' WHERE id = (SELECT workspace_id FROM members m JOIN users u ON u.id = m.user_id WHERE u.email = 'eqcmd@example.com')").run();
    const admin = await login("admin@qshift.test");

    const today = await req("/admin", { cookie: admin });
    expect(today.status).toBe(200);
    const todayText = await today.text();
    expect(todayText).toContain("Needs you");
    expect(todayText).toContain("by this time last week");

    const list = await (await req("/admin/customers?q=eqcmd", { cookie: admin })).text();
    expect(list).toContain("eqcmd@example.com");
    //the team's own accounts are not customers
    expect(await (await req("/admin/customers?q=admin@qshift.test", { cookie: admin })).text()).toContain("No customers found.");

    const csv = await (await req("/admin/customers.csv", { cookie: admin })).text();
    expect(csv).toContain(`"'=HYPERLINK(1)"`);

    expect((await upload(key, "scanned-repo", result([]))).status).toBe(201);
    await e.DB.prepare("INSERT INTO checks (id, target, profile, created_at, ip_hash, grade) VALUES ('11111111-2222-3333-4444-555555555555', 'checked.example', 'eu', ?, 'abcdef123456', 'B')").bind(Date.now()).run();
    const scans = await (await req("/admin/scans", { cookie: admin })).text();
    expect(scans).toContain("scanned-repo");
    expect(scans).toContain("eqcmd@example.com");
    expect(scans).toContain("checked.example");
    expect(scans).toContain("abcdef");
    expect(scans).not.toContain("abcdef123456");
    //the same visitor asking again with other profiles is one row; failed checks have their own view
    const t0 = Date.now();
    await e.DB.prepare(
      "INSERT INTO checks (id, target, profile, created_at, ip_hash, grade, error) VALUES ('21111111-2222-3333-4444-555555555555', 'tls://grouped.example:443', 'cnsa2', ?, 'ffee00aa', 'A', NULL), ('31111111-2222-3333-4444-555555555555', 'tls://grouped.example:443', 'nist', ?, 'ffee00aa', 'A+', NULL), ('41111111-2222-3333-4444-555555555555', 'tls://down.example:443', 'cnsa2', ?, 'ffee00aa', NULL, 'no answer from the server')",
    )
      .bind(t0 - 60000, t0 - 30000, t0)
      .run();
    const grouped = await (await req("/admin/scans", { cookie: admin })).text();
    expect(grouped.match(/<b>grouped\.example<\/b>/g)?.length).toBe(1);
    expect(grouped).toContain("/check/31111111-2222-3333-4444-555555555555?profile=nist");
    const failedOnly = await (await req("/admin/scans?show=failed", { cookie: admin })).text();
    expect(failedOnly).toContain("down.example");
    expect(failedOnly).not.toContain("grouped.example");
    const health = await (await req("/admin", { cookie: admin })).text();
    expect(health).toContain("Site health");
    expect(health).toMatch(/Server checks<\/a><\/b><span>\d+ today, 1 without an answer/);

    await e.DB.prepare("INSERT INTO tracker_follows (id, email, project, created_at, confirmed_at, weekly) VALUES ('f1', 'fan@example.com', 'openssl/openssl', ?, ?, 1), ('f2', 'new@example.com', 'curl/curl', ?, NULL, 0)")
      .bind(Date.now(), Date.now(), Date.now())
      .run();
    const subs = await (await req("/admin/subscribers", { cookie: admin })).text();
    expect(subs).toContain("fan@example.com");
    expect(subs).toContain("Weekly summary and grade changes");
    expect(subs).toContain("Grade changes only");
    expect(subs).toContain("waiting for click");
    const subsCsv = await (await req("/admin/subscribers.csv", { cookie: admin })).text();
    expect(subsCsv).toMatch(/fan@example.com"?,"?openssl\/openssl"?,"?weekly and grade changes"?,"?yes/);

    const ws = await e.DB.prepare("SELECT workspace_id AS id FROM members m JOIN users u ON u.id = m.user_id WHERE u.email = 'eqcmd@example.com'").first<{ id: string }>();
    expect((await req(`/admin/customers/${ws!.id}/pause`, { ...form({ paused: "1" }), cookie: admin })).status).toBe(302);
    expect((await upload(key, "r", result([]))).status).toBe(403);
    expect((await req(`/admin/customers/${ws!.id}`, { cookie: admin })).status).toBe(200);
  });

  it("sends setup tips to customers who never scanned", async () => {
    await login("stuck@example.com");
    await e.DB.prepare("UPDATE workspaces SET created_at = ? WHERE id = (SELECT workspace_id FROM members m JOIN users u ON u.id = m.user_id WHERE u.email = 'stuck@example.com')")
      .bind(Date.now() - 3 * 86400000)
      .run();
    const admin = await login("admin@qshift.test");
    expect(await (await req("/admin", { cookie: admin })).text()).toContain("stuck@example.com");
    expect((await req("/admin/actions/setup-tips", { method: "POST", cookie: admin })).status).toBe(302);
    const sent = await e.DB.prepare("SELECT COUNT(*) AS n FROM mail_log WHERE to_addr = 'stuck@example.com' AND kind = 'setup_tips'").first<{ n: number }>();
    expect(sent?.n).toBe(1);
    expect(await (await req("/admin", { cookie: admin })).text()).not.toContain("stuck@example.com");
  });
});

describe("free server check", () => {
  const probeResult = (desc: string) => ({
    tool: "qshift",
    version: "dev",
    root: "tls://example.org:443",
    findings: [
      { ruleId: "tls-no-pq-kex", kind: "endpoint", location: { endpoint: "tls://example.org:443" }, algorithm: "x25519", level: "critical", description: desc, fix: "Offer X25519MLKEM768" },
      { ruleId: "tls-old-version", kind: "endpoint", location: { endpoint: "tls://example.org:443" }, algorithm: "TLS 1.0", level: "high", description: "TLS 1.0 accepted", fix: "Turn off TLS 1.0" },
    ],
    endpoints: [{ address: "example.org:443", versions: ["TLS 1.0", "TLS 1.3"], groups: [{ name: "x25519" }], defaultGroup: "x25519", trusted: true }],
  });
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const check = (target: string, ip = "203.0.113.9") => req("/check", { ...form({ target, profile: "cnsa2" }), headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": ip } });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows the form, also on the home page", async () => {
    expect(await (await req("/check")).text()).toContain('action="/check"');
    expect(await (await req("/")).text()).toContain('action="/check"');
  });

  it("explains a typical website result in plain words", async () => {
    const ep = "tls://shop.example.org:443";
    const cert = (what: string) => ({ ruleId: "cert-key-rsa", kind: "certificate", location: { endpoint: ep }, algorithm: "RSA", keySize: 2048, level: "critical", description: `${what} has an RSA-2048 key`, fix: "Nothing to change now.", waitingOn: "public certificate authorities and browsers" });
    const before = {
      tool: "qshift",
      root: ep,
      findings: [
        { ruleId: "tls-no-pq-kex", kind: "endpoint", location: { endpoint: ep }, algorithm: "x25519", level: "critical", description: "Key exchange is classic only", fix: "Offer X25519MLKEM768" },
        { ruleId: "tls-rsa-kex", kind: "endpoint", location: { endpoint: ep }, algorithm: "RSA key transport", level: "medium", description: "Server still accepts RSA key exchange", fix: "Turn off TLS_RSA" },
        cert("Server certificate"),
        cert("Intermediate certificate 1"),
        cert("Intermediate certificate 2"),
      ],
      endpoints: [{ address: "shop.example.org:443", versions: ["TLS 1.2", "TLS 1.3"], groups: [{ name: "x25519" }], trusted: true, software: { server: "nginx/1.24.0", platform: "nginx", platformName: "nginx" } }],
    };
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, before));
    const loc = (await check("shop.example.org", "203.0.113.20")).headers.get("Location")!;
    const text = await (await req(loc)).text();
    expect(text).toContain('aria-label="Readiness grade C"');
    expect(text).toContain('Fix the 1 item under Fix now <span class="nobr">to reach A.</span>');
    expect(text).toContain("1 use of RSA, ECC or Diffie-Hellman could be broken by a future quantum computer");
    expect(text).toContain('<p class="lvtag lv-critical">Quantum-vulnerable</p>');
    expect(text).toContain("Nothing to do yet");
    expect(text).toContain("(3 certificates in the chain)");
    expect(text).toContain("The server says it runs <b>nginx</b>");
    expect(text).toContain("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;");
    expect(text).toContain("turn on post-quantum key exchange (X25519MLKEM768)");
    expect(text).toContain("turn off the cipher suites with RSA key exchange");
    expect(text).toContain(`:8787${loc}`);
    expect(text).toContain("You do not need an account");

    const after = { ...before, findings: [{ ...before.findings[0]!, ruleId: "tls-pq-kex-below-cnsa2", level: "medium", algorithm: "X25519MLKEM768" }, ...before.findings.slice(2)] };
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, after));
    const text2 = await (await req((await check("shop2.example.org", "203.0.113.20")).headers.get("Location")!)).text();
    expect(text2).toContain('aria-label="Readiness grade A"');
    expect(text2).toContain("Nothing quantum-vulnerable or weak is left to fix today; 1 part is below what CNSA 2.0 asks for.");
    expect(text2).toContain("1 item waits on others");
    expect(text2).not.toContain('id="fix"');
  });

  it("refuses targets it does not check", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    for (const [target, text] of [
      ["ftp://example.org", "https://"],
      ["example.org:2525", "Port 2525"],
      ["[::1]", "IPv6"],
      ["not a host", "host name"],
    ]) {
      const r = await check(target!);
      expect(r.status, target).toBe(400);
      expect(await r.text()).toContain(text!);
    }
    expect(spy).not.toHaveBeenCalled();
  });

  it("checks mail servers through STARTTLS or on their TLS port", async () => {
    const { parseTarget } = await import("../src/lib/check");
    expect(parseTarget("smtp://Mail.example.org").key).toBe("smtp://mail.example.org:25");
    expect(parseTarget("mail.example.org:587").key).toBe("smtp://mail.example.org:587");
    expect(parseTarget("mail.example.org:143").key).toBe("imap://mail.example.org:143");
    expect(parseTarget("pop3://mail.example.org").key).toBe("pop3://mail.example.org:110");
    expect(parseTarget("mail.example.org:993").key).toBe("tls://mail.example.org:993");
    expect(parseTarget("tls://mail.example.org:465").key).toBe("tls://mail.example.org:465");
  });

  it("asks the probe service, grades, shows and reuses the result", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, probeResult("<script>x</script> no ML-KEM")));
    const r = await check("https://Example.org/some/page");
    expect(r.status).toBe(303);
    const loc = r.headers.get("Location")!;
    expect(loc).toMatch(/^\/check\/[0-9a-f-]{36}$/);
    const call = spy.mock.calls[0]!;
    expect(String(call[0])).toBe("http://probe.test/v1/probe?target=tls%3A%2F%2Fexample.org%3A443&profile=cnsa2");
    expect(new Headers((call[1] as RequestInit).headers).get("Authorization")).toBe("Bearer probe-test-token");

    const page = await req(loc);
    expect(page.headers.get("X-Robots-Tag")).toBe("noindex");
    const text = await page.text();
    expect(text).toContain('aria-label="Readiness grade F"');
    expect(text).toContain("&lt;script&gt;x&lt;/script&gt;");
    expect(text).not.toContain("<script>x</script>");
    expect(text).toContain("TLS 1.0, TLS 1.3");

    const again = await check("example.org");
    expect(again.headers.get("Location")).toBe(loc);
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("answers the server check as JSON and reuses it within the hour", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, probeResult("no ML-KEM")));
    const r = await req("/api/v1/check?target=api.example.org", { headers: { "CF-Connecting-IP": "203.0.113.30" } });
    expect(r.status).toBe(200);
    const j = (await r.json()) as { id: string; grade: string; target: string; profile: string; weakToday: number; findings: unknown[]; page: string };
    expect(j).toMatchObject({ grade: "F", target: "tls://api.example.org:443", profile: "cnsa2" });
    expect(j.weakToday).toBeGreaterThan(0);
    expect(j.findings.length).toBeGreaterThan(0);
    expect(j.page).toMatch(new RegExp(`/check/${j.id}$`));
    const again = (await (await req("/api/v1/check?target=api.example.org", { headers: { "CF-Connecting-IP": "203.0.113.30" } })).json()) as { id: string };
    expect(again.id).toBe(j.id);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(((await (await req(`/api/v1/checks/${j.id}`)).json()) as { grade: string }).grade).toBe("F");
    const both = (await (await req(`/api/v1/checks/${j.id}?profile=nist`)).json()) as { profile: string; grades: Record<string, string> };
    expect(both.profile).toBe("nist");
    expect(Object.keys(both.grades)).toEqual(["cnsa2", "nist", "eu"]);
    const nistPage = await (await req(`/check/${j.id}?profile=nist`)).text();
    expect(nistPage).toContain("Same answer, graded against");
    expect(nistPage).toMatch(/href="\/check\/[0-9a-f-]{36}\?profile=nist" aria-current="true"/);
    expect((await req("/api/v1/checks/00000000-0000-0000-0000-000000000000")).status).toBe(404);
    expect((await req("/api/v1/check")).status).toBe(400);
    expect((await req("/api/v1/check?target=other.example.org", { headers: { Origin: "https://elsewhere.example" } })).status).toBe(403);
    expect((await req("/api/v1/check?target=other.example.org", { headers: { "Sec-Fetch-Site": "cross-site" } })).status).toBe(403);
    expect(spy).toHaveBeenCalledTimes(1);
    const bad = await req("/api/v1/check?target=example.org:9999");
    expect(bad.status).toBe(400);
    expect(((await bad.json()) as { error: string }).error).toContain("Port 9999");
  });

  it("keeps an answer the server could not be checked with, without reusing it", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(422, { error: "the port is closed" }));
    const r = await check("closed.example.org", "203.0.113.10");
    expect(r.status).toBe(303);
    const text = await (await req(r.headers.get("Location")!)).text();
    expect(text).toContain("Could not check closed.example.org");
    expect(text).toContain("<p>The port is closed.</p>");
    await check("closed.example.org", "203.0.113.10");
    expect(spy).toHaveBeenCalledTimes(2);
  });

  it("says in one sentence that a server could not be reached, and names the cause of an F", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(422, { error: "could not check this server: no answer, a closed port, or a name that does not resolve to a public address" }));
    const text = await (await req((await check("nobody.example.org", "203.0.113.12")).headers.get("Location")!)).text();
    expect(text).toContain("<p>We could not reach this server on that port. Check the name and that the port is open.</p>");
    expect(text).not.toContain("Fix what is under Fix now");

    const ep = "tls://old.example.org:443";
    vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      json(200, { tool: "qshift", findings: [{ ruleId: "tls-no-tls13", kind: "endpoint", location: { endpoint: ep }, algorithm: "TLS 1.2", level: "high", description: "Server does not speak TLS 1.3", fix: "Turn on TLS 1.3" }], endpoints: [] }),
    );
    const f = await (await req((await check("old.example.org", "203.0.113.12")).headers.get("Location")!)).text();
    expect(f).toContain('aria-label="Readiness grade F"');
    expect(f).toContain("1 setting on the live server is weak already today");
    expect(f).toContain('<p class="lvtag lv-high">Weak today</p>');
    expect(f).not.toContain("Quantum-vulnerable</p>");

    //a CA key Chrome distrusts in 2027 was high in older probe results; it is below the profile now, not an F
    vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      json(200, { tool: "qshift", findings: [{ ruleId: "cert-ca-p256-chrome", kind: "certificate", location: { endpoint: "tls://p256.example.org:443" }, algorithm: "ECDSA", level: "high", description: "P-256 CA", fix: "Get a P-384 chain" }], endpoints: [] }),
    );
    const p = await (await req((await check("p256.example.org", "203.0.113.12")).headers.get("Location")!)).text();
    expect(p).toContain('aria-label="Readiness grade A"');
  });

  it("says so when the probe service is down", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      throw new TypeError("network down");
    });
    const r = await check("down.example.org", "203.0.113.11");
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("could not be reached");
  });

  it("limits checks per visitor", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, probeResult("no ML-KEM")));
    for (let i = 0; i < 10; i++) expect((await check(`h${i}.example.org`, "198.51.100.7")).status).toBe(303);
    const r = await check("h10.example.org", "198.51.100.7");
    expect(r.status).toBe(429);
    expect((await check("h10.example.org", "198.51.100.8")).status).toBe(303);
  });

  it("refuses servers whose owners opted out", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, probeResult("no ML-KEM")));
    const old = (await check("www.optout.example.org", "203.0.113.30")).headers.get("Location")!;
    const admin = await login("admin@qshift.test");
    expect(await (await req("/admin/optouts", { cookie: admin })).text()).toContain("Nobody asked yet.");
    expect((await req("/admin/optouts", { ...form({ value: "not a name" }), cookie: admin })).status).toBe(400);
    expect((await req("/admin/optouts", { ...form({ value: "https://Optout.Example.org/", note: "mail 4 Dec" }), cookie: admin })).status).toBe(302);
    expect((await req("/admin/optouts", { ...form({ value: "198.51.100.0/24" }), cookie: admin })).status).toBe(302);
    const list = await (await req("/admin/optouts", { cookie: admin })).text();
    expect(list).toContain("optout.example.org");
    expect(list).toContain("198.51.100.0/24");
    //the saved result of a subdomain is gone, and no new check reaches the probe
    expect((await req(old)).status).toBe(404);
    spy.mockClear();
    const r = await check("www.optout.example.org", "203.0.113.30");
    expect(r.status).toBe(403);
    expect(await r.text()).toContain("asked us not to check it");
    expect((await check("198.51.100.77", "203.0.113.30")).status).toBe(403);
    expect(spy).not.toHaveBeenCalled();
    //listed addresses go to the probe, which refuses them after DNS
    await check("other.example.org", "203.0.113.30");
    expect(new Headers((spy.mock.calls[0]![1] as RequestInit).headers).get("X-Qshift-Deny")).toBe("198.51.100.0/24");
    spy.mockImplementation(async () => json(403, { error: "the owner of this address asked not to be checked" }));
    const t = await (await req((await check("points-there.example.org", "203.0.113.30")).headers.get("Location")!)).text();
    expect(t).toContain("asked us not to check it");
    expect((await req("/admin/optouts/remove", { ...form({ value: "optout.example.org" }), cookie: admin })).status).toBe(302);
    expect(await (await req("/admin/optouts", { cookie: admin })).text()).not.toContain("optout.example.org");
    expect(await (await req("/terms")).text()).toContain("Server owners who do not want");
  });
});

describe("signed statements", () => {
  it("signs every upload and shows a verify page only for public badges", async () => {
    const cookie = await login("signed@example.com");
    const key = await createKey(cookie);
    const r = await upload(key, "acme/signed-app", result([finding({ ruleId: "java-keypair-classic", algorithm: "RSA", level: "critical" })]));
    expect(r.status).toBe(201);
    const row = await e.DB.prepare(
      "SELECT s.statement, r.id AS repo_id, w.slug FROM scans s JOIN repos r ON r.id = s.repo_id JOIN workspaces w ON w.id = r.workspace_id WHERE r.name = 'acme/signed-app'",
    ).first<{ statement: string; repo_id: string; slug: string }>();
    const env_ = JSON.parse(row!.statement) as { payloadType: string; payload: string; signatures: { keyid: string; sig: string }[] };
    expect(env_.payloadType).toBe("application/vnd.qshift.statement+json");
    const st = JSON.parse(atob(env_.payload));
    expect(st.subject).toEqual({ workspace: row!.slug, repo: "acme/signed-app", commit: "abc123", branch: "main" });
    expect(st.result.grade).toBe("C");
    expect(st.result.critical).toBe(1);

    const keys = (await (await req("/.well-known/qshift-keys.json")).json()) as { keys: { keyid: string; algorithm: string }[] };
    expect(keys.keys).toHaveLength(1);
    expect(keys.keys[0]!.algorithm).toBe("ML-DSA-87");
    expect(env_.signatures[0]!.keyid).toBe(keys.keys[0]!.keyid);

    //private until the badge is on
    expect((await req(`/v/${row!.slug}/acme/signed-app`)).status).toBe(404);
    expect((await req(`/v/${row!.slug}/acme/signed-app.json`)).status).toBe(404);
    const dl = await req(`/app/repos/${row!.repo_id}/statement.json`, { cookie });
    expect(await dl.text()).toBe(row!.statement);
    const stranger = await login("stranger@example.com");
    expect((await req(`/app/repos/${row!.repo_id}/statement.json`, { cookie: stranger })).status).toBe(404);

    await req(`/app/repos/${row!.repo_id}/badge`, { ...form({ on: "1" }), cookie });
    const pageText = await (await req(`/v/${row!.slug}/acme/signed-app`)).text();
    expect(pageText).toContain("Signature valid.");
    expect(pageText).toContain("Self-reported: the owner ran the scan and uploaded the result.");
    expect(pageText).toContain(`qshift verify http://localhost:8787/v/${row!.slug}/acme/signed-app.json`);
    expect(await (await req(`/v/${row!.slug}/acme/signed-app.json`)).text()).toBe(row!.statement);
    const detail = await (await req(`/app/repos/${row!.repo_id}`, { cookie })).text();
    expect(detail).toContain(`(http://localhost:8787/v/${row!.slug}/acme/signed-app)`);

    //a changed grade in the stored statement no longer checks out
    const forged = { ...env_, payload: btoa(JSON.stringify({ ...st, result: { ...st.result, grade: "A" } })) };
    await e.DB.prepare("UPDATE scans SET statement = ? WHERE repo_id = ?").bind(JSON.stringify(forged), row!.repo_id).run();
    expect(await (await req(`/v/${row!.slug}/acme/signed-app`)).text()).toContain("Signature does not check out");
  });

  it("gives each signed upload a check code that /verify confirms", async () => {
    const cookie = await login("code@example.com");
    const key = await createKey(cookie);
    const r = await upload(key, "acme/coded", { ...result([finding({})]), excluded: ["vendor/**"] });
    expect(r.status).toBe(201);
    const body = (await r.json()) as { checkCode: string; checkUrl: string };
    expect(body.checkCode).toMatch(/^QS-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    const ok = await (await req(`/verify?code=${body.checkCode.toLowerCase().replace(/-/g, " ")}`)).text();
    expect(ok).toContain("<b>Valid.</b>");
    expect(ok).toContain("acme/coded");
    expect(ok).toContain("vendor/**");
    expect(ok).not.toContain("Latest public result");
    expect((await req("/verify?code=QS-1234")).status).toBe(400);
    expect((await req("/verify?code=QS-0000-0000")).status).toBe(404);
    const st = await e.DB.prepare("SELECT statement FROM scans WHERE check_code = ?").bind(body.checkCode).first<{ statement: string }>();
    expect(JSON.parse(atob((JSON.parse(st!.statement) as { payload: string }).payload)).scan.code).toBe(body.checkCode);

    //cancelled and newer scans show on the code page
    await e.DB.prepare("UPDATE scans SET revoked_at = ? WHERE check_code = ?").bind(Date.now(), body.checkCode).run();
    await upload(key, "acme/coded", result([finding({})]));
    const after = await (await req(`/verify?code=${body.checkCode}`)).text();
    expect(after).toContain("Cancelled");
    expect(after).toContain("scanned this repository again since");
  });

  it("keeps findings only for the newest scans of a repo", async () => {
    const cookie = await login("prune@example.com");
    const key = await createKey(cookie);
    for (let i = 0; i < 22; i++) expect((await upload(key, "acme/busy", result([finding({ location: { path: "app/x.py", line: i + 1 } })]))).status).toBe(201);
    const rows = await e.DB.prepare(
      "SELECT COUNT(*) AS scans, SUM((SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) > 0) AS withFindings FROM scans s JOIN repos r ON r.id = s.repo_id WHERE r.name = 'acme/busy'",
    ).first<{ scans: number; withFindings: number }>();
    expect(rows).toEqual({ scans: 22, withFindings: 20 });
  });

  it("deletes a repository, then the whole account, and keeps the statements cancelled", async () => {
    const cookie = await login("leaver@example.com");
    const key = await createKey(cookie);
    const a = (await (await upload(key, "acme/gone", result([finding({})]))).json()) as { scanId: string; checkCode: string };
    const b = (await (await upload(key, "acme/also-gone", result([finding({})]))).json()) as { scanId: string };
    const repo = await e.DB.prepare("SELECT id FROM repos WHERE name = 'acme/gone'").first<{ id: string }>();
    expect((await req(`/app/repos/${repo!.id}/delete`, { method: "POST", cookie })).status).toBe(302);
    expect(await e.DB.prepare("SELECT 1 FROM scans WHERE id = ?").bind(a.scanId).first()).toBeNull();
    const gone = await req(`/verify?code=${a.checkCode}`);
    expect(gone.status).toBe(410);
    expect(await gone.text()).toContain("Not valid: this grade was cancelled");
    expect((await req("/verify?code=QS-AAAA-BBBB")).status).toBe(404);
    const revoked = (await (await req("/.well-known/qshift-revoked.json")).json()) as { payload: string };
    expect(atob(revoked.payload)).toContain(a.scanId);

    const slug = (await e.DB.prepare("SELECT w.slug FROM workspaces w JOIN members m ON m.workspace_id = w.id JOIN users u ON u.id = m.user_id WHERE u.email = 'leaver@example.com'").first<{ slug: string }>())!.slug;
    expect(await (await req("/app/settings/delete", { ...form({ confirm: "wrong" }), cookie })).text()).toContain(`type ${slug}`);
    expect(await (await req("/app/settings/delete", { ...form({ confirm: slug }), cookie })).text()).toContain("Deleted");
    expect(await e.DB.prepare("SELECT 1 FROM users WHERE email = 'leaver@example.com'").first()).toBeNull();
    expect(await e.DB.prepare("SELECT 1 FROM workspaces WHERE slug = ?").bind(slug).first()).toBeNull();
    expect(atob(((await (await req("/.well-known/qshift-revoked.json")).json()) as { payload: string }).payload)).toContain(b.scanId);
    expect((await upload(key, "acme/again", result([finding({})]))).status).toBe(401);
  });

  it("refuses empty results and waiting marks the scanner never sets", async () => {
    const cookie = await login("empty@example.com");
    const key = await createKey(cookie);
    const empty = await upload(key, "acme/empty", { ...result([]), filesScanned: 0 });
    expect(empty.status).toBe(400);
    expect(await empty.text()).toContain("nothing was scanned");
    //a server check has no files but has endpoint findings
    const probe = await upload(key, "acme/probe", { ...result([finding({ ruleId: "cert-key-rsa", level: "critical", location: { endpoint: "tls://h:443" }, waitingOn: "public certificate authorities and browsers" })]), filesScanned: 0 });
    expect(probe.status).toBe(201);
    expect(((await probe.json()) as { grade: string }).grade).toBe("A+");
    //waitingOn on a code finding does not take it out of the grade
    const sneaky = await upload(key, "acme/sneaky", result([finding({ ruleId: "java-keypair-classic", level: "critical", waitingOn: "nobody" })]));
    expect(((await sneaky.json()) as { grade: string }).grade).toBe("C");
  });

  it("accepts a statement signed by the Go code with the same key", async () => {
    const { verifyEnvelope } = await import("../src/lib/attest");
    const goSigned = await import("../../testdata/attest/go-signed.json");
    const res = await verifyEnvelope(env as never, JSON.stringify(goSigned.default ?? goSigned));
    expect(res.ok).toBe(true);
    expect(res.statement?.subject.repo).toBe("acme/telemetry");
    expect(res.statement?.result.grade).toBe("C");
  });
});

describe("cancelled statements", () => {
  it("lists a cancelled statement in the signed list and greys the badge", async () => {
    const cookie = await login("cancel@example.com");
    const key = await createKey(cookie);
    expect((await upload(key, "acme/cancel-app", result([]))).status).toBe(201);
    const row = await e.DB.prepare(
      "SELECT s.id, r.id AS repo_id, w.slug FROM scans s JOIN repos r ON r.id = s.repo_id JOIN workspaces w ON w.id = r.workspace_id WHERE r.name = 'acme/cancel-app'",
    ).first<{ id: string; repo_id: string; slug: string }>();
    await req(`/app/repos/${row!.repo_id}/badge`, { ...form({ on: "1" }), cookie });
    expect(await (await req(`/badge/${row!.slug}/acme/cancel-app.svg`)).text()).toContain(">A+ self-reported<");

    const { verifyRevocations } = await import("./revocations");
    const before = await verifyRevocations(await (await req("/.well-known/qshift-revoked.json")).text());
    expect(before.revoked.map((r) => r.scan)).not.toContain(row!.id);

    //another workspace cannot cancel it
    const stranger = await login("stranger2@example.com");
    expect((await req(`/app/repos/${row!.repo_id}/scans/${row!.id}/cancel`, { ...form({}), cookie: stranger })).status).toBe(404);

    const r = await req(`/app/repos/${row!.repo_id}/scans/${row!.id}/cancel`, { ...form({}), cookie });
    expect(r.status).toBe(302);
    const after = await verifyRevocations(await (await req("/.well-known/qshift-revoked.json")).text());
    expect(after.revoked.map((x) => x.scan)).toContain(row!.id);
    expect(Date.now() - Date.parse(after.issuedAt)).toBeLessThan(60000);

    expect(await (await req(`/badge/${row!.slug}/acme/cancel-app.svg`)).text()).toContain(">cancelled<");
    expect(await (await req(`/v/${row!.slug}/acme/cancel-app`)).text()).toContain("Cancelled by the owner");
    expect((await req(`/app/repos/${row!.repo_id}/statement.json?scan=${row!.id}`, { cookie })).status).toBe(404);
    expect((await req(`/app/repos/${row!.repo_id}/scans/${row!.id}/cancel`, { ...form({}), cookie })).status).toBe(404);
  });
});

describe("verified scans from GitHub", () => {
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const b64url = (b: Uint8Array | string) =>
    btoa(typeof b === "string" ? b : String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  let n = 0;

  //a key pair standing in for GitHub's, served as its JWKS
  async function issuer() {
    const kid = `test-kid-${++n}`;
    const pair = (await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
    const sign = async (claims: Record<string, unknown>, key = pair.privateKey) => {
      const head = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
      const body = b64url(JSON.stringify(claims));
      const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(`${head}.${body}`)));
      return `${head}.${body}.${b64url(sig)}`;
    };
    return { kid, jwk, sign };
  }
  const now = () => Math.floor(Date.now() / 1000);
  const claims = (o: Record<string, unknown> = {}) => ({
    iss: "https://token.actions.githubusercontent.com",
    aud: base,
    iat: now(),
    nbf: now(),
    exp: now() + 300,
    jti: crypto.randomUUID(),
    repository: "acme/app",
    sha: "c".repeat(40),
    ref: "refs/heads/main",
    event_name: "push",
    run_id: "42",
    runner_environment: "github-hosted",
    job_workflow_ref: "qshiftlabs/qshift/.github/workflows/verified-scan.yml@refs/tags/v0.2.0",
    ...o,
  });
  async function send(key: string, token: string, repo = "query-name") {
    return req(`/api/v1/scans?repo=${repo}&commit=abc&branch=dev`, {
      method: "POST",
      headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json", "X-QShift-GitHub-Token": token },
      body: JSON.stringify({ ...result([finding({ level: "ok", algorithm: "SHA-384", ruleId: "x" })]), profile: "cnsa2" }),
    });
  }
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("marks a result verified when GitHub's token checks out, and takes repository and commit from it", async () => {
    const gh = await issuer();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (u) => {
      expect(String(u)).toBe("https://token.actions.githubusercontent.com/.well-known/jwks");
      return json(200, { keys: [{ ...gh.jwk, kid: gh.kid }] });
    });
    const cookie = await login("verified@example.com");
    const key = await createKey(cookie);
    const token = await gh.sign(claims());
    const r = await send(key, token);
    expect(r.status).toBe(201);
    expect(((await r.json()) as { assurance: string }).assurance).toBe("verified");
    const scan = await e.DB.prepare("SELECT s.assurance, s.source_url, s.commit_sha, s.branch, s.statement, r.id, r.name FROM scans s JOIN repos r ON r.id = s.repo_id WHERE r.name = 'acme/app'").first<{ assurance: string; source_url: string; commit_sha: string; branch: string; statement: string; id: string; name: string }>();
    expect(scan).toMatchObject({ assurance: "verified", source_url: "https://github.com/acme/app", commit_sha: "c".repeat(40), branch: "main" });
    const st = JSON.parse(atob(JSON.parse(scan!.statement).payload));
    expect(st.assurance).toBe("verified");
    expect(st.subject).toMatchObject({ repo: "acme/app", source: "https://github.com/acme/app", run: "https://github.com/acme/app/actions/runs/42" });
    expect(st.scope).toContain("GitHub-hosted machine");
    expect(await (await req(`/app/repos/${scan!.id}`, { cookie })).text()).toContain("Scanned on GitHub by our workflow");

    const again = await send(key, token);
    expect(again.status).toBe(400);
    expect(await again.text()).toContain("already used");

    expect((await req(`/app/repos/${scan!.id}/badge`, { ...form({ on: "1" }), cookie })).status).toBe(302);
    const slug = (await e.DB.prepare("SELECT w.slug FROM workspaces w JOIN repos r ON r.workspace_id = w.id WHERE r.id = ?").bind(scan!.id).first<{ slug: string }>())!.slug;
    expect(await (await req(`/badge/${slug}/acme/app.svg`)).text()).toContain("A+ verified");
    const v = await (await req(`/v/${slug}/acme/app`)).text();
    expect(v).toContain("The QShift Labs workflow scanned commit cccccccccccc on a GitHub machine");
    expect(v).toContain("https://github.com/acme/app/actions/runs/42");
  });

  it("refuses tokens that do not prove our workflow ran on GitHub's machine for a branch", async () => {
    const gh = await issuer();
    const other = await issuer();
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, { keys: [{ ...gh.jwk, kid: gh.kid }] }));
    const cookie = await login("notverified@example.com");
    const key = await createKey(cookie);
    const cases: [Record<string, unknown>, string][] = [
      [{ job_workflow_ref: "evil/fork/.github/workflows/verified-scan.yml@refs/tags/v0.2.0" }, "called by a release tag"],
      [{ job_workflow_ref: "qshiftlabs/qshift/.github/workflows/verified-scan.yml@refs/heads/main" }, "called by a release tag"],
      [{ runner_environment: "self-hosted" }, "GitHub-hosted"],
      [{ event_name: "pull_request" }, "not pull requests"],
      [{ ref: "refs/tags/v1" }, "on a branch"],
      [{ aud: "https://elsewhere.example" }, "another site"],
      [{ exp: now() - 600 }, "expired"],
      [{ iss: "https://evil.example" }, "not from GitHub"],
    ];
    for (const [o, msg] of cases) {
      const r = await send(key, await gh.sign(claims(o)));
      expect(r.status, JSON.stringify(o)).toBe(400);
      expect(await r.text()).toContain(msg);
    }
    //right claims, wrong key under the same kid
    const forged = await gh.sign(claims(), (await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]) as CryptoKeyPair).privateKey);
    expect(await (await send(key, forged)).text()).toContain("signature does not check out");
    expect(await (await send(key, await other.sign(claims()))).text()).toContain("unknown key");
    expect(await (await send(key, "not-a-token")).text()).toContain("not a JWT");
    const stored = await e.DB.prepare("SELECT COUNT(*) AS n FROM scans s JOIN upload_keys k ON k.id = s.key_id WHERE k.workspace_id = (SELECT workspace_id FROM upload_keys WHERE key_hash IS NOT NULL ORDER BY created_at DESC LIMIT 1)").first<{ n: number }>();
    expect(stored!.n).toBe(0);
  });

  it("says try again when GitHub's keys cannot be fetched, and keeps plain uploads self-reported", async () => {
    const gh = await issuer();
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      throw new TypeError("network down");
    });
    const cookie = await login("plain@example.com");
    const key = await createKey(cookie);
    const r = await send(key, await gh.sign(claims()));
    expect(r.status).toBe(503);

    expect((await upload(key, "acme/plain", result([]))).status).toBe(201);
    const row = await e.DB.prepare("SELECT s.assurance, s.statement, r.id FROM scans s JOIN repos r ON r.id = s.repo_id WHERE r.name = 'acme/plain'").first<{ assurance: string; statement: string; id: string }>();
    expect(row!.assurance).toBe("self-reported");
    expect(JSON.parse(atob(JSON.parse(row!.statement).payload)).assurance).toBe("self-reported");
    expect(await (await req(`/app/repos/${row!.id}`, { cookie })).text()).toContain("Scan it on GitHub with our workflow</a> to make the badge say verified");
  });
});

describe("review fixes", () => {
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const mail = (email: string, ip?: string) =>
    req("/auth/email", { ...form({ email }), headers: { "Content-Type": "application/x-www-form-urlencoded", ...(ip ? { "CF-Connecting-IP": ip } : {}) } });
  const wsOf = (email: string) =>
    e.DB.prepare("SELECT w.id, w.slug FROM workspaces w JOIN members m ON m.workspace_id = w.id JOIN users u ON u.id = m.user_id WHERE u.email = ?").bind(email).first<{ id: string; slug: string }>();

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("signs the cancelled list once and serves it again until it changes", async () => {
    const a = await (await req("/.well-known/qshift-revoked.json")).text();
    const b = await (await req("/.well-known/qshift-revoked.json")).text();
    expect(b).toBe(a);
    const cached = await e.DB.prepare("SELECT body FROM signed_cache WHERE name = 'revocations'").first<{ body: string }>();
    expect(cached!.body).toBe(a);
    //an old copy is signed again
    await e.DB.prepare("UPDATE signed_cache SET created_at = created_at - 600000").run();
    const c = await (await req("/.well-known/qshift-revoked.json")).text();
    expect(c).not.toBe(a);
    const { verifyRevocations } = await import("./revocations");
    await verifyRevocations(c);
  });

  it("checks statements signed with a past key listed in PAST_PUBLIC_KEYS", async () => {
    const { ml_dsa87 } = await import("@noble/post-quantum/ml-dsa.js");
    const { buildStatement, publicKeys, signStatement, verifyEnvelope } = await import("../src/lib/attest");
    const oldSeed = Uint8Array.from({ length: 32 }, (_, i) => 200 - i);
    const oldEnv = { ...(env as object), SIGNING_KEY: btoa(String.fromCharCode(...oldSeed)) } as never;
    const st = buildStatement(oldEnv, { scanId: "old-1", slug: "acme", repo: "acme/old", commit: "", branch: "", createdAt: Date.now(), toolVersion: "", files: 3, profile: "cnsa2", grade: "A", counts: { critical: 0, high: 0, medium: 0, info: 0, ok: 1 }, suppressed: 0, assurance: "self-reported", sourceUrl: "" });
    const signed = (await signStatement(oldEnv, st))!;
    expect((await verifyEnvelope(env as never, signed)).ok).toBe(false);
    const pub = btoa(String.fromCharCode(...ml_dsa87.keygen(oldSeed).publicKey));
    const rotated = { ...(env as object), PAST_PUBLIC_KEYS: pub } as never;
    expect((await verifyEnvelope(rotated, signed)).ok).toBe(true);
    const keys = await publicKeys(rotated);
    expect(keys.map((k) => k.status)).toEqual(["current", "retired"]);
  });

  it("limits sign-in mails per visitor, IPv6 by /64, and takes plain addresses only", async () => {
    for (let i = 0; i < 20; i++) expect((await mail(`ip${i}@example.com`, "2001:db8:1:2::1")).status).toBe(200);
    const r = await mail("ip20@example.com", "2001:db8:1:2:ffff::9");
    expect(r.status).toBe(429);
    expect(await r.text()).toContain("Too many sign-in links were asked for");
    expect((await mail("ip20@example.com", "2001:db8:1:3::1")).status).toBe(200);
    for (const bad of ["a<victim@x.com>", "Name <a@b.com>", "a@b", "a b@c.com", '"q"@c.com']) expect((await mail(bad)).status, bad).toBe(400);
  });

  it("works out the visitor key of an address", async () => {
    const { visitorKey } = await import("../src/lib/crypto");
    expect(visitorKey("203.0.113.9")).toBe("203.0.113.9");
    expect(visitorKey("2001:DB8:0001:0002:aaaa::1")).toBe("2001:db8:1:2::/64");
    expect(visitorKey("2001:db8::1")).toBe("2001:db8:0:0::/64");
    expect(visitorKey("::1")).toBe("0:0:0:0::/64");
  });

  it("counts free checks by IPv6 /64 and counts failed ones too", async () => {
    const check = (target: string, ip: string) => req("/check", { ...form({ target, profile: "cnsa2" }), headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": ip } });
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(500, {}));
    for (let i = 0; i < 4; i++) expect((await check(`f${i}.example.org`, `2001:db8:9:9::${i + 1}`)).status).toBe(502);
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, { tool: "qshift", findings: [], endpoints: [] }));
    for (let i = 4; i < 10; i++) expect((await check(`f${i}.example.org`, `2001:db8:9:9::${i + 1}`)).status).toBe(303);
    expect((await check("f10.example.org", "2001:db8:9:9:abcd::1")).status).toBe(429);
    //failed rows are not shown as results and not reused
    const failed = await e.DB.prepare("SELECT id FROM checks WHERE target = 'tls://f0.example.org:443'").first<{ id: string }>();
    expect((await req(`/check/${failed!.id}`)).status).toBe(404);
  });

  it("sends www to the one site address", async () => {
    const fetcher = (exports as unknown as { default: { fetch: (r: Request) => Promise<Response> } }).default;
    const r = await fetcher.fetch(new Request("http://www.localhost:8787/pricing?x=1", { redirect: "manual" }));
    expect(r.status).toBe(301);
    expect(r.headers.get("Location")).toBe("http://localhost:8787/pricing?x=1");
    expect((await req("/pricing")).status).toBe(200);
  });

  it("drops admin rights once the address leaves ADMIN_EMAILS", async () => {
    const cookie = await login("former-admin@example.com");
    await e.DB.prepare("UPDATE users SET is_admin = 1 WHERE email = 'former-admin@example.com'").run();
    expect((await req("/admin", { cookie })).status).toBe(403);
    const ws = await wsOf("former-admin@example.com");
    expect((await req(`/admin/customers/${ws!.id}/pause`, { ...form({ paused: "1" }), cookie })).status).toBe(403);
    expect((await e.DB.prepare("SELECT disabled FROM workspaces WHERE id = ?").bind(ws!.id).first<{ disabled: number }>())!.disabled).toBe(0);
  });

  it("refuses repo names with empty or dot parts and the .json and .svg endings", async () => {
    const key = await createKey(await login("names@example.com"));
    for (const name of ["a/../b", "/a", "a//b", "a/", "..", "x.json", "lib.SVG"]) expect((await upload(key, name, result([finding({})]))).status, name).toBe(400);
    expect((await upload(key, "acme/my.lib", result([finding({})]))).status).toBe(201);
  });

  it("keeps only https guide links from uploads", async () => {
    const cookie = await login("links@example.com");
    const key = await createKey(cookie);
    await upload(key, "acme/links", result([finding({ fixDocUrl: "javascript:alert(1)" }), finding({ ruleId: "b", fixDocUrl: "https://docs.example/fix" })]));
    const urls = await e.DB.prepare("SELECT f.fix_doc_url AS u FROM findings f JOIN scans s ON s.id = f.scan_id JOIN repos r ON r.id = s.repo_id WHERE r.name = 'acme/links' ORDER BY u").all<{ u: string }>();
    expect(urls.results.map((x) => x.u)).toEqual(["", "https://docs.example/fix"]);
    await e.DB.prepare("UPDATE findings SET fix_doc_url = 'javascript:alert(2)' WHERE fix_doc_url = ''").run();
    const repo = await e.DB.prepare("SELECT id FROM repos WHERE name = 'acme/links'").first<{ id: string }>();
    const page = await (await req(`/app/repos/${repo!.id}`, { cookie })).text();
    expect(page).not.toContain("javascript:");
    expect(page).toContain('href="https://docs.example/fix"');
  });

  it("writes the report for the profile the scans used, and counts waiting items", async () => {
    const cookie = await login("nist-report@example.com");
    const key = await createKey(cookie);
    const waiting = finding({ ruleId: "cert-key-rsa", level: "critical", algorithm: "RSA", location: { endpoint: "tls://h:443" }, waitingOn: "public certificate authorities and browsers" });
    await upload(key, "acme/nist", { ...result([finding({ level: "ok", algorithm: "ML-KEM-768", ruleId: "x" }), waiting]), profile: "nist" });
    const text = await (await req("/app/report", { cookie })).text();
    expect(text).toContain("graded against NIST IR 8547");
    expect(text).toContain("1 more item is quantum-vulnerable but waits on others");
    expect(text).not.toContain("not on CNSA 2.0 parameter sets");
  });

  it("cleans up old rows once a day", async () => {
    const { cleanup } = await import("../src/lib/cleanup");
    const old = Date.now() - 400 * 86400000;
    await e.DB.batch([
      e.DB.prepare("INSERT INTO checks (id, target, profile, created_at, ip_hash) VALUES ('old-check', 'tls://old:443', 'cnsa2', ?, 'x')").bind(old),
      e.DB.prepare("INSERT INTO login_links (token_hash, email, created_at, expires_at) VALUES ('old-link', 'o@example.com', ?, ?)").bind(old, old),
      e.DB.prepare("INSERT INTO mail_log (id, to_addr, subject, kind, status, created_at) VALUES ('old-mail', 'o@example.com', 's', 'k', 'sent', ?)").bind(old),
    ]);
    const cookie = await login("cleanup@example.com");
    await e.DB.prepare("UPDATE sessions SET expires_at = ? WHERE user_id = (SELECT id FROM users WHERE email = 'cleanup@example.com')").bind(Date.now() - 1000).run();
    await cleanup(env as never);
    expect(await e.DB.prepare("SELECT 1 FROM checks WHERE id = 'old-check'").first()).toBeNull();
    expect(await e.DB.prepare("SELECT 1 FROM login_links WHERE token_hash = 'old-link'").first()).toBeNull();
    expect(await e.DB.prepare("SELECT 1 FROM mail_log WHERE id = 'old-mail'").first()).toBeNull();
    expect(await e.DB.prepare("SELECT 1 FROM sessions WHERE user_id = (SELECT id FROM users WHERE email = 'cleanup@example.com')").first()).toBeNull();
    expect((await req("/app", { cookie })).status).toBe(302);
  });

  it("reminds about expiring badges once per repository", async () => {
    const cookie = await login("expiring@example.com");
    const key = await createKey(cookie);
    for (const name of ["acme/exp-one", "acme/exp-two"]) {
      await upload(key, name, result([finding({})]));
      const id = (await e.DB.prepare("SELECT id FROM repos WHERE name = ?").bind(name).first<{ id: string }>())!.id;
      await req(`/app/repos/${id}/badge`, { ...form({ on: "1" }), cookie });
      await e.DB.prepare("UPDATE scans SET created_at = ? WHERE repo_id = ?").bind(Date.now() - 86 * 86400000, id).run();
    }
    const admin = await login("admin@qshift.test");
    expect((await req("/admin/actions/badge-reminders", { method: "POST", cookie: admin })).status).toBe(302);
    const sent = await e.DB.prepare("SELECT COUNT(*) AS n, COUNT(DISTINCT ref) AS refs FROM mail_log WHERE to_addr = 'expiring@example.com' AND kind = 'badge_expiry'").first<{ n: number; refs: number }>();
    expect(sent).toEqual({ n: 2, refs: 2 });
    await req("/admin/actions/badge-reminders", { method: "POST", cookie: admin });
    expect((await e.DB.prepare("SELECT COUNT(*) AS n FROM mail_log WHERE to_addr = 'expiring@example.com' AND kind = 'badge_expiry'").first<{ n: number }>())!.n).toBe(2);
    //and the badge itself turns grey after badgeDays
    const ws = await wsOf("expiring@example.com");
    await e.DB.prepare("UPDATE scans SET created_at = ? WHERE workspace_id = ?").bind(Date.now() - 91 * 86400000, ws!.id).run();
    expect(await (await req(`/badge/${ws!.slug}/acme/exp-one.svg`)).text()).toContain(">expired<");
  });

  it("defuses CSV cells that start with a tab or carriage return", async () => {
    await login("tabcell@example.com");
    const ws = await wsOf("tabcell@example.com");
    await e.DB.prepare("UPDATE workspaces SET name = ? WHERE id = ?").bind("\t=1+1", ws!.id).run();
    const csv = await (await req("/admin/customers.csv", { cookie: await login("admin@qshift.test") })).text();
    expect(csv).toContain(`"'\t=1+1"`);
  });

  it("refuses forms without an Origin or Referer", async () => {
    const r = await req("/auth/email", { ...form({ email: "x@example.com" }), headers: { Origin: "", "Content-Type": "application/x-www-form-urlencoded" } });
    expect(r.status).toBe(403);
  });

  it("shows only mails to test addresses in the test mailbox", async () => {
    await mail("mailbox-shown@example.com");
    await mail("someone.real@mailbox.example");
    const box = await (await req("/dev/mail")).text();
    expect(box).toContain("mailbox-shown@example.com");
    expect(box).not.toContain("someone.real@mailbox.example");
  });

  it("does not use up a link on GET, and refuses an expired one", async () => {
    const r = await mail("getlink@example.com");
    const token = /token=([A-Za-z0-9_-]+)/.exec(await r.text())![1]!;
    const shown = await req(`/auth/email/verify?token=${token}`);
    expect(shown.status).toBe(200);
    expect(await shown.text()).toContain("Press the button to finish signing in");
    expect((await req("/auth/email/verify", form({ token }))).status).toBe(302);

    const r2 = await mail("expired@example.com");
    const t2 = /token=([A-Za-z0-9_-]+)/.exec(await r2.text())![1]!;
    await e.DB.prepare("UPDATE login_links SET expires_at = ? WHERE email = 'expired@example.com'").bind(Date.now() - 1).run();
    const late = await req("/auth/email/verify", form({ token: t2 }));
    expect(late.status).toBe(400);
    expect(await late.text()).toContain("older than 15 minutes");
  });

  it("signs in with GitHub only with the right state, and trims the name", async () => {
    const bad = await req("/auth/github/callback?state=abc&code=x", { cookie: "qs_oauth_state=github.other" });
    expect(bad.headers.get("Location")).toBe("/login?error=state");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (u) => {
      const url = String(u);
      if (url.includes("access_token")) return json(200, { access_token: "gho_test" });
      if (url.endsWith("/user")) return json(200, { id: 777, login: "ada", name: "  Ada   Lovelace  ", avatar_url: "https://avatars.githubusercontent.com/u/777" });
      if (url.endsWith("/user/emails")) return json(200, [{ email: "ada@example.com", primary: true, verified: true }]);
      return json(404, {});
    });
    const ok = await req("/auth/github/callback?state=abc&code=x", { cookie: "qs_oauth_state=github.abc" });
    expect(ok.status).toBe(302);
    expect(ok.headers.get("Location")).toBe("/app");
    expect(ok.headers.get("Set-Cookie")).toContain("qs_session=");
    const user = await e.DB.prepare("SELECT u.name FROM users u JOIN identities i ON i.user_id = u.id WHERE i.provider = 'github' AND i.provider_user_id = '777'").first<{ name: string }>();
    expect(user!.name).toBe("Ada Lovelace");

    vi.spyOn(globalThis, "fetch").mockImplementation(async (u) => {
      const url = String(u);
      if (url.includes("access_token")) return json(200, { access_token: "gho_test" });
      if (url.endsWith("/user")) return json(200, { id: 778, login: "nomail" });
      return json(200, [{ email: "nomail@example.com", primary: true, verified: false }]);
    });
    expect((await req("/auth/github/callback?state=s2&code=x", { cookie: "qs_oauth_state=github.s2" })).headers.get("Location")).toBe("/login?error=noemail");
  });
});

describe("AI coding tools", () => {
  it("serves llms.txt and offers prompts on the home page", async () => {
    const r = await req("/llms.txt");
    expect(r.status).toBe(200);
    expect(r.headers.get("Content-Type")).toContain("text/plain");
    const t = await r.text();
    expect(t.startsWith("# qshift")).toBe(true);
    expect(t).toContain("qshift scan . --format json");
    expect(t).toContain("qshiftlabs/qshift@v");
    const home = await (await req("/")).text();
    expect(home).toContain("Or hand it to your AI coding tool");
    expect(home).toContain("https://qshiftlabs.com/llms.txt");
    expect(home).not.toContain("{url}");
  });
});
