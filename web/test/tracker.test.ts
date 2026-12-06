import { exports } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { trackedProjects } from "../src/lib/tracker";

const base = "http://localhost:8787";

async function req(path: string, init: RequestInit = {}): Promise<Response> {
  return (exports as unknown as { default: { fetch: (r: Request) => Promise<Response> } }).default.fetch(new Request(base + path, { ...init, redirect: "manual" }));
}

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const b64url = (b: Uint8Array | string) =>
  btoa(typeof b === "string" ? b : String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

//a key pair standing in for GitHub's, served as its JWKS
async function issuer() {
  const kid = `tracker-kid-${crypto.randomUUID()}`;
  const pair = (await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  vi.spyOn(globalThis, "fetch").mockImplementation(async () => json(200, { keys: [{ ...jwk, kid }] }));
  return async (claims: Record<string, unknown>) => {
    const head = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
    const body = b64url(JSON.stringify(claims));
    const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, new TextEncoder().encode(`${head}.${body}`)));
    return `${head}.${body}.${b64url(sig)}`;
  };
}

const now = () => Math.floor(Date.now() / 1000);
const claims = (o: Record<string, unknown> = {}) => ({
  iss: "https://token.actions.githubusercontent.com",
  aud: base,
  iat: now(),
  nbf: now(),
  exp: now() + 300,
  jti: crypto.randomUUID(),
  repository: "qshiftlabs/qshift",
  sha: "d".repeat(40),
  ref: "refs/heads/main",
  event_name: "schedule",
  runner_environment: "github-hosted",
  job_workflow_ref: "qshiftlabs/qshift/.github/workflows/tracker.yml@refs/heads/main",
  ...o,
});

const finding = (o: Record<string, unknown>) => ({ kind: "source", location: { path: "src/key.cpp", line: 10 }, description: "found", fix: "replace", ...o });
const result = (findings: unknown[], o: Record<string, unknown> = {}) => ({ tool: "qshift", version: "0.2.0", profile: "cnsa2", filesScanned: 900, languages: ["cpp", "python"], findings, ...o });
const sha = "a1".repeat(20);

const send = (token: string, body: unknown, project = "bitcoin/bitcoin", commit = sha) =>
  req(`/api/v1/tracker?project=${encodeURIComponent(project)}&commit=${commit}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-QShift-GitHub-Token": token },
    body: JSON.stringify(body),
  });

afterEach(() => {
  vi.restoreAllMocks();
});

describe("open-source tracker", () => {
  it("lists every project only once", () => {
    const repos = trackedProjects.map((p) => p.repo.toLowerCase());
    expect(new Set(repos).size).toBe(repos.length);
    expect(repos.every((r) => /^[a-z0-9._-]+\/[a-z0-9._-]+$/.test(r))).toBe(true);
  });

  it("takes a result from the tracker workflow, grades it and shows it", async () => {
    const sign = await issuer();
    const body = result([
      finding({ ruleId: "cpp-secp256k1", level: "critical", algorithm: "ECDSA secp256k1", primitive: "signature" }),
      finding({ ruleId: "cpp-secp256k1", level: "critical", algorithm: "ECDSA secp256k1", primitive: "signature", location: { path: "src/pubkey.cpp", line: 77 } }),
      finding({ ruleId: "cpp-ecdh", level: "critical", algorithm: "ECDH", primitive: "key-agreement", location: { path: "src/net/<x>.cpp", line: 3 } }),
      finding({ ruleId: "cpp-sha1", level: "high", algorithm: "SHA-1", primitive: "hash", suppressed: true }),
      finding({ ruleId: "cpp-sha256", level: "ok", algorithm: "SHA-384", primitive: "hash" }),
    ]);
    const r = await send(await sign(claims()), body);
    expect(r.status).toBe(201);
    expect(await r.json()).toEqual({ grade: "C" });

    const list = await (await req("/open-source")).text();
    expect(list).toContain('href="/open-source/bitcoin/bitcoin"');
    expect(list).toContain("Bitcoin Core");
    expect(list).toContain("waiting for its first scan");

    const page = await req("/open-source/bitcoin/bitcoin");
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain(`https://github.com/bitcoin/bitcoin/blob/${sha}/src/pubkey.cpp#L77`);
    expect(text).toContain("src/net/&lt;x&gt;.cpp");
    expect(text).not.toContain("src/net/<x>.cpp");
    expect(text.indexOf("2. Protect data in transit")).toBeLessThan(text.indexOf("3. Move signatures"));
    expect(text).toContain("1 accepted in the project");
    //link previews (Telegram, Slack, X) show the grade
    expect(text).toContain('<meta property="og:image" content="https://qshiftlabs.com/og/grade-C.png">');
    expect(text).toContain('<meta property="og:url" content="https://qshiftlabs.com/open-source/bitcoin/bitcoin">');
    expect(text).toMatch(/<meta property="og:description" content="Bitcoin Core gets post-quantum readiness grade C against CNSA 2\.0: \d+ weak today, 3 quantum-vulnerable/);
    expect(text).toContain('<meta name="twitter:card" content="summary_large_image">');
    expect(text).not.toMatch(/certified|compliant|quantum.safe/i);

    const data = (await (await req("/open-source.json")).json()) as { projects: { repo: string; grade: string | null; quantumVulnerable?: number }[] };
    expect(data.projects.find((p) => p.repo === "bitcoin/bitcoin")).toMatchObject({ grade: "C", quantumVulnerable: 3 });
    expect(data.projects.find((p) => p.repo === "curl/curl")?.grade).toBeNull();

    //badges and data for other sites
    const badge = await req("/open-source/Bitcoin/bitcoin/badge.svg");
    expect(badge.status).toBe(200);
    expect(badge.headers.get("Content-Type")).toContain("image/svg+xml");
    expect(badge.headers.get("Access-Control-Allow-Origin")).toBe("*");
    const svg = await badge.text();
    expect(svg).toContain(">C</text>");
    expect(svg).toContain("#B7700A");
    expect(svg).toContain("against CNSA 2.0, scanned");
    const icon = await (await req("/open-source/bitcoin/bitcoin/badge.svg?style=icon")).text();
    expect(icon).toContain('width="20"');
    expect(icon).not.toContain("PQC readiness</text>");
    expect(await (await req("/open-source/curl/curl/badge.svg")).text()).toContain(">not scanned</text>");
    expect((await req("/open-source/nobody/nothing/badge.svg")).status).toBe(404);
    const one = await req("/api/v1/projects/bitcoin/Bitcoin");
    expect(one.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(await one.json()).toMatchObject({ repo: "bitcoin/bitcoin", grade: "C", quantumVulnerable: 3, badge: `${base}/open-source/bitcoin/bitcoin/badge.svg`, recentGrades: ["C"] });
    const missing = await req("/api/v1/projects/nobody/nothing");
    expect(missing.status).toBe(404);
    expect(await missing.json()).toMatchObject({ error: "not tracked" });
    const all = (await (await req("/api/v1/projects")).json()) as { projects: { repo: string; icon: string }[] };
    expect(all.projects.length).toBe(trackedProjects.length);
    expect(all.projects.find((p) => p.repo === "bitcoin/bitcoin")?.icon).toBe(`${base}/open-source/bitcoin/bitcoin/badge.svg?style=icon`);
    expect((await req("/badges")).headers.get("Location")).toBe("/api");
    const coin = (await (await req("/api/v1/coins/btc")).json()) as Record<string, unknown>;
    expect(coin).toMatchObject({ symbol: "BTC", coingecko: "bitcoin", grade: "C", mainClient: "bitcoin/bitcoin", badge: `${base}/coins/BTC/badge.svg` });
    expect(((await (await req("/api/v1/coins/bitcoin")).json()) as { symbol: string }).symbol).toBe("BTC");
    const some = (await (await req("/api/v1/coins?ids=BTC,ETH,NOPE")).json()) as { coins: { symbol: string; grade: string | null; clients: unknown[] }[]; notTracked: string[] };
    expect(some.coins.map((x) => x.symbol)).toEqual(["BTC", "ETH"]);
    expect(some.coins[1]?.grade).toBeNull();
    expect(some.coins[1]?.clients.length).toBeGreaterThan(1);
    expect(some.notTracked).toEqual(["NOPE"]);
    expect((await req(`/api/v1/coins?ids=${Array(101).fill("BTC").join(",")}`)).status).toBe(400);
    expect((await req("/api/v1/coins/NOPE")).status).toBe(404);
    const coinSvg = await (await req("/coins/BTC/badge.svg")).text();
    expect(coinSvg).toContain("PQC readiness of Bitcoin (BTC): grade C");
    expect((await req("/coins/NOPE/badge.svg")).status).toBe(404);
    const docs = await (await req("/api")).text();
    expect(docs).toContain("/api/v1/coins?ids=BTC,ETH,solana");
    expect(docs).toContain("/api/v1/projects/OWNER/REPO");
    expect(docs).toContain("/api/v1/check?target=example.com");
    expect(docs).toContain("/api/v1/deadlines?place=EU,DE");
    const dbs = (await (await req("/api/v1/projects?category=databases")).json()) as { projects: { category: string }[] };
    expect(dbs.projects.length).toBeGreaterThan(0);
    expect(dbs.projects.every((p) => p.category === "data")).toBe(true);
    expect((await req("/api/v1/projects?category=nope")).status).toBe(400);
    expect(((await (await req("/api/v1/deadlines?place=EU")).json()) as { count: number }).count).toBeGreaterThan(0);
    expect(((await (await req("/api/v1/top-sites")).json()) as { months: unknown[] }).months).toEqual([]);
    expect(docs).toContain("https://qshiftlabs.com/coins/BTC/badge.svg?style=icon");
    expect(docs).not.toMatch(/certified|compliant|quantum.safe/i);
    expect(text).toContain("Badge for this project");

    //a rescan of the same commit replaces it without a second history row
    expect((await send(await sign(claims()), result([finding({ ruleId: "cpp-md5", level: "high", algorithm: "MD5", primitive: "hash" })]), "Bitcoin/Bitcoin")).status).toBe(201);
    const same = await (await req("/open-source/bitcoin/bitcoin")).text();
    expect(same).not.toContain("Earlier scans");
    expect(same).not.toContain("src/pubkey.cpp");
    //a scan of a newer commit adds to the history
    expect((await send(await sign(claims()), result([finding({ ruleId: "cpp-md5", level: "high", algorithm: "MD5", primitive: "hash" })]), "bitcoin/bitcoin", "e5".repeat(20))).status).toBe(201);
    expect(await (await req("/open-source/bitcoin/bitcoin")).text()).toContain("Earlier scans");
  });

  it("refuses results from anything but the tracker workflow on main", async () => {
    const sign = await issuer();
    const body = result([finding({ ruleId: "x", level: "ok", algorithm: "SHA-384" })]);
    const cases: [Record<string, unknown>, string][] = [
      [{ job_workflow_ref: "qshiftlabs/qshift/.github/workflows/tracker.yml@refs/heads/feature" }, "tracker workflow"],
      [{ job_workflow_ref: "evil/fork/.github/workflows/tracker.yml@refs/heads/main" }, "tracker workflow"],
      [{ runner_environment: "self-hosted" }, "GitHub-hosted"],
      [{ event_name: "pull_request" }, "scheduled and manual"],
      [{ aud: "https://elsewhere.example" }, "another site"],
    ];
    for (const [o, msg] of cases) {
      const r = await send(await sign(claims(o)), body);
      expect(r.status).toBe(401);
      expect(((await r.json()) as { error: string }).error).toContain(msg);
    }
    expect((await req("/api/v1/tracker?project=bitcoin/bitcoin", { method: "POST", body: "{}" })).status).toBe(401);
  });

  it("takes only listed projects, full commit hashes, real results and each token once", async () => {
    const sign = await issuer();
    const body = result([finding({ ruleId: "x", level: "ok", algorithm: "SHA-384" })]);
    expect((await send(await sign(claims()), body, "someone/else")).status).toBe(400);
    expect((await send(await sign(claims()), body, "curl/curl", "abc")).status).toBe(400);
    expect((await send(await sign(claims()), result([], { filesScanned: 0 }), "curl/curl")).status).toBe(400);
    const token = await sign(claims());
    expect((await send(token, body, "curl/curl")).status).toBe(201);
    const twice = await send(token, body, "curl/curl");
    expect(twice.status).toBe(400);
    expect(((await twice.json()) as { error: string }).error).toContain("already used");
  });

  it("takes the preview image of the latest scanned commit only and uses it on the project page", async () => {
    const sign = await issuer();
    const commit = "b2".repeat(20);
    expect((await send(await sign(claims()), result([finding({ ruleId: "c-openssl-rsa", level: "critical", algorithm: "RSA", primitive: "signature" })]), "nginx/nginx", commit)).status).toBe(201);
    const png = new Uint8Array(200);
    png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const card = async (body: Uint8Array, c = commit, project = "nginx/nginx") =>
      req(`/api/v1/tracker/card?project=${encodeURIComponent(project)}&commit=${c}`, { method: "POST", headers: { "Content-Type": "image/png", "X-QShift-GitHub-Token": await sign(claims()) }, body });

    expect((await card(png, "c3".repeat(20))).status).toBe(400);
    expect((await card(new TextEncoder().encode("<svg>".repeat(40)))).status).toBe(400);
    expect((await card(png, commit, "someone/else")).status).toBe(400);
    expect((await req(`/api/v1/tracker/card?project=nginx/nginx&commit=${commit}`, { method: "POST", body: png })).status).toBe(401);
    expect((await card(png)).status).toBe(201);

    const got = await req("/open-source/nginx/nginx/card.png");
    expect(got.status).toBe(200);
    expect(got.headers.get("Content-Type")).toBe("image/png");
    expect(new Uint8Array(await got.arrayBuffer())).toEqual(png);
    const text = await (await req("/open-source/nginx/nginx")).text();
    expect(text).toContain(`<meta property="og:image" content="https://qshiftlabs.com/open-source/nginx/nginx/card.png?c=${commit.slice(0, 10)}">`);
    expect(text).toContain('<meta property="og:image:alt" content="nginx: post-quantum readiness grade C">');

    //a newer scan without its own image falls back to the grade image
    expect((await send(await sign(claims()), result([finding({ ruleId: "c-openssl-rsa", level: "critical", algorithm: "RSA", primitive: "signature" })]), "nginx/nginx", "d4".repeat(20))).status).toBe(201);
    expect(await (await req("/open-source/nginx/nginx")).text()).toContain('<meta property="og:image" content="https://qshiftlabs.com/og/grade-C.png">');
    expect((await req("/open-source/curl/curl/card.png")).status).toBe(404);
  });

  it("lists the changes that raise the grade most, in order", async () => {
    const { improveSteps, projectOf } = await import("../src/lib/tracker");
    const g = (level: string, algorithm: string, count: number, priority: string | null, paths: string[]) => ({ rule: algorithm, level, priority, algorithm, description: "", fix: `fix ${algorithm}`, count, places: paths.map((path) => ({ path, line: 1 })) });
    const row = { critical: 20, high: 2, medium: 6, ok: 0, waiting: 0, suppressed: 0 } as never;
    const steps = improveSteps(projectOf("Nexusoft/LLL-TAO")!, row, [
      g("high", "SHA-1", 2, "now", ["src/LLC/x509_cert.cpp", "src/LLC/x509_cert.cpp"]),
      g("critical", "RSA", 4, "signatures", ["src/LLC/x509_cert.cpp"]),
      g("critical", "ECDSA", 16, "signatures", ["src/LLC/eckey.cpp", "src/LLC/eckey.cpp", "src/TAO/a.cpp"]),
      g("medium", "Falcon", 6, "tidy", ["src/LLC/flkey.cpp"]),
    ] as never);
    expect(steps.map((s) => [s.title, s.count, s.from, s.to, s.where, s.protocolBound])).toEqual([
      ["Fix what is weak today: SHA-1", 2, "D", "C", "src/LLC/", false],
      ["Replace ECDSA", 16, "C", "C", "src/LLC/", true],
      ["Replace RSA", 4, "C", "B", "src/LLC/", false],
    ]);
  });

  it("shows the grades that moved since the scan a week before", async () => {
    const sign = await issuer();
    const env = (await import("cloudflare:workers")).env as unknown as { DB: D1Database };
    const crit = finding({ ruleId: "c-openssl-rsa", level: "critical", algorithm: "RSA", primitive: "signature" });
    const weak = finding({ ruleId: "c-openssl-md5", level: "high", algorithm: "MD5", primitive: "hash" });
    expect((await send(await sign(claims()), result([crit]), "caddyserver/caddy", "f6".repeat(20))).status).toBe(201);
    expect((await send(await sign(claims()), result([crit]), "traefik/traefik", "f7".repeat(20))).status).toBe(201);
    //nothing a week old yet: no panel
    expect(await (await req("/open-source")).text()).not.toContain("Since last week");
    await env.DB.prepare("UPDATE tracker_history SET scanned_at = scanned_at - 8 * 86400000 WHERE project IN ('caddyserver/caddy', 'traefik/traefik')").run();
    expect((await send(await sign(claims()), result([crit, weak], { version: "0.2.4" }), "caddyserver/caddy", "f8".repeat(20))).status).toBe(201);
    expect((await send(await sign(claims()), result([crit]), "traefik/traefik", "f9".repeat(20))).status).toBe(201);
    const text = await (await req("/open-source")).text();
    expect(text).toContain("Since last week");
    expect(text).toMatch(/title="Grade C">C<\/span> to <span class="pill gD" title="Grade D">D<\/span><\/span><a href="\/open-source\/caddyserver\/caddy">Caddy<\/a><span class="muted small">after new scanner rules/);
    expect(text).not.toContain('<a href="/open-source/traefik/traefik">Traefik</a><span');
    const data = (await (await req("/open-source.json")).json()) as { projects: { repo: string; sinceLastWeek?: unknown }[] };
    expect(data.projects.find((p) => p.repo === "caddyserver/caddy")?.sinceLastWeek).toEqual({ from: "C", to: "D", newScannerRules: true });
  });

  it("has a page per category with what its projects have in common", async () => {
    const sign = await issuer();
    const rsa = finding({ ruleId: "c-openssl-rsa", level: "critical", algorithm: "RSA", primitive: "signature" });
    const md5 = finding({ ruleId: "c-openssl-md5", level: "high", algorithm: "MD5/SHA-1", primitive: "hash" });
    expect((await send(await sign(claims()), result([rsa, md5]), "postgres/postgres", "a7".repeat(20))).status).toBe(201);
    expect((await send(await sign(claims()), result([rsa]), "redis/redis", "a8".repeat(20))).status).toBe(201);
    const r = await req("/open-source/databases");
    expect(r.status).toBe(200);
    const text = await r.text();
    expect(text).toContain("post-quantum readiness of databases");
    expect(text).toMatch(/<li><span>RSA<\/span><span class="meter warn"><span class="meter-n"><b>2<\/b><span class="muted">of 2<\/span>/);
    expect(text).toMatch(/<li><span>MD5<\/span><span class="meter bad"><span class="meter-n"><b>1<\/b><span class="muted">of 2<\/span>/);
    expect(text).toContain('href="/open-source/postgres/postgres"');
    expect(text).not.toContain('href="/open-source/bitcoin/bitcoin"');
    expect(text).toMatch(/<meta name="description" content="qshift grades 2 of 8 open-source databases against CNSA 2.0: 1 at C, 1 at D\. 1 of them use/);
    expect((await req("/open-source/nothing-here")).status).toBe(404);
    expect(await (await req("/open-source")).text()).toContain('<a href="/open-source/databases">Databases</a>');
    expect(await (await req("/sitemap.xml")).text()).toContain("<loc>https://qshiftlabs.com/open-source/blockchains</loc>");
  });

  it("mails followers once when the grade changes, after they confirmed, and stops on the link", async () => {
    const sign = await issuer();
    const env = (await import("cloudflare:workers")).env as unknown as { DB: D1Database };
    const { sendTrackerAlerts } = await import("../src/lib/follow");
    const form = (o: Record<string, string>) => ({ method: "POST", headers: { Origin: base, "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(o).toString() });
    const crit = finding({ ruleId: "c-openssl-rsa", level: "critical", algorithm: "RSA", primitive: "signature" });
    const weak = finding({ ruleId: "c-openssl-md5", level: "high", algorithm: "MD5", primitive: "hash" });
    expect((await send(await sign(claims()), result([crit]), "etcd-io/etcd", "b1".repeat(20))).status).toBe(201);
    expect(await (await req("/open-source/etcd-io/etcd")).text()).toContain('action="/open-source/etcd-io/etcd/follow"');

    expect((await req("/open-source/etcd-io/etcd/follow", form({ email: "not an address" }))).status).toBe(400);
    const r = await req("/open-source/etcd-io/etcd/follow", form({ email: "Fan@Example.com" }));
    expect(r.status).toBe(200);
    expect(await r.text()).toContain("If fan@example.com does not follow etcd yet, a confirm link is on its way");
    const f = await env.DB.prepare("SELECT id, confirmed_at FROM tracker_follows WHERE email = 'fan@example.com'").first<{ id: string; confirmed_at: number | null }>();
    expect(f?.confirmed_at).toBeNull();
    const confirmMail = await env.DB.prepare("SELECT subject FROM mail_log WHERE to_addr = 'fan@example.com' AND kind = 'follow'").first<{ subject: string }>();
    expect(confirmMail?.subject).toBe("Confirm: mail me when etcd changes grade");

    //not confirmed yet: a change sends nothing
    expect((await send(await sign(claims()), result([crit, weak]), "etcd-io/etcd", "b2".repeat(20))).status).toBe(201);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM tracker_alerts").first<{ n: number }>()).toEqual({ n: 0 });

    expect(await (await req(`/open-source/follow/${f!.id}`)).text()).toContain(`action="/open-source/follow/${f!.id}"`);
    expect(await (await req(`/open-source/follow/${f!.id}`, form({}))).text()).toContain("You will get a mail when the grade of etcd changes");
    expect(await (await req("/open-source/etcd-io/etcd/follow", form({ email: "fan@example.com" }))).text()).toContain("If fan@example.com does not follow etcd yet");
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM mail_log WHERE to_addr = 'fan@example.com' AND kind = 'follow'").first<{ n: number }>()).toEqual({ n: 1 });

    //D back to C with a newer scanner: one mail, marked as new rules, with a one-click stop header
    expect((await send(await sign(claims()), result([crit], { version: "0.9.0" }), "etcd-io/etcd", "b3".repeat(20))).status).toBe(201);
    //same grade again: no new mail
    expect((await send(await sign(claims()), result([crit], { version: "0.9.0" }), "etcd-io/etcd", "b4".repeat(20))).status).toBe(201);
    await sendTrackerAlerts(env as never);
    const alerts = await env.DB.prepare("SELECT from_grade, to_grade, new_rules, sent_at FROM tracker_alerts").all<{ from_grade: string; to_grade: string; new_rules: string; sent_at: number | null }>();
    expect(alerts.results.map((a) => [a.from_grade, a.to_grade, a.new_rules, a.sent_at !== null])).toEqual([["D", "C", "0.9.0", true]]);
    const mail = await env.DB.prepare("SELECT subject FROM mail_log WHERE to_addr = 'fan@example.com' AND kind = 'follow-alert'").all<{ subject: string }>();
    expect(mail.results.map((m) => m.subject)).toEqual(["etcd: post-quantum grade D to C"]);
    expect(await sendTrackerAlerts(env as never)).toBe(0);

    //one-click stop from the mail client, without a form origin
    expect((await req(`/api/v1/follow/${f!.id}/stop`, { method: "POST", body: "List-Unsubscribe=One-Click" })).status).toBe(200);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM tracker_follows").first<{ n: number }>()).toEqual({ n: 0 });
    expect(await (await req(`/open-source/follow/${f!.id}/stop`)).text()).toContain("no longer gets mails");
  });

  it("keeps a project in the weekly trend when it is rescanned at the same commit", async () => {
    const env = (await import("cloudflare:workers")).env as unknown as { DB: D1Database };
    const { loadTracker, weeklyShare } = await import("../src/lib/tracker");
    const day = 86400000;
    const now = Date.UTC(2031, 0, 10);
    const hist = (at: number) =>
      env.DB.prepare("INSERT INTO tracker_history (project, scanned_at, commit_sha, grade, critical, high, tool_version) VALUES (?, ?, ?, ?, ?, ?, ?)").bind("curl/curl", at, "e".repeat(40), "A", 0, 0, "0.2.6");
    await env.DB.batch([hist(now - 30 * day), hist(now - 16 * day), hist(now - 2 * day)]);
    const curl = (await loadTracker(env as never)).find((e) => e.repo === "curl/curl")!;
    const mine = curl.scans.filter((x) => x.at >= now - 31 * day);
    expect(mine).toEqual([{ at: now - 30 * day, grade: "A" }]);
    expect(weeklyShare([curl], now, 4).length).toBe(4);
  });

  it("sends the weekly summary only to those who asked, only about projects that moved, once a week", async () => {
    const env = (await import("cloudflare:workers")).env as unknown as { DB: D1Database };
    const { sendWeeklySummaries } = await import("../src/lib/follow");
    const day = 86400000;
    let tue = Date.UTC(2027, 0, 1, 3);
    while (new Date(tue).getUTCDay() !== 2) tue += day;
    const monday = tue - day + 3600000;
    const hist = (project: string, at: number, grade: string, high: number, critical: number, version: string) =>
      env.DB.prepare("INSERT INTO tracker_history (project, scanned_at, commit_sha, grade, critical, high, tool_version) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(project, at, "c".repeat(40), grade, critical, high, version);
    await env.DB.batch([
      hist("mysql/mysql-server", monday - 7 * day, "D", 96, 68, "0.2.4"),
      hist("mysql/mysql-server", monday, "D", 37, 68, "0.2.6"),
      hist("curl/curl", monday - 7 * day, "D", 6, 10, "0.2.6"),
      hist("curl/curl", monday, "D", 6, 10, "0.2.6"),
      hist("bitcoin/bitcoin", monday - 7 * day, "C", 0, 254, "0.2.6"),
      hist("bitcoin/bitcoin", monday, "C", 0, 255, "0.2.6"),
    ]);
    const follow = (id: string, email: string, project: string, weekly: number, confirmed: number | null) =>
      env.DB.prepare("INSERT INTO tracker_follows (id, email, project, created_at, confirmed_at, weekly) VALUES (?, ?, ?, ?, ?, ?)").bind(id, email, project, monday - 30 * day, confirmed, weekly);
    await env.DB.batch([
      follow("w".repeat(43), "weekly@example.com", "mysql/mysql-server", 1, monday - 20 * day),
      follow("v".repeat(43), "weekly@example.com", "curl/curl", 1, monday - 20 * day),
      follow("u".repeat(43), "weekly@example.com", "bitcoin/bitcoin", 1, monday - 20 * day),
      follow("n".repeat(43), "gradeonly@example.com", "mysql/mysql-server", 0, monday - 20 * day),
      follow("q".repeat(43), "quiet@example.com", "curl/curl", 1, monday - 20 * day),
      follow("x".repeat(43), "unconfirmed@example.com", "mysql/mysql-server", 1, null),
    ]);

    expect(await sendWeeklySummaries(env as never, monday + 3 * 3600000)).toBe(0);
    expect(await sendWeeklySummaries(env as never, tue)).toBe(1);
    const mails = await env.DB.prepare("SELECT to_addr, subject, body FROM mail_log WHERE kind = 'follow-weekly'").all<{ to_addr: string; subject: string; body: string }>();
    expect(mails.results.map((m) => [m.to_addr, m.subject])).toEqual([["weekly@example.com", "Since last week: 2 projects you follow changed"]]);
    const body = mails.results[0]!.body;
    expect(body).toContain("Bitcoin Core: grade C, weak today 0, quantum-vulnerable 254 to 255");
    expect(body).toContain("MySQL: grade D, weak today 96 to 37, quantum-vulnerable 68 (new scanner rules in qshift 0.2.6, not only the project's code)");
    expect(body).not.toContain("curl");
    //later the same day and on the catch-up day: nothing more
    expect(await sendWeeklySummaries(env as never, tue + 3600000)).toBe(0);
    expect(await sendWeeklySummaries(env as never, tue + day)).toBe(0);

    //stop from the mail turns the summary off for every project of the address, the follows stay
    expect((await req(`/api/v1/follow/${"v".repeat(43)}/weekly-stop`, { method: "POST", body: "List-Unsubscribe=One-Click" })).status).toBe(200);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM tracker_follows WHERE email = 'weekly@example.com' AND weekly = 0").first<{ n: number }>()).toEqual({ n: 3 });
    expect(await (await req(`/open-source/follow/${"q".repeat(43)}/weekly`)).text()).toContain(`action="/open-source/follow/${"q".repeat(43)}/weekly"`);
  });

  it("asks for the weekly summary with a box on the follow form", async () => {
    const env = (await import("cloudflare:workers")).env as unknown as { DB: D1Database };
    const form = (o: Record<string, string>) => ({ method: "POST", headers: { Origin: base, "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(o).toString() });
    expect(await (await req("/open-source/etcd-io/etcd")).text()).toContain('name="weekly" value="1"');
    expect((await req("/open-source/etcd-io/etcd/follow", form({ email: "box@example.com", weekly: "1" }))).status).toBe(200);
    expect((await req("/open-source/curl/curl/follow", form({ email: "box@example.com" }))).status).toBe(200);
    const rows = await env.DB.prepare("SELECT id, project, weekly FROM tracker_follows WHERE email = 'box@example.com' ORDER BY project").all<{ id: string; project: string; weekly: number }>();
    expect(rows.results.map((r) => [r.project, r.weekly])).toEqual([["curl/curl", 0], ["etcd-io/etcd", 1]]);
    const mail = await env.DB.prepare("SELECT body FROM mail_log WHERE to_addr = 'box@example.com' AND ref = 'etcd-io/etcd'").first<{ body: string }>();
    expect(mail?.body).toContain("and a short weekly summary when something in it changed");
    const etcd = rows.results.find((r) => r.project === "etcd-io/etcd")!;
    expect(await (await req(`/open-source/follow/${etcd.id}`, form({}))).text()).toContain("and a short summary in weeks when something in it changed");
  });

  it("builds the grade mail with what changed and the stop links", async () => {
    const { alertMail } = await import("../src/lib/follow");
    const m = alertMail({ APP_URL: "https://qshiftlabs.com" } as never, { email: "a@b.co", follow_id: "x".repeat(43), project: "bitcoin/bitcoin", from_grade: "C", to_grade: "D", new_rules: "" })!;
    expect(m.subject).toBe("Bitcoin Core: post-quantum grade C to D");
    expect(m.text).toContain("The weekly scan found a change in the project's code.");
    expect(m.text).toContain(`Stop these mails: https://qshiftlabs.com/open-source/follow/${"x".repeat(43)}/stop`);
    expect(m.unsubscribe).toBe(`https://qshiftlabs.com/api/v1/follow/${"x".repeat(43)}/stop`);
  });

  it("does not grade private keys committed to a public repository", async () => {
    const sign = await issuer();
    const key = finding({ ruleId: "key-private-in-repo", level: "high", algorithm: "RSA", primitive: "key", location: { path: "x509/static/server.pem", line: 1 } });
    const crit = finding({ ruleId: "c-openssl-rsa", level: "critical", algorithm: "RSA", primitive: "signature" });
    const r = await send(await sign(claims()), result([key, crit]), "mongodb/mongo", "c9".repeat(20));
    expect(await r.json()).toEqual({ grade: "C" });
    expect(await (await req("/open-source/mongodb/mongo")).text()).not.toContain("x509/static/server.pem");
  });

  it("takes preview images for the whole list and the category pages", async () => {
    const sign = await issuer();
    const png = new Uint8Array(200);
    png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const up = async (category: string) => req(`/api/v1/tracker/card?category=${category}`, { method: "POST", headers: { "Content-Type": "image/png", "X-QShift-GitHub-Token": await sign(claims()) }, body: png });
    expect((await up("nope")).status).toBe(400);
    expect((await req("/open-source/card.png")).status).toBe(404);
    expect((await up("all")).status).toBe(201);
    expect((await up("data")).status).toBe(201);
    expect((await req("/open-source/card.png")).headers.get("Content-Type")).toBe("image/png");
    expect((await req("/open-source/databases/card.png")).status).toBe(200);
    expect((await req("/open-source/blockchains/card.png")).status).toBe(404);
    expect(await (await req("/open-source")).text()).toMatch(/<meta property="og:image" content="https:\/\/qshiftlabs.com\/open-source\/card.png\?v=\d+">/);
    expect(await (await req("/open-source/databases")).text()).toMatch(/<meta property="og:image" content="https:\/\/qshiftlabs.com\/open-source\/databases\/card.png\?v=\d+">/);
    const data = (await (await req("/open-source.json")).json()) as { categories: { id: string; slug: string }[] };
    expect(data.categories.find((c) => c.id === "data")?.slug).toBe("databases");
  });

  it("sums up what the scans show across all projects", async () => {
    const sign = await issuer();
    const crit = finding({ ruleId: "c-openssl-rsa", level: "critical", algorithm: "RSA", primitive: "signature" });
    const pq = finding({ ruleId: "c-openssl-pq-below-cnsa2", level: "medium", algorithm: "ML-KEM-768", primitive: "key-agreement" });
    const md5 = finding({ ruleId: "c-openssl-md5", level: "high", algorithm: "MD5", primitive: "hash" });
    expect((await send(await sign(claims()), result([crit, pq]), "openssh/openssh-portable", "d1".repeat(20))).status).toBe(201);
    expect((await send(await sign(claims()), result([crit, md5]), "curl/curl", "d2".repeat(20))).status).toBe(201);
    const r = await req("/open-source/findings");
    expect(r.status).toBe(200);
    const text = await r.text();
    expect(text).toContain('<h1 class="dash-h1">What we found in open source</h1>');
    expect(text).toMatch(/project already carries|projects already carry/);
    expect(text).toMatch(/<b>OpenSSH<\/b><\/a><span class="pq-tags"><span class="tag good">ML-KEM<\/span>/);
    expect(text).toContain('href="/open-source/databases"');
    expect(await (await req("/open-source")).text()).toContain('href="/open-source/findings"');
  });

  it("names post-quantum families without claiming one a rule cannot tell apart", async () => {
    const { pqFamilies } = await import("../src/lib/tracker");
    expect(pqFamilies("Falcon/SPHINCS+")).toEqual(["Falcon", "SLH-DSA (SPHINCS+)"]);
    expect(pqFamilies("ML-KEM-1024 or ML-DSA-87")).toEqual(["ML-KEM", "ML-DSA"]);
    expect(pqFamilies("ML-DSA-44/65")).toEqual(["ML-DSA"]);
    expect(pqFamilies("TLS 1.0/1.1")).toEqual([]);
  });

  it("gives no grade when a scan finds no cryptography", async () => {
    const { noCryptoFound } = await import("../src/lib/tracker");
    expect(noCryptoFound({ critical: 0, high: 0, medium: 0, ok: 0, waiting: 0, suppressed: 0 })).toBe(true);
    expect(noCryptoFound({ critical: 0, high: 0, medium: 0, ok: 1, waiting: 0, suppressed: 0 })).toBe(false);
  });

  it("lists the public pages and every tracked project in the sitemap", async () => {
    const xml = await (await req("/sitemap.xml")).text();
    expect(xml).toContain("<loc>https://qshiftlabs.com/open-source/bitcoin/bitcoin</loc>");
    expect(xml).toContain("<loc>https://qshiftlabs.com/top-sites</loc>");
    expect(xml).not.toContain("/app");
    const robots = await (await req("/robots.txt")).text();
    expect(robots).toContain("Sitemap: https://qshiftlabs.com/sitemap.xml");
    expect(robots).toContain("Disallow: /app");
  });

  it("answers 404 for projects not on the list", async () => {
    expect((await req("/open-source/someone/else")).status).toBe(404);
  });
});

describe("coins and questions", () => {
  it("maps every coin to tracked repos, without duplicate ids", async () => {
    const { coins } = await import("../src/lib/coins");
    const repos = new Set(trackedProjects.map((p) => p.repo));
    const ids = new Set<string>();
    for (const c of coins) {
      expect(c.clients.length, c.symbol).toBeGreaterThan(0);
      for (const r of c.clients) expect(repos.has(r), `${c.symbol} ${r}`).toBe(true);
      const own = new Set([c.symbol.toLowerCase(), c.coingecko].filter(Boolean) as string[]);
      for (const id of own) expect(ids.has(id), id).toBe(false);
      for (const id of own) ids.add(id);
    }
  });

  it("serves the questions page with every answer linked from the list", async () => {
    const r = await req("/faq");
    expect(r.status).toBe(200);
    const text = await r.text();
    for (const id of ["grades", "checksum", "bitcoin", "accuracy", "audit", "api", "price"]) {
      expect(text).toContain(`href="#${id}"`);
      expect(text).toContain(`id="${id}"`);
    }
    expect(text).toContain("$49 a month");
    expect(text).not.toMatch(/certified|certification|compliant|quantum.safe|approved/i);
    expect(await (await req("/")).text()).toContain('href="/faq"');
  });
});
