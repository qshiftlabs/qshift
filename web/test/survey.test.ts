import { env as rawEnv, exports } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env";
import { certKeyOf, paceOf, survey, surveySites, type SurveyStats } from "../src/lib/survey";

const env = rawEnv as unknown as Env;

const base = "http://localhost:8787";
const req = (path: string) => (exports as unknown as { default: { fetch: (r: Request) => Promise<Response> } }).default.fetch(new Request(base + path));
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

const tls = (host: string, o: { pq?: "yes" | "cnsa2" | "no" | "accepted"; old?: boolean; key?: string } = {}) => {
  const ep = `tls://${host}:443`;
  const pqRule = o.pq === "cnsa2" ? "tls-pq-kex-cnsa2" : o.pq === "yes" || o.pq === "accepted" ? "tls-pq-kex-below-cnsa2" : "tls-no-pq-kex";
  const pqLevel = o.pq === "cnsa2" ? "ok" : o.pq === "yes" || o.pq === "accepted" ? "medium" : "critical";
  return {
    tool: "qshift",
    root: ep,
    findings: [
      { ruleId: pqRule, kind: "endpoint", location: { endpoint: ep }, algorithm: "x25519", level: pqLevel, description: "kex", fix: "" },
      ...(o.pq === "accepted" ? [{ ruleId: "tls-pq-not-preferred", kind: "endpoint", location: { endpoint: ep }, algorithm: "x25519", level: "critical", description: "picks classic", fix: "" }] : []),
      ...(o.old ? [{ ruleId: "tls-old-version", kind: "endpoint", location: { endpoint: ep }, algorithm: "TLS 1.0", level: "high", description: "old", fix: "" }] : []),
    ],
    endpoints: [{ address: `${host}:443`, versions: o.old ? ["TLS 1.0", "TLS 1.2"] : ["TLS 1.2", "TLS 1.3"], rsaKeyExchange: !!o.old, certificates: [{ keyAlgorithm: o.key ?? "ECDSA" }] }],
  };
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe("top sites statistics", () => {
  it("has a clean list of 1000 names", () => {
    expect(surveySites.length).toBe(1000);
    expect(new Set(surveySites).size).toBe(1000);
  });

  it("projects the pace from two or more months", () => {
    const run = (month: string, pq: number) => ({ month, s: { total: 1000, noAnswer: 0, optedOut: 0, all: { checked: 800, pq }, top: { checked: 90, pq: 0 } } as unknown as SurveyStats });
    expect(paceOf([run("2026-12", 400)])).toBeNull();
    const p = paceOf([run("2027-02", 480), run("2027-01", 440), run("2026-12", 400)]);
    expect(p).toEqual({ from: "2026-12", to: "2027-02", perMonth: 5, fullBy: 2027 });
    expect(paceOf([run("2027-01", 400), run("2026-12", 400)])?.fullBy).toBeNull();
  });

  it("names certificate keys", () => {
    expect(certKeyOf("RSA")).toBe("rsa");
    expect(certKeyOf("ECDSA")).toBe("ecdsa");
    expect(certKeyOf("Ed25519")).toBe("ed25519");
    expect(certKeyOf("")).toBeNull();
  });

  it("checks sites in batches, tries www, skips opted-out sites and keeps only totals", async () => {
    const sites = ["a.example", "b.example", "c.example", "d.example", "e.example", "f.example"];
    await env.DB.prepare("INSERT OR IGNORE INTO optouts (value, note, created_at) VALUES ('c.example', '', 0)").run();
    const asked: string[] = [];
    let busy = true;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const target = new URL(String(input instanceof Request ? input.url : input)).searchParams.get("target")!;
      asked.push(target);
      if (target === "tls://a.example:443") return json(200, tls("a.example", { pq: "yes" }));
      if (target === "tls://b.example:443") return json(422, { error: "no answer" });
      if (target === "tls://www.b.example:443") return json(200, tls("www.b.example", { old: true, key: "RSA" }));
      if (target === "tls://d.example:443" && busy) return json(503, { error: "busy" });
      if (target === "tls://d.example:443") return json(200, tls("d.example", { pq: "cnsa2" }));
      if (target === "tls://f.example:443") return json(200, tls("f.example", { pq: "accepted" }));
      return json(422, { error: "no answer" });
    });
    const now = Date.parse("2026-12-05T10:00:00Z");

    //the checker is busy at d: the run stops there and goes on next time
    expect(await survey(env, now, 60000, sites)).toEqual({ checked: 3, finished: false });
    expect(asked).not.toContain("tls://c.example:443");
    expect(asked).toContain("tls://www.b.example:443");
    const mid = await (await req("/top-sites")).text();
    expect(mid).toContain("The first run is going");
    expect(mid).toContain("3 of 6 sites checked");
    expect(mid).toContain("not final");
    expect(mid).toMatch(/of the \d+ sites that answered so far offer post-quantum key exchange/);
    const midJson = (await (await req("/top-sites.json")).json()) as { running: { soFar: { all: { checked: number; pq: number } } } };
    expect(midJson.running.soFar.all.pq).toBe(1);

    busy = false;
    expect(await survey(env, now + 3600000, 60000, sites)).toEqual({ checked: 3, finished: true });
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM survey_sites").first<{ n: number }>())!.n).toBe(0);
    //nothing more to do this month
    expect(await survey(env, now + 7200000, 60000, sites)).toEqual({ checked: 0, finished: true });

    const data = (await (await req("/top-sites.json")).json()) as { months: { month: string; total: number; noAnswer: number; optedOut: number; all: Record<string, number> }[] };
    expect(data.months[0]).toMatchObject({ month: "2026-12", total: 6, noAnswer: 1, optedOut: 1 });
    expect(data.months[0]!.all).toMatchObject({ checked: 4, pq: 2, pqCnsa2: 1, pqNotPreferred: 1, tls13: 3, oldTls: 1, rsaKex: 1 });

    const page = await (await req("/top-sites")).text();
    expect(page).toContain("50 %");
    expect(page).toContain("give browsers classic key exchange");
    expect(page).toContain("December 2026");
    expect(page).not.toContain("a.example");
    expect(page).not.toMatch(/certified|compliant|quantum.safe/i);
  });
});
