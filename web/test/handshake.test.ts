import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { defaults, flights, iw10, kems, presets, sigs } from "../public/js/handshake-calc.js";

const base = "http://localhost:8787";
const req = (path: string) => (exports as unknown as { default: { fetch: (r: Request) => Promise<Response> } }).default.fetch(new Request(base + path));

describe("handshake size", () => {
  it("adds up the flights", () => {
    const classic = flights({ ...defaults, kem: "x25519", leaf: "p256", ca: "rsa2048" });
    expect(classic.client.bytes).toBe(defaults.clientBase + 32 + 4);
    expect(classic.server.bytes).toBeGreaterThan(1500);
    expect(classic.server.iw10).toBeGreaterThan(0);
    const hybrid = flights({ ...defaults, kem: "x25519mlkem768", leaf: "p256", ca: "rsa2048" });
    expect(hybrid.client.bytes - classic.client.bytes).toBe(1216 - 32);
    expect(hybrid.server.bytes - classic.server.bytes).toBe(1120 - 32);
    const cnsa = flights({ ...defaults, kem: "mlkem1024", leaf: "mldsa87", ca: "mldsa87" });
    expect(cnsa.server.bytes).toBeGreaterThan(iw10);
    expect(cnsa.server.iw10).toBeLessThan(0);
  });

  it("counts the authority signature once per certificate", () => {
    const two = flights({ ...defaults, ca: "mldsa44", depth: 2 });
    const three = flights({ ...defaults, ca: "mldsa44", depth: 3 });
    const ca = sigs.find((s) => s.id === "mldsa44")!;
    expect(three.server.bytes - two.server.bytes).toBeGreaterThan(ca.sig + ca.spki);
  });

  it("knows every preset id", () => {
    for (const p of presets) {
      expect(kems.some((k) => k.id === p.kem), p.kem).toBe(true);
      expect(sigs.some((s) => s.id === p.leaf) && sigs.some((s) => s.id === p.ca), p.name).toBe(true);
    }
  });

  it("serves the page with the numbers and the script", async () => {
    const r = await req("/tools/handshake-size");
    expect(r.status).toBe(200);
    const t = await r.text();
    expect(t).toContain("X25519MLKEM768");
    expect(t).toContain("data-hs-out");
    expect(t).toContain('src="/js/handshake.js"');
    expect(t).toContain(flights(defaults).server.bytes.toLocaleString("en-US"));
    expect(t).not.toMatch(/certified|certification|quantum safe|NIST compliant|NSA approved/i);
  });
});
