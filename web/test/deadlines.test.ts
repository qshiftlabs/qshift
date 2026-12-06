import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { deadlines, whenText } from "../src/views/deadlines";

const req = (path: string) => (exports as unknown as { default: { fetch: (r: Request) => Promise<Response> } }).default.fetch(new Request("http://localhost:8787" + path));

describe("deadlines page", () => {
  it("has a source and a known kind for every date", () => {
    expect(deadlines.length).toBeGreaterThan(30);
    for (const d of deadlines) {
      expect(d.url, d.text).toMatch(/^https:\/\//);
      expect(["requirement", "recommendation", "vendor goal", "in effect"]).toContain(d.kind);
      expect(d.date, d.text).toMatch(/^\d{4}(-\d{2}(-\d{2})?)?$/);
      expect(`${d.text} ${d.document} ${d.body} ${d.scope}`).not.toMatch(/certified|certification|quantum.safe|NIST compliant|NSA approved/i);
    }
  });

  it("writes dates as precisely as the source", () => {
    expect(whenText("2035")).toBe("2035");
    expect(whenText("2027-06")).toBe("June 2027");
    expect(whenText("2027-03-15")).toBe("15 March 2027");
  });

  it("serves the page sorted, with the menu link and the filter", async () => {
    const r = await req("/deadlines");
    expect(r.status).toBe(200);
    const t = await r.text();
    expect(t).toContain("15 March 2027");
    expect(t).toContain("data-dl-filter");
    expect(t).toContain("tl-today");
    expect(t.indexOf("2027")).toBeLessThan(t.lastIndexOf("2035"));
    expect(await (await req("/")).text()).toContain('href="/deadlines"');
  });
});
