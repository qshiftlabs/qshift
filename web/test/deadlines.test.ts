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

describe("deadlines API", () => {
  it("filters by place code or name, kind and dates", async () => {
    const { deadlinesJson } = await import("../src/lib/api");
    const all = deadlinesJson({}, "https://qshiftlabs.com");
    expect(all.count).toBe(all.deadlines.length);
    expect(all.places.find((p) => p.name === "European Union")?.code).toBe("EU");
    const eu = deadlinesJson({ place: "eu" }, "https://qshiftlabs.com");
    expect(eu.count).toBeGreaterThan(0);
    expect(eu.deadlines.every((d) => d.place === "European Union")).toBe(true);
    expect(deadlinesJson({ place: "European Union,DE" }, "x").count).toBeGreaterThan(eu.count);
    expect(deadlinesJson({ place: "vendors" }, "x").deadlines.every((d) => d.kind === "vendor goal")).toBe(true);
    const req = deadlinesJson({ kind: "requirement", from: "2027-01-01", to: "2030" }, "x");
    expect(req.deadlines.every((d) => d.kind === "requirement" && d.date.slice(0, 4) >= "2027" && d.date.slice(0, 4) <= "2030")).toBe(true);
    expect(req.count).toBeGreaterThan(0);
    //a year or month date counts as the whole period
    const mid = deadlinesJson({ from: "2027-06-01", to: "2027" }, "x").deadlines.map((d) => d.date);
    expect(mid.every((d) => d.length < 10 || d >= "2027-06-01")).toBe(true);
    if (deadlinesJson({}, "x").deadlines.some((d) => d.date === "2027")) expect(mid).toContain("2027");
  });

  it("treats a year or a month as a period", async () => {
    const { phaseOf, daysLeft, periodOf } = await import("../src/views/deadlines");
    expect(periodOf("2028-02")).toEqual({ start: "2028-02-01", end: "2028-02-29" });
    expect(phaseOf("2027", "2026-12-06")).toBe("ahead");
    expect(phaseOf("2027", "2027-05-01")).toBe("during");
    expect(phaseOf("2027", "2028-01-01")).toBe("passed");
    expect(phaseOf("2027-06", "2027-06-15")).toBe("during");
    expect(phaseOf("2027-06-15", "2027-06-15")).toBe("passed");
    expect(daysLeft("2027", Date.parse("2026-12-31T00:00:00Z"))).toBe(1);
  });
});

