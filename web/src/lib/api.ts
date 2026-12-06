import { codeOf, deadlines, periodOf, deadlinesChecked, type Deadline } from "../views/deadlines";
import type { CheckView } from "./check";
import type { Counts } from "./grade";

/** the counts under the names the public API uses everywhere */
export function countsJson(c: Counts) {
  return { weakToday: c.high, quantumVulnerable: c.critical, belowProfile: c.medium, ready: c.ok, notes: c.info, waiting: c.waiting };
}

export function checkJson(v: CheckView, appUrl: string) {
  const base = appUrl.replace(/\/$/, "");
  return {
    id: v.id,
    target: v.target,
    profile: v.profile,
    checkedAt: new Date(v.createdAt).toISOString(),
    grade: v.grade,
    grades: v.grades,
    error: v.error,
    ...countsJson(v.counts),
    nextStep: v.next,
    findings: v.findings.map((f) => ({ ruleId: f.ruleId, algorithm: f.algorithm, level: f.level, description: f.description, fix: f.fix, endpoint: f.endpoint, ...(f.waitingOn ? { waitingOn: f.waitingOn } : {}) })),
    server: v.endpoint,
    page: `${base}/check/${v.id}`,
  };
}

export interface DeadlineQuery { place?: string; kind?: string; from?: string; to?: string }

const placeMatch = (d: Deadline, p: string) => {
  const q = p.toLowerCase();
  return d.jurisdiction.toLowerCase() === q || codeOf(d.jurisdiction).toLowerCase() === q || (q === "vendors" && d.kind === "vendor goal");
};

/** dated items with their source; place takes a name or code (EU, US, DE) and may list several, comma separated */
export function deadlinesJson(q: DeadlineQuery, appUrl: string) {
  const places = (q.place ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  const kinds = (q.kind ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const list = deadlines.filter(
    (d) =>
      (!places.length || places.some((p) => placeMatch(d, p))) &&
      (!kinds.length || kinds.includes(d.kind)) &&
      (!q.from || periodOf(d.date).end >= q.from) &&
      (!q.to || d.date.slice(0, q.to.length) <= q.to),
  );
  return {
    source: `${appUrl.replace(/\/$/, "")}/deadlines`,
    checked: deadlinesChecked,
    places: [...new Set(deadlines.map((d) => d.jurisdiction))].sort().map((name) => ({ name, code: codeOf(name) })),
    count: list.length,
    deadlines: list.map((d) => ({ date: d.date, place: d.jurisdiction, code: codeOf(d.jurisdiction), body: d.body, document: d.document, kind: d.kind, scope: d.scope, text: d.text, url: d.url })),
  };
}
