import { html } from "hono/html";
import data from "../../../deadlines/global.json";
import { footer, publicBar } from "./public";
import { page, type H } from "./layout";
import { figs, pageIntro, panelHead, type Fig } from "./parts";

export interface Deadline {
  date: string;
  jurisdiction: string;
  body: string;
  document: string;
  kind: "requirement" | "recommendation" | "vendor goal" | "in effect";
  scope: string;
  text: string;
  url: string;
}

export const deadlines: Deadline[] = (data.items as Deadline[]).slice().sort((a, b) => a.date.localeCompare(b.date));
export const deadlinesChecked: string = data.checked;

const monthNames = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

/** "2027", "March 2027" or "15 March 2027", as precise as the source */
export function whenText(date: string): string {
  const [y, m, d] = date.split("-");
  const month = m ? monthNames[Number(m) - 1] : undefined;
  if (!month) return y ?? date;
  return d ? `${Number(d)} ${month} ${y}` : `${month} ${y}`;
}

/** first and last day of a date given as a year, a month or a day */
export function periodOf(date: string): { start: string; end: string } {
  if (date.length === 4) return { start: `${date}-01-01`, end: `${date}-12-31` };
  if (date.length === 7) {
    const [y, m] = date.split("-").map(Number);
    const last = new Date(Date.UTC(y!, m!, 0)).getUTCDate();
    return { start: `${date}-01`, end: `${date}-${String(last).padStart(2, "0")}` };
  }
  return { start: date, end: date };
}

/** ahead, under way (a year or month that has begun) or passed; a day counts as passed from that day on */
export function phaseOf(date: string, today: string): "ahead" | "during" | "passed" {
  const p = periodOf(date);
  if (date.length === 10) return date <= today ? "passed" : "ahead";
  if (today > p.end) return "passed";
  return today >= p.start ? "during" : "ahead";
}

/** whole days from now to the start of a date */
export const daysLeft = (date: string, now: number) => Math.max(0, Math.ceil((Date.parse(`${periodOf(date).start}T00:00:00Z`) - now) / 86400000));

const groupOf = (d: Deadline) => (d.kind === "vendor goal" ? "Vendors" : d.jurisdiction);
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
const kindTag: Record<Deadline["kind"], string> = { requirement: "bad", recommendation: "warn", "vendor goal": "", "in effect": "good" };

/** short code and colour of each place or vendor, for the chips and the timeline */
const codes: Record<string, string> = {
  "United States": "US", "European Union": "EU", Germany: "DE", France: "FR", "United Kingdom": "UK", Canada: "CA", Australia: "AU", Japan: "JP", China: "CN",
  "G7 (financial sector)": "G7", "Global (payment card industry)": "PCI", Netherlands: "NL", India: "IN", Singapore: "SG", Google: "GOOG", "Google Chrome": "CHR", Cloudflare: "CF", Microsoft: "MS",
};
export const codeOf = (j: string) => codes[j] ?? j.slice(0, 3).toUpperCase();
const hues = [215, 145, 40, 275, 350, 185, 20, 95, 320, 245];
const hueOf = (g: string, groups: string[]) => (g === "Vendors" ? -1 : hues[groups.indexOf(g) % hues.length]!);
const colorStyle = (h: number) => (h < 0 ? "--jc:var(--muted)" : `--jc:hsl(${h} 70% 62%)`);
/** "in 25 days", "in 3 years", "this year" or "passed" */
function leftText(date: string, now: number): string {
  const ph = phaseOf(date, new Date(now).toISOString().slice(0, 10));
  if (ph === "passed") return "passed";
  if (ph === "during") return date.length === 4 ? "this year" : "this month";
  const d = daysLeft(date, now);
  if (d < 60) return `in ${d} ${d === 1 ? "day" : "days"}`;
  if (d < 730) return `in ${Math.round(d / 30.4)} months`;
  return `in ${Math.round(d / 365.25)} years`;
}
const shortWhen = (date: string) => {
  const [, m, d] = date.split("-");
  const month = m ? monthNames[Number(m) - 1]!.slice(0, 3) : "";
  return d ? `${Number(d)} ${month}` : month;
};

export function deadlinesPage(now = Date.now()): H {
  const today = new Date(now).toISOString().slice(0, 10);
  const groups = [...new Set(deadlines.map(groupOf))].sort((a, b) => (a === "Vendors" ? 1 : b === "Vendors" ? -1 : a.localeCompare(b)));
  const years = [...new Set(deadlines.map((d) => d.date.slice(0, 4)))];
  let todayShown = false;
  const next = deadlines.filter((d) => d.date > today && d.date.length === 10).slice(0, 3);
  const maxYear = Math.max(...years.map((y) => deadlines.filter((d) => d.date.startsWith(y)).length));
  return page(
    "Post-quantum cryptography deadlines by country and vendor - QShift Labs",
    html`${publicBar()}
<main class="wrap os deadlines">
  ${pageIntro({ ctx: `post-quantum deadlines, checked ${whenText(deadlinesChecked)}`, links: [{ href: "#start", label: "Where to start" }, { href: "/faq#cnsa", label: "Why CNSA 2.0" }], title: "Post-quantum deadlines by country and vendor", lead: "When governments, regulators and the big vendors expect RSA, elliptic curves and Diffie-Hellman to be replaced. Each date links to the document that sets it; some are requirements for government or a sector, many are recommendations." })}
  ${figs([...next.map((d): Fig => ({ label: `${d.jurisdiction}, ${whenText(d.date)}`, value: daysLeft(d.date, now), note: "days left", tone: d.kind === "requirement" ? "bad" : "warn" })), { label: "dates on this page", value: deadlines.length, note: `${groups.length} places and vendors` }], 4)}
  <section class="panel dl-years">
    ${panelHead("Dates per year", "click a year to jump to it")}
    <div class="yearbars">${years.map((y) => {
      const n = deadlines.filter((d) => d.date.startsWith(y)).length;
      return html`<a class="yb${y < today.slice(0, 4) ? " past" : ""}${y === today.slice(0, 4) ? " now" : ""}" href="#y${y}" title="${n} dates in ${y}"><b>${n}</b><span class="yb-bar"><i style="height:${Math.round((n / maxYear) * 100)}%"></i></span><span>${y}</span></a>`;
    })}</div>
  </section>
  <div class="dl-bar">
    <nav class="chips dl-filter" aria-label="Show dates of" data-dl-filter>
      <button type="button" class="chip" aria-pressed="true" data-dl-group="">All</button>${groups.map((g) => html`<button type="button" class="chip" aria-pressed="false" data-dl-group="${slug(g)}"><i class="jdot" style="${colorStyle(hueOf(g, groups))}"></i>${g}</button>`)}
    </nav>
    <p class="dl-key"><span data-dl-count>${deadlines.length} of ${deadlines.length} dates</span><span>click a date for its scope and source</span></p>
  </div>
  <ol class="dtl">${years.map((y) => html`<li class="tl-year${y < today.slice(0, 4) ? " past" : ""}" id="y${y}"><h2>${y}</h2><ol>${deadlines
    .filter((d) => d.date.startsWith(y))
    .map((d) => {
      const showToday = phaseOf(d.date, today) !== "passed" && !todayShown;
      if (showToday) todayShown = true;
      const marker = showToday ? html`<li class="tl-today"><span>Today, ${whenText(today)}</span></li>` : "";
      const g = groupOf(d);
      return html`${marker}<li class="tl-item${phaseOf(d.date, today) === "passed" ? " is-past" : ""}" data-dl-group="${slug(g)}" style="${colorStyle(hueOf(g, groups))}"><details>
  <summary><span class="tl-when"><b>${shortWhen(d.date) || "during"}</b><span>${leftText(d.date, now)}</span></span><span class="tl-body"><span class="tl-head"><span class="jcode">${codeOf(d.jurisdiction)}</span><b>${d.jurisdiction}</b><span class="tag ${kindTag[d.kind]}">${phaseOf(d.date, today) === "passed" && d.kind !== "vendor goal" ? "in effect" : d.kind}</span></span><span class="tl-text">${d.text}</span></span></summary>
  <dl class="tl-more"><dt>Who it covers</dt><dd>${d.scope}</dd><dt>Source</dt><dd><a href="${d.url}" rel="noopener">${d.body}: ${d.document}</a></dd></dl>
</details></li>`;
    })}</ol></li>`)}</ol>
  <section class="panel" id="start">
    <h2>Where to start</h2>
    <p>Almost every plan above begins with an inventory: which systems use which cryptography. The free <a href="https://github.com/qshiftlabs/qshift">qshift scanner</a> lists it for code, dependencies, certificates, keys and server configs and writes a CycloneDX CBOM; <a href="/check">Check a server</a> shows what a public server offers today. Grades in qshift follow CNSA 2.0, the strictest profile here; <code>--profile nist</code> and <code>--profile eu</code> grade against the other two.</p>
    <p class="small muted">Dates checked against the documents on ${whenText(deadlinesChecked)}. A date missing or changed? Write to the address on the <a href="/contact">contact page</a>.</p>
  </section>
</main>
<script src="/js/deadlines.js" defer></script>
${footer()}`,
    { bodyClass: "site", meta: { path: "/deadlines", description: "Post-quantum cryptography migration deadlines by country and vendor: US CNSA 2.0 and NIST, the EU roadmap, Germany, France, the UK, Canada, Australia, Japan and more, each with its source." } },
  );
}
