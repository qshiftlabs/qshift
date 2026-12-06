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

/** whole days from now to a yyyy-mm-dd date */
export const daysLeft = (date: string, now: number) => Math.max(0, Math.ceil((Date.parse(`${date}T00:00:00Z`) - now) / 86400000));

const groupOf = (d: Deadline) => (d.kind === "vendor goal" ? "Vendors" : d.jurisdiction);
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
const kindTag: Record<Deadline["kind"], string> = { requirement: "bad", recommendation: "warn", "vendor goal": "", "in effect": "good" };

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
  <nav class="chips dl-filter" aria-label="Show dates of" data-dl-filter>
    <button type="button" class="chip" aria-pressed="true" data-dl-group="">All</button>${groups.map((g) => html`<button type="button" class="chip" aria-pressed="false" data-dl-group="${slug(g)}">${g}</button>`)}
  </nav>
  <ol class="dl-list">${years.map((y) => html`<li class="dl-year" id="y${y}"><h2>${y}</h2><ol>${deadlines
    .filter((d) => d.date.startsWith(y))
    .map((d) => {
      const showToday = d.date > today && !todayShown;
      if (showToday) todayShown = true;
      const marker = showToday ? html`<li class="dl-today">Today, ${whenText(today)}</li>` : "";
      return html`${marker}<li class="dl-item${d.date <= today ? " past" : ""}" data-dl-group="${slug(groupOf(d))}">
  <div class="dl-when">${whenText(d.date)}</div>
  <div class="dl-what"><p><b>${d.jurisdiction}</b> <span class="tag ${kindTag[d.kind]}">${d.kind}</span> <span class="small muted">${d.scope}</span></p><p>${d.text}</p><p class="small"><a href="${d.url}" rel="noopener">${d.body}: ${d.document}</a></p></div>
</li>`;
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
