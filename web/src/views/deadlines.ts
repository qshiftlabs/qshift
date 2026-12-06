import { html } from "hono/html";
import data from "../../../deadlines/global.json";
import { footer, publicBar } from "./public";
import { page, type H } from "./layout";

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

const groupOf = (d: Deadline) => (d.kind === "vendor goal" ? "Vendors" : d.jurisdiction);
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
const kindTag: Record<Deadline["kind"], string> = { requirement: "bad", recommendation: "warn", "vendor goal": "", "in effect": "good" };

export function deadlinesPage(now = Date.now()): H {
  const today = new Date(now).toISOString().slice(0, 10);
  const groups = [...new Set(deadlines.map(groupOf))].sort((a, b) => (a === "Vendors" ? 1 : b === "Vendors" ? -1 : a.localeCompare(b)));
  const years = [...new Set(deadlines.map((d) => d.date.slice(0, 4)))];
  let todayShown = false;
  return page(
    "Post-quantum cryptography deadlines by country and vendor - QShift Labs",
    html`${publicBar()}
<main class="wrap os deadlines">
  <h1>Post-quantum deadlines by country</h1>
  <p class="lead">When governments, regulators and the big vendors expect RSA, elliptic curves and Diffie-Hellman to be replaced, from the US national security rules to the EU roadmap. Each date links to the document that sets it. Some are requirements for government or a sector, many are recommendations.</p>
  <nav class="dl-filter" aria-label="Show dates of" data-dl-filter>
    <button type="button" class="btn mini pri" data-dl-group="">All</button>${groups.map((g) => html`<button type="button" class="btn mini" data-dl-group="${slug(g)}">${g}</button>`)}
  </nav>
  <ol class="dl-list">${years.map((y) => html`<li class="dl-year"><h2>${y}</h2><ol>${deadlines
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
  <section class="panel">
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
