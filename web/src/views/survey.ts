import { html } from "hono/html";
import { grades } from "../lib/grade";
import { paceOf, surveyList, topBand, type BandStats, type SurveyRun, type SurveyStats, type SurveyView } from "../lib/survey";
import { contactEmail } from "./legal";
import { footer, publicBar } from "./public";
import { fmtDate, page, type H } from "./layout";
import { methodBlock, pageIntro, panelHead, progress } from "./parts";

const pct = (n: number, of: number) => (of ? Math.round((n / of) * 1000) / 10 : 0);
const pctText = (n: number, of: number) => `${pct(n, of)} %`;

const monthName = (m: string) => new Date(`${m}-01T00:00:00Z`).toLocaleDateString("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });

interface Measure {
  key: string;
  label: string;
  value: (b: BandStats) => number;
  /** good = higher is better */
  good: boolean;
}

export const measures: Measure[] = [
  { key: "pq", label: "Offer post-quantum key exchange (hybrid ML-KEM)", value: (b) => b.pq, good: true },
  { key: "pqCnsa2", label: "Offer ML-KEM-1024, the CNSA 2.0 strength", value: (b) => b.pqCnsa2, good: true },
  { key: "pqNotPreferred", label: "Accept post-quantum, but give browsers classic key exchange", value: (b) => b.pqNotPreferred ?? 0, good: false },
  { key: "tls13", label: "Support TLS 1.3", value: (b) => b.tls13, good: true },
  { key: "oldTls", label: "Still accept TLS 1.0 or 1.1", value: (b) => b.oldTls, good: false },
  { key: "rsaKex", label: "Still accept RSA key exchange (no forward secrecy)", value: (b) => b.rsaKex, good: false },
  { key: "weakCipher", label: "Still accept a broken cipher (RC4, 3DES, DES)", value: (b) => b.weakCipher, good: false },
];

function bar(n: number, of: number, good: boolean): H {
  const p = pct(n, of);
  return html`<div class="sv-bar ${good ? "good" : "bad"}" role="img" aria-label="${p} %"><span style="width:${Math.max(p, 0.6)}%"></span></div>`;
}

function measureTable(s: SurveyStats, allLabel = `Top ${s.total}`): H {
  return html`<table class="sv-table">
  <thead><tr><th scope="col">Sites that</th><th scope="col" class="num">Top ${topBand}</th><th scope="col" class="num">${allLabel}</th><th scope="col" class="hide-sm"></th></tr></thead>
  <tbody>${measures.map(
    (m) => html`<tr><td>${m.label}</td><td class="num">${pctText(m.value(s.top), s.top.checked)}</td><td class="num"><b>${pctText(m.value(s.all), s.all.checked)}</b></td><td class="hide-sm sv-barcell">${bar(m.value(s.all), s.all.checked, m.good)}</td></tr>`,
  )}</tbody>
</table>`;
}

function certTable(b: BandStats): H {
  const total = b.certKey.rsa + b.certKey.ecdsa + b.certKey.ed25519 + b.certKey.other;
  const rows: [string, number][] = [
    ["RSA", b.certKey.rsa],
    ["ECDSA", b.certKey.ecdsa],
    ["Ed25519", b.certKey.ed25519],
    ["Other", b.certKey.other],
  ];
  return html`<table class="compact sv-table"><tbody>${rows
    .filter(([, n]) => n > 0)
    .map(([name, n]) => html`<tr><td>${name}</td><td class="num">${pctText(n, total)}</td><td class="sv-barcell">${bar(n, total, false)}</td></tr>`)}</tbody></table>`;
}

function gradeTable(b: BandStats): H {
  return html`<table class="compact sv-table"><tbody>${grades.map(
    (g) => html`<tr><td><span class="pill g${g.replace("+", "p")}">${g}</span></td><td class="num">${pctText(b.grades[g] ?? 0, b.checked)}</td><td class="sv-barcell">${bar(b.grades[g] ?? 0, b.checked, g.startsWith("A") || g === "B")}</td></tr>`,
  )}</tbody></table>`;
}

function paceLine(v: SurveyView): H | string {
  const p = paceOf(v.history);
  if (!p) return "";
  const pts = `${p.perMonth > 0 ? "+" : ""}${p.perMonth.toLocaleString("en-US")} ${Math.abs(p.perMonth) === 1 ? "point" : "points"} a month`;
  return html`<p class="sv-pace">Since ${monthName(p.from)}: ${pts}. ${p.fullBy ? `At this pace every site that answers would offer it by ${p.fullBy}.` : "At this pace the share does not grow."} <span class="muted small">Shares of the sites that answered each month.</span></p>`;
}

function running(r: SurveyRun | null, first: boolean, partial: SurveyStats | null, now = Date.now()): H | string {
  if (!r) return "";
  const perHour = r.next_index / Math.max(1, (now - r.started_at) / 3600000);
  const left = perHour > 0 ? Math.ceil((r.total - r.next_index) / perHour / 24) : 0;
  const p = partial && partial.all.checked ? partial : null;
  return html`<section class="panel sv-run">
  ${panelHead(html`<span class="live-dot" aria-hidden="true"></span>${first ? `The first run is going: ${monthName(r.month)}` : `The ${monthName(r.month)} run is going`}`, `started ${fmtDate(r.started_at)}`)}
  ${progress(r.next_index, r.total, html`${r.next_index} of ${r.total} sites checked${left ? `, about ${left} ${left === 1 ? "day" : "days"} to go at this pace` : ""}. Next: site number ${r.next_index + 1} of the list.`, true)}
  ${p
    ? html`<div class="sv-sofar">
    <p class="sv-sofar-big"><b>${pctText(p.all.pq, p.all.checked)}</b> <span>of the ${p.all.checked} sites that answered so far offer post-quantum key exchange. <span class="tag warn">not final</span></span></p>
    ${measureTable(p, `First ${r.next_index}`)}
    <p class="muted small">Shares of the sites checked so far, in the order of the list, so the biggest sites come first and the share can still move. The final totals replace these when every site has been checked. Single results are never shown.</p>
  </div>`
    : html`<p class="muted small">Results so far appear here after the first sites are checked. Single results are never shown.</p>`}
</section>`;
}

function surveyDescription(v: SurveyView): string {
  const l = v.latest;
  if (!l) return "How many of the 1000 most popular websites protect their visitors with post-quantum key exchange? Checked every month, totals only.";
  return `${pctText(l.s.all.pq, l.s.all.checked)} of the top ${l.total} websites use post-quantum key exchange (${monthName(l.month)}). Checked every month: TLS versions, key exchange, certificate keys and grades, totals only.`;
}

export function surveyPage(v: SurveyView): H {
  const l = v.latest;
  const s = l?.s;
  return page(
    "Post-quantum readiness of the top websites - QShift Labs",
    html`${publicBar()}
<main class="wrap os sv">
  ${pageIntro({ ctx: "top websites, checked monthly", live: true, links: [{ href: "/check", label: "Check one site" }, { href: "/top-sites.json", label: "Data as JSON" }], title: "Post-quantum readiness of the top websites", lead: html`Once a month qshift checks the HTTPS servers of the ${l?.total ?? 1000} most popular websites, as ranked by the <a href="${surveyList.url}" rel="nofollow noopener">Tranco list</a>, and publishes the totals: how many already protect their traffic against later decryption by a quantum computer, and how many still accept settings that are weak today.` })}
  ${s && l
    ? html`<section class="sv-hero">
  <p class="sv-big">${pctText(s.all.pq, s.all.checked)}</p>
  <p>of the top websites that answered offer post-quantum key exchange in ${monthName(l.month)}.<br><span class="muted">Top ${topBand}: ${pctText(s.top.pq, s.top.checked)}. ${s.all.checked} of ${s.total} sites answered on port 443.</span></p>
</section>
${paceLine(v)}
<section class="panel"><h2>${monthName(l.month)}</h2>${measureTable(s)}</section>
<div class="sv-two">
  <section class="panel"><h2>Certificate keys</h2><p class="muted small">Every one of them can be broken by a quantum computer. Post-quantum certificates wait on the certificate authorities and browsers.</p>${certTable(s.all)}</section>
  <section class="panel"><h2>Grades</h2><p class="muted small">The same grade as the <a href="/check">free server check</a>, against CNSA 2.0.</p>${gradeTable(s.all)}</section>
</div>
${v.history.length > 1
  ? html`<section class="panel"><h2>Month by month</h2><table class="sv-table"><thead><tr><th scope="col">Month</th><th scope="col" class="num">Post-quantum key exchange</th><th scope="col" class="num">TLS 1.3</th><th scope="col" class="num">TLS 1.0 or 1.1</th><th scope="col" class="num">Answered</th></tr></thead><tbody>${v.history.map(
      (h) => html`<tr><td>${monthName(h.month)}</td><td class="num">${pctText(h.s.all.pq, h.s.all.checked)}</td><td class="num">${pctText(h.s.all.tls13, h.s.all.checked)}</td><td class="num">${pctText(h.s.all.oldTls, h.s.all.checked)}</td><td class="num">${h.s.all.checked}</td></tr>`,
    )}</tbody></table></section>`
  : ""}`
    : v.running ? "" : html`<section class="panel"><p>The first run starts soon. The totals appear here when every site has been checked.</p></section>`}
  ${running(v.running, !l, v.partial)}
  ${methodBlock({
    title: "How it is done",
    defs: [
      { term: "Check", text: "One check per site and month, one site at a time, port 443 only: the same TLS handshakes a browser would make, plus one HEAD request. Names that do not answer are tried once more with www in front." },
      { term: "List", text: `Tranco ${surveyList.listId}, top ${l?.total ?? 1000}, taken ${fmtDate(Date.parse(surveyList.retrieved))}. Some listed names are networks or CDNs without a website; they count as not answering and are left out of the shares.` },
      { term: "Kept", text: html`Only the totals. The result of a single site is deleted when the month's run is done. To check one site, use the <a href="/check">free server check</a>.` },
      { term: "Opt out", text: html`Owners who do not want their servers checked can write to <a href="mailto:${contactEmail}">${contactEmail}</a>; listed servers are skipped${s?.optedOut ? `, ${s.optedOut} this month` : ""}.` },
    ],
    cta: { title: "Check your own site", text: "The same check for any public server, with what to change and a grade against CNSA 2.0. Free, no sign-up.", buttons: [{ href: "/check", label: "Check a server" }, { href: "/top-sites.json", label: "Data as JSON" }] },
  })}
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: "/top-sites", description: surveyDescription(v) } },
  );
}

export function surveyJson(v: SurveyView, appUrl: string) {
  return {
    source: `${appUrl.replace(/\/$/, "")}/top-sites`,
    list: surveyList,
    pace: paceOf(v.history),
    months: v.history.map((h) => ({ month: h.month, finishedAt: new Date(h.finished_at!).toISOString(), ...h.s })),
    running: v.running ? { month: v.running.month, checked: v.running.next_index, total: v.running.total, soFar: v.partial ?? null } : null,
  };
}
