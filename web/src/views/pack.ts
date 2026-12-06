import { html, raw } from "hono/html";
import deadlines from "../../../deadlines/milestones.json";
import { plural, profileNames, type Profile } from "../lib/grade";
import { pqText, priorities, serverPq, type PackData, type PlanItem } from "../lib/pack";
import { isTeam } from "../lib/billing";
import { fmtDate, levelLabel, type H } from "./layout";
import { shell, type Ctx } from "./app";
import { teamList, upgrade } from "./team";

/** rows per priority in the printed plan; the CSV has all of them */
export const planRowsShown = 30;
/** rows of the algorithm list in the printed report */
const algorithmsShown = 40;

const css = `
:root{--ink:#0e1a2b;--soft:#4a5568;--line:#d8dee8;--tint:#f3f6fa;--accent:#2f8f8a;--high:#b42318;--crit:#b54708;--med:#5b6b82}
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:#fff}
main{max-width:860px;margin:0 auto;padding:40px 32px 64px}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:24px;border-bottom:3px solid var(--ink);padding-bottom:20px;margin-bottom:28px}
h1{font-size:28px;line-height:1.2;margin:0 0 6px;letter-spacing:-.01em}
h2{font-size:19px;margin:36px 0 10px;padding-top:4px}
h3{font-size:15px;margin:22px 0 4px}
p{margin:0 0 10px;max-width:72ch}
.meta{color:var(--soft);margin:0}
.grade{text-align:center;min-width:112px}
.grade b{display:block;font-size:64px;line-height:1;font-weight:800;border:3px solid var(--ink);border-radius:14px;padding:10px 0 12px}
.grade span{display:block;font-size:12px;color:var(--soft);margin-top:6px}
.counts{display:grid;grid-template-columns:repeat(4,1fr);gap:0;border:1px solid var(--line);border-radius:10px;margin:16px 0 8px}
.counts div{padding:12px 14px;border-left:1px solid var(--line)}
.counts div:first-child{border-left:0}
.counts b{display:block;font-size:24px;font-variant-numeric:tabular-nums}
.counts span{font-size:13px;color:var(--soft)}
.counts .high b{color:var(--high)}.counts .crit b{color:var(--crit)}
table{width:100%;border-collapse:collapse;margin:8px 0 6px;font-size:13.5px}
th{text-align:left;font-weight:600;color:var(--soft);border-bottom:2px solid var(--line);padding:6px 8px 6px 0}
td{border-bottom:1px solid var(--line);padding:7px 8px 7px 0;vertical-align:top}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
code{font:12.5px/1.4 ui-monospace,Consolas,monospace;word-break:break-all}
.why{color:var(--soft);font-size:14px}
.prio{border-left:4px solid var(--line);padding-left:14px;margin:20px 0}
.prio.now{border-color:var(--high)}.prio.transit{border-color:var(--crit)}.prio.signatures{border-color:var(--accent)}
.more{font-size:13px;color:var(--soft)}
.small{font-size:13px;color:var(--soft)}
ul{padding-left:20px;margin:6px 0 10px}li{margin:3px 0}
footer{margin-top:40px;border-top:1px solid var(--line);padding-top:12px;font-size:12.5px;color:var(--soft)}
@media print{main{padding:0;max-width:none}h2{break-after:avoid}tr,.prio h3{break-inside:avoid}a{color:inherit;text-decoration:none}}
@page{size:A4;margin:16mm}
`;

const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);

function planTable(items: PlanItem[]): H {
  const shown = items.slice(0, planRowsShown);
  return html`<table>
<thead><tr><th scope="col">Where</th><th scope="col">Finding</th><th scope="col" class="num">Places</th><th scope="col">First place</th><th scope="col">What to do</th></tr></thead>
<tbody>${shown.map(
    (p) => html`<tr><td>${p.where}</td><td>${p.title}</td><td class="num">${p.count}</td><td><code>${p.first}</code></td><td>${p.waiting_on ? html`Waiting on ${p.waiting_on}. ` : ""}${p.fix}</td></tr>`,
  )}</tbody></table>
${items.length > shown.length ? html`<p class="more">${items.length - shown.length} more in migration-plan.csv.</p>` : ""}`;
}

/** algorithm name, worst level and number of places, most serious first */
function algorithms(d: PackData): { name: string; level: string; places: number }[] {
  const rank: Record<string, number> = { high: 0, critical: 1, medium: 2, info: 3, ok: 4 };
  const m = new Map<string, { name: string; level: string; places: number }>();
  const add = (name: string, level: string) => {
    if (!name || name === "unknown") return;
    const a = m.get(name) ?? { name, level, places: 0 };
    if ((rank[level] ?? 9) < (rank[a.level] ?? 9)) a.level = level;
    a.places++;
    m.set(name, a);
  };
  for (const f of d.findings) add(f.key_size && !f.algorithm.includes(String(f.key_size)) ? `${f.algorithm} ${f.key_size}` : f.algorithm, f.waiting_on && f.level === "critical" ? "waiting" : f.level);
  for (const s of d.servers) for (const f of s.findings) for (const n of f.algorithm.split(", ")) add(n, f.waitingOn && f.level === "critical" ? "waiting" : f.level);
  return [...m.values()].sort((a, b) => (rank[a.level] ?? 5) - (rank[b.level] ?? 5) || b.places - a.places || a.name.localeCompare(b.name));
}

export function reportHtml(d: PackData): H {
  const t = d.o.totals;
  const repos = d.o.repos.filter((r) => r.last);
  const against = (d.profiles.length ? d.profiles : (["cnsa2"] as Profile[])).map((p) => profileNames[p]).join(" and ");
  const codes = new Map(d.statements.map((s) => [s.repo, s]));
  const algs = algorithms(d);
  return html`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Post-quantum readiness report: ${d.ws.name}</title><style>${raw(css)}</style></head>
<body><main>
<header><div><h1>Post-quantum readiness report</h1><p class="meta">${d.ws.name}, ${fmtDate(d.now)}. Graded against ${against}.</p></div>
<div class="grade"><b>${d.o.grade ?? "-"}</b><span>Readiness grade</span></div></header>

<h2>Summary</h2>
<p>${repos.length} ${plural(repos.length, "repository", "repositories")}${d.servers.length ? ` and ${d.servers.length} internet-facing ${plural(d.servers.length, "server", "servers")}` : ""} checked with qshift. The grade is that of the weakest repository. ${t.waiting
    ? `${t.waiting} more quantum-vulnerable ${plural(t.waiting, "item waits", "items wait")} on others, for example public certificate authorities, and ${plural(t.waiting, "does", "do")} not lower the grade.`
    : ""}</p>
<div class="counts"><div class="high"><b>${t.high}</b><span>${levelLabel.high}</span></div><div class="crit"><b>${t.critical}</b><span>${levelLabel.critical}</span></div><div><b>${t.medium}</b><span>${levelLabel.medium}</span></div><div><b>${t.ok}</b><span>${levelLabel.ok}</span></div></div>
<p class="small">Findings in the latest scan of each repository, added up. Weak today: broken without any quantum computer. Quantum-vulnerable: public-key cryptography a future quantum computer could break. Below profile: not broken, but below the strength ${against} asks for.</p>

<h2>Repositories</h2>
<table><thead><tr><th scope="col">Repository</th><th scope="col">Grade</th><th scope="col" class="num">${levelLabel.high}</th><th scope="col" class="num">${levelLabel.critical}</th><th scope="col">Scanned</th><th scope="col">Commit</th><th scope="col">Check code</th></tr></thead>
<tbody>${repos.map((r) => {
    const s = codes.get(r.name);
    return html`<tr><td>${r.name}</td><td>${r.last!.grade}</td><td class="num">${r.last!.high}</td><td class="num">${r.last!.critical}</td><td>${day(r.last!.created_at)}</td><td><code>${r.last!.commit_sha.slice(0, 10) || "-"}</code></td><td>${s?.check_code ? html`<code>${s.check_code}</code>${s.assurance === "verified" ? " (verified)" : ""}` : "-"}</td></tr>`;
  })}</tbody></table>

${d.servers.length
    ? html`<h2>Servers</h2>
<table><thead><tr><th scope="col">Server</th><th scope="col">Grade</th><th scope="col">Post-quantum key exchange</th><th scope="col">Checked</th></tr></thead>
<tbody>${d.servers.map((s) => html`<tr><td>${s.target}</td><td>${s.grade ?? "-"}</td><td>${s.error ? "Not reachable at the last check" : pqText[serverPq(s)]}</td><td>${day(s.createdAt)}</td></tr>`)}</tbody></table>`
    : ""}

<h2>Migration plan</h2>
<p>Findings grouped by place and kind, in the order to work through them. Key exchange comes before signatures because traffic recorded today could be decrypted once a large quantum computer exists, while a signature only has to hold at the moment it is checked.</p>
${priorities.map((p) => {
    const items = d.plan.filter((i) => i.priority === p.id);
    if (!items.length) return "";
    return html`<section class="prio ${p.id}"><h3>${p.title}</h3><p class="why">${p.why}</p>${planTable(items)}</section>`;
  })}
${d.plan.length ? "" : html`<p>Nothing to change: no finding that is weak today, quantum-vulnerable or below the profile.</p>`}

<h2>Cryptography in use</h2>
<p>Every algorithm and protocol the scans found, with the number of places. The full list with each file and line is in crypto-inventory.cdx.json.</p>
<table><thead><tr><th scope="col">Algorithm</th><th scope="col">Status</th><th scope="col" class="num">Places</th></tr></thead>
<tbody>${algs.slice(0, algorithmsShown).map((a) => html`<tr><td>${a.name}</td><td>${levelLabel[a.level] ?? a.level}</td><td class="num">${a.places}</td></tr>`)}</tbody></table>
${algs.length > algorithmsShown ? html`<p class="more">${algs.length - algorithmsShown} more in crypto-inventory.cdx.json.</p>` : ""}

<h2>CNSA 2.0 and NIST dates</h2>
<ul>${deadlines.milestones.map((m) => html`<li><b>${m.label}</b>: ${m.text} (${m.source})</li>`)}</ul>

${d.statements.length
    ? html`<h2>Checking these results</h2>
<p>The scan results with a check code above are signed by QShift Labs with ML-DSA-87, a post-quantum signature. The signed statements are in the statements folder of this pack. To check one, enter its check code at https://qshiftlabs.com/verify, or run the free qshift command: <code>qshift verify statements/NAME.json</code>. "Verified" means the scan ran on GitHub's own machines from the repository named, not on a computer of ${d.ws.name}.</p>`
    : ""}

<h2>Scope and limitations</h2>
<p class="small">This report lists what the qshift scanner found in the repositories and servers named above on the dates shown. A scanner reports what it finds; it cannot prove that no other cryptography is in use. Findings marked as ignored in the code are left out. It is the result of an automated scan, not an audit by a third party, and does not imply approval by any government agency.</p>
<footer>Made with qshift (https://qshiftlabs.com) on ${day(d.now)}.</footer>
</main></body></html>`;
}

/** /app/pack: what the pack holds, and the download for Team */
export function packView(c: Ctx, d: PackData | null): H {
  const team = isTeam(c.ws);
  const ready = !!d && d.o.repos.some((r) => r.last);
  return shell(
    c,
    "Customer pack",
    "/app/report",
    html`<div class="top"><div><h1>Customer pack</h1><p>Everything a customer asks for about post-quantum readiness, in one download</p></div>
${team && ready ? html`<div class="btns"><a class="btn pri" href="/app/pack.zip" download>Download the pack</a></div>` : ""}</div>
<section class="panel sec">
  <h2>What is inside</h2>
  <dl class="defs pack-defs">
    <dt>Readiness report</dt><dd>Grade, repositories, servers and the migration plan, ready to print or save as a PDF.</dd>
    <dt>Migration plan</dt><dd>Every finding ranked. What is weak today first, then key exchange (data recorded today could be decrypted later), then signatures. As a spreadsheet file for your tickets.</dd>
    <dt>Crypto inventory</dt><dd>Every algorithm and where it is used, as a CycloneDX CBOM, the file format customers and auditors ask for.</dd>
    <dt>Draft questionnaire answers</dt><dd>The usual customer questions, answered from your scan data, to edit and paste.</dd>
    <dt>Signed statements</dt><dd>Each scan result signed with ML-DSA-87, which anyone can check with its check code.</dd>
  </dl>
  ${d && team && ready
    ? html`<p class="muted small">Built from the latest scan of ${d.o.repos.filter((r) => r.last).length} ${plural(d.o.repos.filter((r) => r.last).length, "repository", "repositories")}${d.servers.length ? ` and the last check of ${d.servers.length} ${plural(d.servers.length, "server", "servers")}` : ""}: ${d.plan.length} ${plural(d.plan.length, "item", "items")} in the plan, ${d.statements.length} signed ${plural(d.statements.length, "statement", "statements")}.</p>`
    : ""}
</section>
${team
    ? ready
      ? ""
      : html`<section class="panel sec emptystate"><h2>Nothing to pack yet</h2><p class="muted">The pack sums up the latest scan of each repository. Upload a first scan, then come back here.</p><p><a class="btn pri" href="/app/scan">Add a repository</a></p></section>`
    : html`<section class="panel sec"><h2>Part of Team</h2><p class="muted">The free readiness report stays free. Team adds this pack, and:</p>${teamList()}${c.ws.role === "owner" ? upgrade(c) : html`<p class="muted small">Ask the owner of the workspace to upgrade.</p>`}</section>`}`,
  );
}
