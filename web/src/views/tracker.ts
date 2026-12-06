import { html } from "hono/html";
import { plural, profileNames, type Grade, type Profile } from "../lib/grade";
import { priorities } from "../lib/pack";
import { categoryPages, improveSteps, noCryptoFound, weeklyShare, trackerCategories, type CategoryPage, type CategorySummary, type ShownGrade, type TrackedProject, type TrackerEntry, type TrackerGroup, type TrackerRow } from "../lib/tracker";
import { contactEmail } from "./legal";
import { footer, publicBar } from "./public";
import { badgeBlock } from "./badges";
import { figs, meter, methodBlock, pageIntro, panelHead, tabs, trend, type Tab } from "./parts";
import { fmtDate, gradePill, gradeSpark, levelLabel, page, siteUrl, type H } from "./layout";

const projectUrl = (repo: string) => `/open-source/${repo}`;

function readingNote(): H {
  return methodBlock({
    title: "What we measure",
    id: "method",
    defs: [
      { term: "Finding", text: "A place where the code uses cryptography that a future quantum computer could break, or that is weak today. It is not a security hole by itself." },
      { term: "Grade", text: html`Against CNSA 2.0, the strictest public timeline, weak-today first: D or F when something can be attacked now, C when only quantum-vulnerable cryptography is left, A when nothing of either is left. <a href="/faq#grades">Every grade</a>.` },
      { term: "Scope", text: "The default branch, scanned every week on GitHub's machines with the latest qshift release. Test folders and bundled third-party code are left out. Each project page links every finding to its line on GitHub." },
      { term: "Blockchains", text: "Chains sign every transaction with ECDSA or Ed25519 because their protocol says so; one team cannot switch alone. So nearly every chain is quantum-vulnerable today, and the grade says where the code stands, not how careful the team is." },
      { term: "Private keys", text: "Keys committed to a public repository are test or example keys in almost every case. They are listed but do not count toward the grade." },
      { term: "A ?", text: "qshift found no cryptography it knows. That is not a top grade: the project may use a library qshift does not read yet." },
      { term: "Not covered", text: "How a project is deployed, protocol defences such as one-time keys, and cryptography qshift has no rule for. A grade is not an audit." },
    ],
    cta: { title: "Your own code, the same way", text: "The scanner behind these grades is open source and runs on your machine or in CI. Your code never leaves it.", buttons: [{ href: "/#how", label: "Scan your code" }, { href: "/check", label: "Check a server" }] },
  });
}

const gradeOrderAll: Grade[] = ["A+", "A", "B", "C", "D", "F"];
const gradeClass: Record<Grade, string> = { "A+": "gA", A: "gA", B: "gB", C: "gC", D: "gD", F: "gF" };

/** stacked bar of how many projects sit at each grade */
export function gradeMix(grades: Partial<Record<Grade, number>>): H {
  const shown = gradeOrderAll.filter((g) => grades[g]);
  if (!shown.length) return html`<span class="muted small">-</span>`;
  const label = shown.map((g) => `${grades[g]} at ${g}`).join(", ");
  return html`<span class="mix" role="img" aria-label="${label}" title="${label}">${shown.map((g) => html`<i class="m-${gradeClass[g]}" style="flex:${grades[g]}"></i>`)}</span>`;
}

const gradeSays: Record<string, string> = {
  "A+": "Nothing quantum-vulnerable or weak is left, and everything is at the strength of CNSA 2.0.",
  A: "Nothing quantum-vulnerable or weak is left; a few parts are below CNSA 2.0.",
  B: "Post-quantum protection is on, but several parts use weaker settings than CNSA 2.0 asks for.",
  C: "A future quantum computer could break parts of this. Nothing is weak today.",
  D: "Something here is weak already today, without any quantum computer.",
  F: "A setting is weak already today on a live server.",
};

const pctOf = (n: number, total: number) => `${total ? Math.round((n / total) * 100) : 0}%`;

/** algorithms with a bar of how many projects use them */
function algoBars(list: { algorithm: string; projects: number }[], total: number, tone: "bad" | "warn"): H {
  return html`<ul class="algo-bars">${list.map((a) => html`<li><span>${a.algorithm}</span>${meter(a.projects, total, tone)}</li>`)}</ul>`;
}

const gradeOf = (e: TrackerEntry) => (e.row && !noCryptoFound(e.row) ? e.row.grade : null);

export function gradeCounts(list: TrackerEntry[]): { grades: Partial<Record<Grade, number>>; graded: number; weak: number; vulnOnly: number; ready: number } {
  const grades: Partial<Record<Grade, number>> = {};
  let weak = 0;
  for (const e of list) {
    const g = gradeOf(e);
    if (!g) continue;
    grades[g] = (grades[g] ?? 0) + 1;
    if (e.row!.high > 0) weak++;
  }
  const graded = Object.values(grades).reduce((a, b) => a + (b ?? 0), 0);
  return { grades, graded, weak, vulnOnly: grades.C ?? 0, ready: (grades["A+"] ?? 0) + (grades.A ?? 0) };
}

interface CompareRow {
  label: string;
  href?: string;
  note?: H;
  list: TrackerEntry[];
}

/** one row per group, language or algorithm: size, grade mix, share weak today, projects with post-quantum code */
function compareTable(head: string, rows: CompareRow[], pqRepos: Set<string>): H {
  return html`<div class="tscroll"><table class="dash compare">
  <thead><tr><th scope="col">${head}</th><th scope="col" class="num">Projects</th><th scope="col">Grade mix</th><th scope="col">Weak today</th><th scope="col" class="hide-sm">Post-quantum code</th><th scope="col" class="hide-sm">Weekly trend</th></tr></thead>
  <tbody>${rows.map(({ label, href, note, list }) => {
    const c = gradeCounts(list);
    const pq = list.filter((e) => pqRepos.has(e.repo)).length;
    return html`<tr><td>${href ? html`<a class="rowlink" href="${href}"><b>${label}</b></a>` : html`<b>${label}</b>`}${note ?? ""}</td><td class="num">${list.length}</td><td class="mixcell">${gradeMix(c.grades)}</td><td>${meter(c.weak, c.graded)}</td><td class="hide-sm">${meter(pq, c.graded, "good")}</td><td class="hide-sm">${trend(weeklyShare(list), "share not weak today, week by week")}</td></tr>`;
  })}</tbody>
</table></div>`;
}

const gradeLegend = (): H => html`<p class="legend-row small muted">${gradeOrderAll.filter((g) => g !== "A+").map((g) => html`<span><i class="m-${gradeClass[g]}"></i>${g === "A" ? "A+ and A" : g}</span>`)}</p>`;

const algoLevel: Record<"high" | "critical" | "pq", H> = {
  high: html` <span class="tag bad">weak today</span>`,
  critical: html` <span class="tag warn">quantum-vulnerable</span>`,
  pq: html` <span class="tag good">post-quantum</span>`,
};

/** the same projects seen by group, by language and by algorithm */
function compareTabs(entries: TrackerEntry[], groups: { cp: CategoryPage; list: TrackerEntry[] }[], sum: CategorySummary | null): H {
  const pqRepos = new Set((sum?.postQuantum ?? []).map((p) => p.repo));
  const byLang = new Map<string, TrackerEntry[]>();
  for (const e of entries) for (const l of (e.row?.languages ?? "").split(",").filter(Boolean)) byLang.set(l, [...(byLang.get(l) ?? []), e]);
  const langs = [...byLang].filter(([, l]) => l.length > 1).sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]));
  const byRepo = new Map(entries.map((e) => [e.repo, e]));
  const algos = (sum?.algorithms ?? []).filter((a) => a.repos.length > 1);
  const list: Tab[] = [
    { id: "by-group", label: "By group", count: groups.length, body: compareTable("Group", groups.map((g) => ({ label: g.cp.title[0]!.toUpperCase() + g.cp.title.slice(1), href: `/open-source/${g.cp.slug}`, list: g.list })), pqRepos) },
  ];
  if (langs.length) list.push({ id: "by-language", label: "By language", count: langs.length, body: compareTable("Language", langs.map(([label, l]) => ({ label, list: l })), pqRepos) });
  if (algos.length) list.push({ id: "by-algorithm", label: "By algorithm", count: algos.length, body: compareTable("Algorithm", algos.map((a) => ({ label: a.algorithm, note: algoLevel[a.level], list: a.repos.map((r) => byRepo.get(r)).filter((e): e is TrackerEntry => !!e) })), pqRepos) });
  return html`${tabs("Compare the projects", list)}${gradeLegend()}`;
}

/** grade pill, or a plain mark when the scan found no cryptography */
function rowPill(r: TrackerRow): H {
  return noCryptoFound(r) ? html`<span class="pill" title="No cryptography found, so no grade">?</span>` : gradePill(r.grade);
}

const shownPill = (g: ShownGrade): H => (g === "?" ? html`<span class="pill" title="No cryptography found, so no grade">?</span>` : gradePill(g));

/** grades that moved since the scan a week before; hidden until a week of history exists */
function weekChanges(entries: TrackerEntry[]): H | string {
  if (!entries.some((e) => e.compared)) return "";
  const moved = entries.filter((e) => e.change);
  return html`<section class="panel os-week">
  <h2>Since last week</h2>
  ${moved.length
    ? html`<ul>${moved.map(
        (e) => html`<li><span class="os-week-grades">${shownPill(e.change!.from)} to ${shownPill(e.change!.to)}</span><a href="${projectUrl(e.repo)}">${e.name}</a>${e.change!.newRules ? html`<span class="muted small">after new scanner rules, not a change in the project's code</span>` : ""}</li>`,
      )}</ul>`
    : html`<p class="muted">No grade changed since last week's run.</p>`}
</section>`;
}

/** sort keys: grade by rank (A+ first), "?" and unscanned last */
const gradeRank = (e: TrackerEntry) => {
  const g = gradeOf(e);
  return g ? gradeOrderAll.indexOf(g) : 9;
};

function projectTable(list: TrackerEntry[], pq: Map<string, string[]> = new Map()): H {
  const maxHigh = Math.max(1, ...list.map((e) => e.row?.high ?? 0));
  const maxCrit = Math.max(1, ...list.map((e) => e.row?.critical ?? 0));
  const bar = (n: number, max: number, tone: string) => html`<span class="cbar ${tone}"><b>${n}</b><i style="width:${Math.max(n ? 4 : 0, Math.round((n / max) * 100))}%"></i></span>`;
  return html`<div class="tscroll"><table class="dash" data-sortable>
    <thead><tr><th scope="col" data-sort="grade" aria-sort="none"><button type="button">Grade</button></th><th scope="col" data-sort="name" aria-sort="none"><button type="button">Project</button></th><th scope="col" data-sort="high" aria-sort="none"><button type="button"><span class="th-long">${levelLabel.high}</span><span class="th-short" title="${levelLabel.high}">Weak</span></button></th><th scope="col" data-sort="crit" aria-sort="none"><button type="button"><span class="th-long">${levelLabel.critical}</span><span class="th-short" title="${levelLabel.critical}">Quantum</span></button></th><th scope="col" class="hide-sm">Post-quantum code</th><th scope="col" class="hide-sm">Trend</th></tr></thead>
    <tbody>${list.map((e) => {
      const algos = pq.get(e.repo) ?? [];
      return e.row
        ? html`<tr data-name="${e.name.toLowerCase()} ${e.repo.toLowerCase()}" data-grade="${gradeRank(e)}" data-high="${e.row.high}" data-crit="${e.row.critical}"><td>${rowPill(e.row)}</td><td class="cell"><a class="rowlink" href="${projectUrl(e.repo)}"><b>${e.name}</b></a><span>${e.repo}${e.row.languages ? html`<span class="hide-sm">, ${e.row.languages.replace(/,/g, ", ")}</span>` : ""}</span></td><td>${bar(e.row.high, maxHigh, "bad")}</td><td>${bar(e.row.critical, maxCrit, "warn")}</td><td class="hide-sm">${algos.length ? html`<span class="pq-tags">${algos.map((a) => html`<span class="tag good">${a}</span>`)}</span>` : html`<span class="muted small">none found</span>`}</td><td class="hide-sm tcell">${gradeSpark(e.history)}<span class="muted small d-block">${fmtDate(e.row.scanned_at)}</span></td></tr>`
        : html`<tr data-name="${e.name.toLowerCase()} ${e.repo.toLowerCase()}" data-grade="10" data-high="-1" data-crit="-1"><td><span class="pill">-</span></td><td class="cell"><b>${e.name}</b><span>${e.repo}, waiting for its first scan</span></td><td>-</td><td>-</td><td class="hide-sm"></td><td class="hide-sm"></td></tr>`;
    })}</tbody>
  </table></div>`;
}

const gradeOrder: Grade[] = ["A+", "A", "B", "C", "D", "F"];

/** one sentence on how a category's projects are spread over the grades */
export function categoryLine(cp: CategoryPage, entries: TrackerEntry[], sum: CategorySummary): string {
  const parts = gradeOrder.filter((g) => sum.grades[g]).map((g) => `${sum.grades[g]} at ${g}`);
  return `qshift grades ${sum.graded} of ${entries.length} open-source ${cp.title} against CNSA 2.0: ${parts.join(", ") || "none graded yet"}. ${sum.weakToday} of them ${sum.weakToday === 1 ? "uses" : "use"} cryptography that is weak already today.`;
}

export function trackerCategoryPage(cp: CategoryPage, entries: TrackerEntry[], sum: CategorySummary, card: string | null = null): H {
  const pq = new Map(sum.postQuantum.map((p) => [p.repo, p.algorithms]));
  return page(
    `Post-quantum readiness of ${cp.title} - QShift Labs`,
    html`${publicBar()}
<main class="wrap os dash">
  <p class="eyebrow-line"><span class="ctx">post-quantum readiness of ${cp.title}</span><a href="/open-source">Open-source tracker</a> ${categoryPages.filter((c) => c.id !== cp.id).map((c) => html`<a href="/open-source/${c.slug}">${c.title[0]!.toUpperCase() + c.title.slice(1)}</a>`)}</p>
  ${dashHead(gradeCounts(entries), entries.length, pq.size, entries.reduce((m, e) => Math.max(m, e.row?.scanned_at ?? 0), 0), cp.title, [{ title: cp.title[0]!.toUpperCase() + cp.title.slice(1), list: entries }])}
  <p class="dash-intro">${cp.intro}${cp.id === "chains" ? html` Coin grades by ticker symbol are in <a href="/api">the free API</a>.` : ""}</p>
  ${weekChanges(entries)}
  ${sum.vulnerable.length || sum.weak.length
    ? html`<div class="cols even os-common">
    ${sum.weak.length ? html`<section class="panel">${panelHead("Most common weak today", "projects that use it")}${algoBars(sum.weak, sum.graded, "bad")}</section>` : ""}
    ${sum.vulnerable.length ? html`<section class="panel">${panelHead("Most common quantum-vulnerable", "projects that use it")}${algoBars(sum.vulnerable, sum.graded, "warn")}</section>` : ""}
  </div>`
    : ""}
  <section class="panel os-cat">
    <div class="panel-head"><h2>All ${cp.title}</h2><span class="muted small">click a column to sort</span></div>
    ${projectTable(entries, pq)}
  </section>
  ${readingNote()}
</main>
<script src="/js/tracker.js" defer></script>
${footer()}`,
    { bodyClass: "site", meta: { path: `/open-source/${cp.slug}`, description: categoryLine(cp, entries, sum), ...(card ? { image: `${siteUrl}/open-source/${cp.slug}/card.png?v=${card}`, imageAlt: `Post-quantum readiness of ${cp.title}: grades of ${sum.graded} projects` } : {}) } },
  );
}

/** what the weekly scans show across all projects; every number comes from the latest scans */
export function trackerFindingsPage(entries: TrackerEntry[], all: CategorySummary, cats: { cp: CategoryPage; entries: TrackerEntry[]; sum: CategorySummary }[], card: string | null = null): H {
  const scanned = entries.filter((e) => e.row);
  const last = scanned.length ? Math.max(...scanned.map((e) => e.row!.scanned_at)) : 0;
  const ready = (all.grades["A+"] ?? 0) + (all.grades.A ?? 0);
  const weakOnes = (all.grades.D ?? 0) + (all.grades.F ?? 0);
  const name = (repo: string) => entries.find((e) => e.repo === repo)?.name ?? repo;
  const desc = `What weekly scans of ${all.graded} well-known open-source projects show: ${ready} reach grade A, ${weakOnes} use cryptography that is weak already today, and ${all.postQuantum.length} already contain post-quantum algorithms.`;
  return page(
    "What we found in open source - QShift Labs",
    html`${publicBar()}
<main class="wrap os os-found dash">
  ${pageIntro({ ctx: `across all ${entries.length} tracked projects`, live: true, links: [{ href: "/open-source", label: "All projects" }, { href: "#groups", label: "Side by side" }, { href: "#method", label: "How it is measured" }], title: "What we found in open source", lead: `qshift scans ${entries.length} well-known public projects every week and grades them against CNSA 2.0. These are the patterns across all of them, from the latest scans${last ? `, ${fmtDate(last)}` : ""}.` })}
  ${figs([{ label: "graded", value: all.graded, note: "projects" }, { label: "weak today (D, F)", value: weakOnes, note: pctOf(weakOnes, all.graded), tone: "bad" }, { label: "quantum-vulnerable only (C)", value: all.grades.C ?? 0, note: pctOf(all.grades.C ?? 0, all.graded), tone: "warn" }, { label: "carry post-quantum code", value: all.postQuantum.length, note: pctOf(all.postQuantum.length, all.graded), tone: "good" }], 4)}
  <div class="cols even os-common">
    ${all.weak.length ? html`<section class="panel">${panelHead("Most common weak today", "projects that use it")}${algoBars(all.weak, all.graded, "bad")}<p class="take">Breakable now, no quantum computer needed. Often a checksum or an old protocol kept for compatibility: the cheapest fix with the biggest effect on the grade.</p></section>` : ""}
    ${all.vulnerable.length ? html`<section class="panel">${panelHead("Most common quantum-vulnerable", "projects that use it")}${algoBars(all.vulnerable, all.graded, "warn")}<p class="take">Fine today, broken by a large quantum computer. Expected for now: the post-quantum standards are from 2024 and most libraries are only now shipping them.</p></section>` : ""}
  </div>
  ${all.postQuantum.length
    ? html`<section class="panel">
    ${panelHead(`${all.postQuantum.length} ${plural(all.postQuantum.length, "project already carries", "projects already carry")} post-quantum code`, "next to the classic code, so not ready yet")}
    <ul class="pq-grid">${all.postQuantum.map((p) => {
      const e = entries.find((x) => x.repo === p.repo);
      return html`<li><a href="${projectUrl(p.repo)}">${e?.row ? rowPill(e.row) : ""}<b>${name(p.repo)}</b></a><span class="pq-tags">${p.algorithms.map((a) => html`<span class="tag good">${a}</span>`)}</span></li>`;
    })}</ul>
  </section>`
    : ""}

  <section class="panel" id="groups">
    ${panelHead("Side by side", "the same projects, three ways")}
    ${compareTabs(entries, cats.map((c) => ({ cp: c.cp, list: c.entries })), all)}
  </section>

  ${readingNote()}
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: "/open-source/findings", description: desc, ...(card ? { image: `${siteUrl}/open-source/card.png?v=${card}`, imageAlt: `Post-quantum readiness grades of ${entries.length} open-source projects` } : {}) } },
  );
}

const ladderSteps: { g: Grade; says: string }[] = [
  { g: "F", says: "weak on a live server" },
  { g: "D", says: "weak today" },
  { g: "C", says: "quantum-vulnerable" },
  { g: "B", says: "post-quantum, settings below the profile" },
  { g: "A", says: "a few parts below the profile" },
  { g: "A+", says: "at CNSA 2.0 strength" },
];

/** every project as one tile, grouped by field, best grade first */
function projectWall(groups: { title: string; list: TrackerEntry[] }[]): H {
  return html`<div class="wall" aria-label="Every tracked project by grade">${groups.map(
    (g) => html`<div class="wall-row"><span class="wall-label">${g.title}</span><div class="wall-tiles">${g.list
      .slice()
      .sort((a, b) => gradeRank(a) - gradeRank(b) || a.name.localeCompare(b.name))
      .map((e) => {
        const gr = gradeOf(e);
        return html`<a class="tile ${gr ? gradeClass[gr] : "g-none"}" href="${projectUrl(e.repo)}" title="${e.name}: ${gr ?? "no grade"}"><span>${gr ?? "?"}</span><em>${e.name}</em></a>`;
      })}</div></div>`,
  )}</div>`;
}

/** how many projects stand on each step from F to A+ */
function gradeLadder(c: ReturnType<typeof gradeCounts>): H {
  const max = Math.max(1, ...ladderSteps.map((s) => c.grades[s.g] ?? 0));
  return html`<div class="ladder" role="img" aria-label="${ladderSteps.map((s) => `${c.grades[s.g] ?? 0} at ${s.g}`).join(", ")}">${ladderSteps.map((s, i) => {
    const n = c.grades[s.g] ?? 0;
    return html`<div class="step-col s-${gradeClass[s.g]}${n ? "" : " zero"}"><b class="step-n">${n}</b><div class="step-bar"><i style="height:${n ? Math.max(6, Math.round((n / max) * 100)) : 0}%"></i></div><span class="step-g">${s.g}</span><span class="step-says">${s.says}</span>${i === 3 ? html`<span class="step-line" aria-hidden="true"></span>` : ""}</div>`;
  })}</div>
<p class="ladder-note">Left of the line: the code still depends on cryptography a quantum computer breaks. Right of it: the move to post-quantum is done, and the grade says how close it is to the profile.</p>`;
}

/** headline, the wall of projects, the ladder and four figures */
function dashHead(c: ReturnType<typeof gradeCounts>, total: number, pqCount: number, last: number, what: string, groups: { title: string; list: TrackerEntry[] }[]): H {
  const pct = (n: number) => (c.graded ? Math.round((n / c.graded) * 100) : 0);
  //the headline follows the numbers: none, only a few, most or all
  const lead = !c.graded
    ? html`${total} ${what} on the list, first scans on the way.`
    : !c.ready
      ? html`None of ${c.graded} ${what} is post-quantum ready yet.`
      : c.ready === c.graded
        ? html`All <span class="hl good">${c.ready} of ${c.graded}</span> ${what} are post-quantum ready.`
        : html`${c.ready * 2 > c.graded ? "" : "Only "}<span class="hl good">${c.ready} of ${c.graded}</span> ${what} ${c.ready === 1 ? "is" : "are"} post-quantum ready.`;
  return html`<section class="dash-top">
  <div class="dash-copy">
    <h1 class="dash-h1">${lead}</h1>
    <p class="dash-sub">Every week the open-source qshift scanner reads their public code and grades it against CNSA 2.0, the strictest published timeline.${last ? html` Last run <span class="fig">${fmtDate(last)}</span>.` : ""}</p>
    <dl class="figs">
      <div><dt>weak today</dt><dd class="bad">${c.weak}<small>${pct(c.weak)}%</small></dd></div>
      <div><dt>quantum-vulnerable only</dt><dd class="warn">${c.vulnOnly}<small>${pct(c.vulnOnly)}%</small></dd></div>
      <div><dt>carry post-quantum code</dt><dd class="good">${pqCount}<small>${pct(pqCount)}%</small></dd></div>
      <div><dt>not weak today, week by week</dt><dd class="dd-trend">${trend(weeklyShare(groups.flatMap((g) => g.list)), "share not weak today, week by week")}</dd></div>
    </dl>
  </div>
  ${projectWall(groups)}
</section>
<section class="panel ladder-panel">
  <div class="panel-head"><h2>Where the projects stand</h2><span class="muted small">grades from F to A+</span></div>
  ${gradeLadder(c)}
</section>`;
}

export function trackerPage(entries: TrackerEntry[], sum: CategorySummary | null = null, card: string | null = null): H {
  const scanned = entries.filter((e) => e.row);
  const last = scanned.length ? Math.max(...scanned.map((e) => e.row!.scanned_at)) : 0;
  const pq = new Map((sum?.postQuantum ?? []).map((p) => [p.repo, p.algorithms]));
  const groups = categoryPages.map((cp) => ({ cp, list: entries.filter((e) => e.category === cp.id) })).filter((g) => g.list.length);
  const c = gradeCounts(entries);
  return page(
    "Post-quantum readiness of open source - QShift Labs",
    html`${publicBar()}
<main class="wrap os dash">
  <p class="eyebrow-line"><span class="live-dot"></span><span class="ctx">open-source tracker, scanned weekly</span><a href="/open-source/findings">What we found</a><a href="#method">How it is measured</a><a href="/open-source.json">Data as JSON</a></p>
  ${dashHead(c, entries.length, pq.size, last, "well-known open-source projects", groups.map((g) => ({ title: trackerCategories[g.cp.id] ?? g.cp.title, list: g.list })))}
  ${weekChanges(entries)}
  <section class="panel" id="compare">
    ${panelHead("Side by side", "the same projects, three ways")}
    ${compareTabs(entries, groups, sum)}
  </section>
  <div class="dash-tools" data-os-tools>
    <nav class="chips" aria-label="Groups">${groups.map((g) => html`<a class="chip" href="#g-${g.cp.slug}">${trackerCategories[g.cp.id]}</a>`)}</nav>
    <label class="search"><span class="sr-only">Find a project</span><input type="search" placeholder="Find a project" data-os-search autocomplete="off"></label>
  </div>
  ${groups.map(
    (g) => html`<section class="panel os-cat" id="g-${g.cp.slug}" data-os-group>
  <div class="panel-head"><h2><a href="/open-source/${g.cp.slug}">${trackerCategories[g.cp.id]}</a></h2><span class="muted small">${g.list.length} ${plural(g.list.length, "project", "projects")}, click a column to sort</span></div>
  ${projectTable(g.list, pq)}
</section>`,
  )}
  <p class="empty" data-os-none hidden>No project matches. To suggest one, write to <a href="mailto:${contactEmail}">${contactEmail}</a>.</p>
  ${readingNote()}
  <section class="os-more small muted">
    <p>The list and the workflow that scans it are in the <a href="https://github.com/qshiftlabs/qshift/tree/main/tracker">qshift repository</a>. To suggest a project, write to <a href="mailto:${contactEmail}">${contactEmail}</a>. The data is also at <a href="/open-source.json">/open-source.json</a>, and the <a href="/api">free API</a> gives every project and coin as JSON, with a badge and a grade icon for other sites. See also <a href="/top-sites">the top websites</a>.</p>
  </section>
</main>
<script src="/js/tracker.js" defer></script>
${footer()}`,
    { bodyClass: "site", meta: { path: "/open-source", ...(card ? { image: `${siteUrl}/open-source/card.png?v=${card}`, imageAlt: `Post-quantum readiness grades of ${entries.length} open-source projects` } : {}), description: `Post-quantum readiness grades of ${entries.length} well-known open-source projects, scanned every week from their public code: what a future quantum computer could break, what is weak today, and where in the code.` } },
  );
}

function places(repo: string, sha: string, g: TrackerGroup): H {
  return html`<ul class="os-places">${g.places.map(
    (p) => html`<li><a href="https://github.com/${repo}/blob/${sha}/${p.path}${p.line ? `#L${p.line}` : ""}" rel="nofollow noopener"><code>${p.path}${p.line ? `:${p.line}` : ""}</code></a></li>`,
  )}${g.count > g.places.length ? html`<li class="muted small">and ${g.count - g.places.length} more</li>` : ""}</ul>`;
}

function groupList(repo: string, sha: string, list: TrackerGroup[]): H {
  return html`${list.map(
    (g) => html`<article class="os-group lv-${g.level}">
  <h4><span class="lvtag lv-${g.level}">${levelLabel[g.level] ?? g.level}</span>${g.algorithm || g.rule} <span class="muted small">${g.count} ${plural(g.count, "place", "places")}</span></h4>
  ${g.description ? html`<p>${g.description}</p>` : ""}
  ${g.fix ? html`<p class="muted small">Fix: ${g.fix}</p>` : ""}
  ${places(repo, sha, g)}
</article>`,
  )}`;
}

function followForm(p: TrackedProject): H {
  return html`<form class="panel os-follow" method="post" action="/open-source/${p.repo}/follow">
<label for="follow-email"><b>Mail me when the grade of ${p.name} changes</b><span class="muted small">One mail per change, after the weekly scan. Confirm first, stop any time.</span></label>
<div class="os-follow-row"><input id="follow-email" type="email" name="email" required maxlength="200" autocomplete="email" placeholder="you@example.com"><input type="text" name="website" tabindex="-1" autocomplete="off" class="hp" aria-hidden="true"><button class="btn" type="submit">Follow</button></div>
<label class="os-follow-weekly small"><input type="checkbox" name="weekly" value="1"> Also a short weekly summary when the counts change, not only the grade</label>
</form>`;
}

/** the few changes that raise the grade most, in order */
function improveView(p: TrackedProject, r: TrackerRow, groups: TrackerGroup[]): H | string {
  const steps = improveSteps(p, r, groups);
  if (!steps.length) return "";
  return html`<section class="panel os-improve"><h2>How to raise the grade</h2>
<p class="muted">The changes that move the grade most, in this order. Each step counts the places from the list below.</p>
<ol class="os-steps">${steps.map(
    (s) => html`<li><div class="os-step-head"><b>${s.title}</b>${s.from !== s.to ? html`<span class="os-step-grade">${gradePill(s.from)} to ${gradePill(s.to)}</span>` : ""}</div>
<p>${s.count} ${plural(s.count, "place", "places")}${s.where ? html`, ${s.count === 1 ? "" : "most of them "}in <code>${s.where}</code>` : ""}.${s.fix ? ` ${s.fix}` : ""}</p>
${s.protocolBound ? html`<p class="muted small">If this is the signature on the chain's transactions, it changes only when the whole network agrees on a new one.</p>` : ""}</li>`,
  )}</ol></section>`;
}

export function trackedProjectPage(d: { project: TrackedProject; row: TrackerRow | null; groups: TrackerGroup[]; history: { scanned_at: number; grade: string; commit_sha: string }[]; cardCommit?: string | null }): H {
  const { project: p, row: r, groups } = d;
  const ready = groups.filter((g) => g.level === "ok");
  const cp = categoryPages.find((c) => c.id === p.category);
  const body = r
    ? html`${figs([{ label: "weak today", value: r.high, tone: r.high ? "bad" : undefined }, { label: "quantum-vulnerable", value: r.critical, tone: r.critical ? "warn" : undefined }, { label: "post-quantum, below the profile", value: r.medium }, { label: "ready", value: r.ok, tone: r.ok ? "good" : undefined }], 4)}
<p class="scan-meta">scanned ${fmtDate(r.scanned_at)} at <a href="https://github.com/${p.repo}/tree/${r.commit_sha}" rel="nofollow noopener">${r.commit_sha.slice(0, 10)}</a>, ${r.files} files${r.languages ? `, ${r.languages.replace(/,/g, ", ")}` : ""}, against ${profileNames[r.profile as Profile] ?? r.profile}, qshift ${r.tool_version}${r.waiting ? `, ${r.waiting} waiting on others` : ""}${r.suppressed ? `, ${r.suppressed} accepted in the project's own code` : ""}</p>
${noCryptoFound(r) ? "" : improveView(p, r, groups)}
${followForm(p)}
${priorities.map((pr) => {
  const list = groups.filter((g) => g.priority === pr.id);
  if (!list.length) return "";
  return html`<section class="panel os-prio"><h2>${pr.title}</h2><p class="muted">${pr.why}</p>${groupList(p.repo, r.commit_sha, list)}</section>`;
})}
${ready.length ? html`<section class="panel os-prio"><h2>Already post-quantum or strong enough</h2>${groupList(p.repo, r.commit_sha, ready)}</section>` : ""}
${noCryptoFound(r) ? html`<section class="panel"><p><b>No cryptography found, so no grade.</b> qshift found no cryptographic code, library or setting it knows in this project. That does not prove there is none: the project may use a library qshift does not read yet.</p></section>` : groups.length || r.high + r.critical + r.medium ? "" : html`<section class="panel"><p>No cryptography found that is weak today, quantum-vulnerable or below the profile.</p></section>`}
${d.history.length > 1 ? html`<section class="panel os-prio"><h2>Earlier scans</h2><table class="compact"><tbody>${d.history.map((h) => html`<tr><td>${gradePill(h.grade)}</td><td>${fmtDate(h.scanned_at)}</td><td><code>${h.commit_sha.slice(0, 10)}</code></td></tr>`)}</tbody></table></section>` : ""}
<section class="panel os-badge"><h2>Badge for this project</h2><p class="muted">Show this grade on a site, in a list or in a README; it follows the weekly scan. The same grade as data: <a href="/api">the free API</a>.</p>${badgeBlock(p.repo)}</section>`
    : html`<section class="panel"><p>Not scanned yet. The tracker runs every week.</p></section>`;
  return page(
    `${p.name}: post-quantum readiness - QShift Labs`,
    html`${publicBar()}
<main class="wrap os">
  <p class="eyebrow-line"><a href="/open-source">Open-source tracker</a>${cp ? html`<a href="/open-source/${cp.slug}">${cp.title[0]!.toUpperCase() + cp.title.slice(1)}</a>` : ""}<a href="https://github.com/${p.repo}" rel="nofollow noopener">github.com/${p.repo}</a></p>
  <div class="proj-head">${r ? rowPill(r) : html`<span class="pill">-</span>`}<div><h1 class="dash-h1">${p.name}</h1><p class="dash-sub">${r && !noCryptoFound(r) ? gradeSays[r.grade] ?? "" : ""}</p></div></div>
  ${body}
  <p class="muted small os-scope">This is what the qshift scanner found in the public code at the commit named, with test and example folders left out. A scanner reports what it finds; it cannot prove that no other cryptography is used. It is not an audit and says nothing about how the project is run.</p>
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: `/open-source/${p.repo}`, grade: r && !noCryptoFound(r) ? r.grade : undefined, ...(r && d.cardCommit === r.commit_sha ? { image: `${siteUrl}/open-source/${p.repo}/card.png?c=${r.commit_sha.slice(0, 10)}`, imageAlt: `${p.name}: post-quantum readiness ${noCryptoFound(r) ? "not graded" : `grade ${r.grade}`}` } : {}), description: r && noCryptoFound(r) ? `qshift found no cryptography it knows in ${p.name}, so it gives no grade. Scanned every week from its public code.` : r ? `${p.name} gets post-quantum readiness grade ${r.grade} against ${profileNames[r.profile as Profile] ?? r.profile}: ${r.high} weak today, ${r.critical} quantum-vulnerable, ${r.medium} below the profile, ${r.ok} ready. Scanned every week from its public code, with every place linked.` : `${p.name} is on the QShift Labs open-source tracker and has not been scanned yet.` } },
  );
}

/** the table as data, for anyone who wants to reuse it */
export function trackerJson(entries: TrackerEntry[], appUrl: string) {
  return {
    source: `${appUrl.replace(/\/$/, "")}/open-source`,
    categories: categoryPages.map((c) => ({ id: c.id, slug: c.slug, title: c.title })),
    projects: entries.map((e) => projectJson(e, appUrl)),
  };
}

/** one project as data; the badge, icon and api addresses go with it so a site can show it without building them */
export function projectJson(e: TrackerEntry, appUrl: string) {
  const site = appUrl.replace(/\/$/, "");
  return {
    repo: e.repo,
    name: e.name,
    category: e.category,
    ...(e.row
      ? {
          grade: noCryptoFound(e.row) ? null : e.row.grade,
          ...(noCryptoFound(e.row) ? { noCryptoFound: true } : {}),
          profile: e.row.profile,
          commit: e.row.commit_sha,
          scannedAt: new Date(e.row.scanned_at).toISOString(),
          weakToday: e.row.high,
          quantumVulnerable: e.row.critical,
          belowProfile: e.row.medium,
          ready: e.row.ok,
          waiting: e.row.waiting,
          ...(e.change ? { sinceLastWeek: { from: e.change.from === "?" ? null : e.change.from, to: e.change.to === "?" ? null : e.change.to, newScannerRules: e.change.newRules } } : {}),
        }
      : { grade: null }),
    page: `${site}/open-source/${e.repo}`,
    badge: `${site}/open-source/${e.repo}/badge.svg`,
    icon: `${site}/open-source/${e.repo}/badge.svg?style=icon`,
    api: `${site}/api/v1/projects/${e.repo}`,
  };
}
