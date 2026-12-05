import { html } from "hono/html";
import { plural, profileNames, type Grade, type Profile } from "../lib/grade";
import { priorities } from "../lib/pack";
import { categoryPages, improveSteps, noCryptoFound, trackerCategories, type CategoryPage, type CategorySummary, type ShownGrade, type TrackedProject, type TrackerEntry, type TrackerGroup, type TrackerRow } from "../lib/tracker";
import { contactEmail } from "./legal";
import { footer, publicBar } from "./public";
import { badgeBlock } from "./badges";
import { fmtDate, gradePill, gradeSpark, levelLabel, page, siteUrl, type H } from "./layout";

const projectUrl = (repo: string) => `/open-source/${repo}`;

function readingNote(): H {
  return html`<section class="panel os-note">
  <h2>How to read this</h2>
  <ul>
    <li>A finding is a place where the code uses cryptography that a future quantum computer could break, or that is weak today. It is not a security hole by itself.</li>
    <li>Blockchains sign every transaction with ECDSA or Ed25519 because their protocol says so. One team cannot switch alone: the whole network has to agree on a new signature. So nearly every chain shows as quantum-vulnerable today, and the grade says where the code stands, not how careful the team is.</li>
    <li>Grades follow CNSA 2.0, the strictest public timeline. Test folders are left out. Each project page links every finding to the exact line on GitHub, so you can check it yourself.</li>
    <li>Private keys committed to a public repository are test or example keys in almost every case, since a real secret would be public already. They do not count toward the grade here.</li>
    <li>A ? means qshift found no cryptography it knows in the project. That is not a top grade: the project may use a library qshift does not read yet.</li>
  </ul>
</section>`;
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

function projectTable(list: TrackerEntry[]): H {
  return html`<table>
    <thead><tr><th scope="col">Grade</th><th scope="col">Project</th><th scope="col" class="num"><span class="th-long">${levelLabel.high}</span><span class="th-short" title="${levelLabel.high}">Weak</span></th><th scope="col" class="num"><span class="th-long">${levelLabel.critical}</span><span class="th-short" title="${levelLabel.critical}">Quantum</span></th><th scope="col" class="hide-sm">Scanned</th><th scope="col" class="hide-sm">Trend</th></tr></thead>
    <tbody>${list.map((e) =>
      e.row
        ? html`<tr><td>${rowPill(e.row)}</td><td class="cell"><a class="rowlink" href="${projectUrl(e.repo)}"><b>${e.name}</b></a><span>${e.repo}${e.row.languages ? html`<span class="hide-sm">, ${e.row.languages.replace(/,/g, ", ")}</span>` : ""}</span></td><td class="num">${e.row.high}</td><td class="num">${e.row.critical}</td><td class="hide-sm">${fmtDate(e.row.scanned_at)}</td><td class="hide-sm">${gradeSpark(e.history)}</td></tr>`
        : html`<tr><td><span class="pill">-</span></td><td class="cell"><b>${e.name}</b><span>${e.repo}, waiting for its first scan</span></td><td class="num">-</td><td class="num">-</td><td class="hide-sm">-</td><td class="hide-sm"></td></tr>`,
    )}</tbody>
  </table>`;
}

const gradeOrder: Grade[] = ["A+", "A", "B", "C", "D", "F"];

/** one sentence on how a category's projects are spread over the grades */
export function categoryLine(cp: CategoryPage, entries: TrackerEntry[], sum: CategorySummary): string {
  const parts = gradeOrder.filter((g) => sum.grades[g]).map((g) => `${sum.grades[g]} at ${g}`);
  return `qshift grades ${sum.graded} of ${entries.length} open-source ${cp.title} against CNSA 2.0: ${parts.join(", ") || "none graded yet"}. ${sum.weakToday} of them ${sum.weakToday === 1 ? "uses" : "use"} cryptography that is weak already today.`;
}

export function trackerCategoryPage(cp: CategoryPage, entries: TrackerEntry[], sum: CategorySummary, card: string | null = null): H {
  const algoList = (list: { algorithm: string; projects: number }[]) =>
    html`<ul class="os-algos">${list.map((a) => html`<li><b>${a.algorithm}</b><span class="muted">in ${a.projects} of ${sum.graded} ${plural(sum.graded, "project", "projects")}</span></li>`)}</ul>`;
  const ready = (sum.grades["A+"] ?? 0) + (sum.grades.A ?? 0);
  return page(
    `Post-quantum readiness of ${cp.title} - QShift Labs`,
    html`${publicBar()}
<main class="wrap os">
  <p class="small"><a href="/open-source">Open source</a></p>
  <h1>Post-quantum readiness of ${cp.title}</h1>
  <p class="lead">${cp.intro}</p>
  ${cp.id === "chains" ? html`<p class="small">Coin grades for listings and wallets, by ticker symbol: <a href="/api">the free API</a>.</p>` : ""}
  <section class="panel os-sum">
    <div class="os-stats">
      <div><b>${sum.graded}</b><span>${plural(sum.graded, "project", "projects")} graded</span></div>
      <div><b>${sum.weakToday}</b><span>with something weak today (grade D)</span></div>
      <div><b>${sum.grades.C ?? 0}</b><span>only quantum-vulnerable (grade C)</span></div>
      <div><b>${ready}</b><span>post-quantum ready (A or better)</span></div>
    </div>
    ${sum.vulnerable.length ? html`<h2>Most common quantum-vulnerable cryptography</h2>${algoList(sum.vulnerable)}` : ""}
    ${sum.weak.length ? html`<h2>Most common cryptography that is weak today</h2>${algoList(sum.weak)}` : ""}
  </section>
  ${weekChanges(entries)}
  <section class="panel os-cat">
    <h2>All ${cp.title}</h2>
    ${projectTable(entries)}
  </section>
  <section class="os-more">
    <p>Other groups: ${categoryPages.filter((c) => c.id !== cp.id).map((c, i) => html`${i ? ", " : ""}<a href="/open-source/${c.slug}">${c.title}</a>`)}. Every project page links each finding to its line of code. <a href="/open-source">All projects and how to read the grades</a>.</p>
    <p><a class="btn pri" href="/check">Check your own server</a> <a class="btn" href="/#how">Scan your own code</a></p>
  </section>
</main>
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
  const top = (l: { algorithm: string; projects: number }[], n: number) => l.slice(0, n).map((a) => `${a.algorithm} (${a.projects})`).join(", ");
  const desc = `What weekly scans of ${all.graded} well-known open-source projects show: ${ready} reach grade A, ${weakOnes} use cryptography that is weak already today, and ${all.postQuantum.length} already contain post-quantum algorithms.`;
  return page(
    "What we found in open source - QShift Labs",
    html`${publicBar()}
<main class="wrap os os-found">
  <p class="small"><a href="/open-source">Open source</a></p>
  <h1>What we found in open source</h1>
  <p class="lead">qshift scans ${entries.length} well-known public projects every week and grades them against CNSA 2.0. These are the patterns across all of them. The numbers come from the latest scans${last ? `, ${fmtDate(last)}` : ""}, and change when the projects or the scanner change.</p>

  <section class="panel os-sum">
    <div class="os-stats">
      <div><b>${all.graded}</b><span>projects graded</span></div>
      <div><b>${weakOnes}</b><span>with something weak today (D or F)</span></div>
      <div><b>${all.grades.C ?? 0}</b><span>only quantum-vulnerable (C)</span></div>
      <div><b>${ready}</b><span>post-quantum ready (A or better)</span></div>
    </div>
  </section>

  <section class="panel os-point">
    <h2>${ready ? `Only ${ready} of ${all.graded} projects ${ready === 1 ? "is" : "are"} post-quantum ready` : `None of the ${all.graded} projects is post-quantum ready yet`}</h2>
    <p>Almost every project still signs or exchanges keys with RSA, elliptic curves or classic Diffie-Hellman, which a large quantum computer could break. The most common: ${top(all.vulnerable, 5)}, counted in projects. That is expected today: the post-quantum standards are from 2024 and most libraries are only now shipping them.</p>
  </section>

  <section class="panel os-point">
    <h2>${weakOnes} of ${all.graded} have a problem that does not need a quantum computer</h2>
    <p>More projects lose points for cryptography that is weak already today than for quantum risk alone. The most common: ${top(all.weak, 5)}. Often it is a checksum or an old protocol kept for compatibility, so not every place is a hole, but each one is worth a look, and it is usually the cheapest fix with the biggest effect on the grade.</p>
  </section>

  ${all.postQuantum.length
    ? html`<section class="panel os-point">
    <h2>${all.postQuantum.length} ${plural(all.postQuantum.length, "project already contains", "projects already contain")} post-quantum algorithms</h2>
    <p>The move has started. These projects have post-quantum code next to the classic one, mostly as an option or for key exchange:</p>
    <ul class="os-algos">${all.postQuantum.map((p) => html`<li><a href="${projectUrl(p.repo)}"><b>${name(p.repo)}</b></a><span class="muted">${p.algorithms.join(", ")}</span></li>`)}</ul>
    <p class="muted small">Having the algorithm in the code does not make a project ready: the grade also counts every classic place still in use.</p>
  </section>`
    : ""}

  <section class="panel os-point">
    <h2>By group</h2>
    <ul class="os-groups">${cats.map((c) => html`<li><a href="/open-source/${c.cp.slug}"><b>${c.cp.title[0]!.toUpperCase() + c.cp.title.slice(1)}</b></a><p>${categoryLine(c.cp, c.entries, c.sum)}${c.sum.weak[0] ? ` Most common weak: ${c.sum.weak[0].algorithm}.` : ""}${c.sum.vulnerable[0] ? ` Most common quantum-vulnerable: ${c.sum.vulnerable[0].algorithm}.` : ""}</p></li>`)}</ul>
  </section>

  <section class="panel os-note">
    <h2>How these numbers are made</h2>
    <ul>
      <li>Each project's default branch is scanned every week on GitHub's machines with the latest qshift release, the same open-source scanner anyone can run.</li>
      <li>Test folders, bundled third-party code and private keys committed to a public repository are left out of the grade. Each project page links every finding to its line, so you can check it.</li>
      <li>A scanner reports what it finds in code. It does not see protocol defenses (such as one-time keys) or how a project is deployed, so a grade is not an audit.</li>
    </ul>
  </section>

  <section class="os-more">
    <p><a class="btn pri" href="/open-source">See all ${entries.length} projects</a> <a class="btn" href="/check">Check your own server</a></p>
  </section>
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: "/open-source/findings", description: desc, ...(card ? { image: `${siteUrl}/open-source/card.png?v=${card}`, imageAlt: `Post-quantum readiness grades of ${entries.length} open-source projects` } : {}) } },
  );
}

export function trackerPage(entries: TrackerEntry[], card: string | null = null): H {
  const scanned = entries.filter((e) => e.row);
  const last = scanned.length ? Math.max(...scanned.map((e) => e.row!.scanned_at)) : 0;
  const cats = Object.keys(trackerCategories);
  return page(
    "Post-quantum readiness of open source - QShift Labs",
    html`${publicBar()}
<main class="wrap os">
  <h1>Post-quantum readiness of open source</h1>
  <p class="lead">Every week qshift scans ${entries.length} well-known public projects on GitHub's own machines and publishes what it finds: the same scanner and grades you can run on your own code.${last ? ` Last run ${fmtDate(last)}.` : ""}</p>
  <p><a href="/open-source/findings">What we found across all projects</a></p>
  ${weekChanges(entries)}
  ${readingNote()}
  ${cats.map((cat) => {
    const list = entries.filter((e) => e.category === cat);
    if (!list.length) return "";
    const cp = categoryPages.find((c) => c.id === cat);
    return html`<section class="panel os-cat">
  <h2>${cp ? html`<a href="/open-source/${cp.slug}">${trackerCategories[cat]}</a>` : trackerCategories[cat]}</h2>
  ${projectTable(list)}
</section>`;
  })}
  <section class="os-more">
    <p>The list and the workflow that scans it are in the <a href="https://github.com/qshiftlabs/qshift/tree/main/tracker">qshift repository</a>. To suggest a project, write to <a href="mailto:${contactEmail}">${contactEmail}</a>. The data is also at <a href="/open-source.json">/open-source.json</a>, and the <a href="/api">free API</a> gives every project and coin as JSON, with a badge and a grade icon for other sites. See also <a href="/top-sites">the post-quantum readiness of the top websites</a>.</p>
    <p><a class="btn pri" href="/check">Check your own server</a> <a class="btn" href="/#how">Scan your own code</a></p>
  </section>
</main>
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
  const body = r
    ? html`<div class="os-head">${rowPill(r)}<div><p>Scanned ${fmtDate(r.scanned_at)} at commit <a href="https://github.com/${p.repo}/tree/${r.commit_sha}" rel="nofollow noopener"><code>${r.commit_sha.slice(0, 10)}</code></a>: ${r.files} files${r.languages ? `, ${r.languages.replace(/,/g, ", ")}` : ""}, graded against ${profileNames[r.profile as Profile] ?? r.profile}, qshift ${r.tool_version}.</p>
<p class="muted small">${r.high} weak today, ${r.critical} quantum-vulnerable, ${r.medium} below the profile, ${r.ok} ready${r.waiting ? `, ${r.waiting} waiting on others` : ""}${r.suppressed ? `, ${r.suppressed} marked as accepted in the project's own code` : ""}.</p></div></div>
${noCryptoFound(r) ? "" : improveView(p, r, groups)}
${followForm(p)}
${priorities.map((pr) => {
  const list = groups.filter((g) => g.priority === pr.id);
  if (!list.length) return "";
  return html`<section class="panel os-prio"><h2>${pr.title}</h2><p class="muted">${pr.why}</p>${groupList(p.repo, r.commit_sha, list)}</section>`;
})}
${ready.length ? html`<section class="panel os-prio"><h2>Already post-quantum or strong enough</h2>${groupList(p.repo, r.commit_sha, ready)}</section>` : ""}
${noCryptoFound(r) ? html`<section class="panel"><p><b>No cryptography found, so no grade.</b> qshift found no cryptographic code, library or setting it knows in this project. That does not prove there is none: the project may use a library qshift does not read yet.</p></section>` : groups.length ? "" : html`<section class="panel"><p>No cryptography found that is weak today, quantum-vulnerable or below the profile.</p></section>`}
${d.history.length > 1 ? html`<section class="panel os-prio"><h2>Earlier scans</h2><table class="compact"><tbody>${d.history.map((h) => html`<tr><td>${gradePill(h.grade)}</td><td>${fmtDate(h.scanned_at)}</td><td><code>${h.commit_sha.slice(0, 10)}</code></td></tr>`)}</tbody></table></section>` : ""}
<section class="panel os-badge"><h2>Badge for this project</h2><p class="muted">Show this grade on a site, in a list or in a README; it follows the weekly scan. The same grade as data: <a href="/api">the free API</a>.</p>${badgeBlock(p.repo)}</section>`
    : html`<section class="panel"><p>Not scanned yet. The tracker runs every week.</p></section>`;
  return page(
    `${p.name}: post-quantum readiness - QShift Labs`,
    html`${publicBar()}
<main class="wrap os">
  <p class="small"><a href="/open-source">Open source</a></p>
  <h1>${p.name}</h1>
  <p class="muted"><a href="https://github.com/${p.repo}" rel="nofollow noopener">github.com/${p.repo}</a></p>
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
