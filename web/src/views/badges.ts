import { html } from "hono/html";
import { noCryptoFound, type TrackerEntry } from "../lib/tracker";
import { contactEmail } from "./legal";
import { footer, publicBar } from "./public";
import { page, siteUrl, type H } from "./layout";
import { projectJson } from "./tracker";

/** markdown, html and icon snippets for one tracker project */
export function badgeSnippets(repo: string) {
  const pageUrl = `${siteUrl}/open-source/${repo}`;
  const badge = `${pageUrl}/badge.svg`;
  return {
    markdown: `[![PQC readiness](${badge})](${pageUrl})`,
    html: `<a href="${pageUrl}"><img src="${badge}" alt="PQC readiness" height="20"></a>`,
    icon: `<a href="${pageUrl}"><img src="${badge}?style=icon" alt="PQC readiness grade" height="20"></a>`,
  };
}

const codebox = (text: string): H => html`<div class="codebox"><pre>${text}</pre><button type="button" class="btn mini" data-copy="${text}">Copy</button></div>`;

/** badge preview and copy boxes, also on each project page */
export function badgeBlock(repo: string): H {
  const s = badgeSnippets(repo);
  return html`<div class="badge-demo"><img src="/open-source/${repo}/badge.svg" alt="PQC readiness badge" height="20"><img src="/open-source/${repo}/badge.svg?style=icon" alt="PQC readiness icon" height="20"></div>
<p class="small muted">Markdown, for a README</p>${codebox(s.markdown)}
<p class="small muted">HTML, the badge or the small icon</p>${codebox(s.html)}${codebox(s.icon)}`;
}

export function badgesPage(entries: TrackerEntry[]): H {
  const graded = entries.filter((e) => e.row && !noCryptoFound(e.row));
  const example = graded.find((e) => e.repo === "bitcoin/bitcoin") ?? graded[0];
  const repo = example?.repo ?? "bitcoin/bitcoin";
  const sample = example ? JSON.stringify({ docs: `${siteUrl}/badges`, ...projectJson(example, siteUrl), recentGrades: example.history.slice(-4) }, null, 2) : "";
  const fetchJs = `const r = await fetch("${siteUrl}/api/v1/projects/${repo}");\nconst p = await r.json();\n//p.grade, p.quantumVulnerable, p.weakToday, p.icon, p.page`;
  return page(
    "Badges and data for the open-source tracker - QShift Labs",
    html`${publicBar()}
<main class="wrap os badges-page">
  <p class="small"><a href="/open-source">Open source</a></p>
  <h1>Badges and data</h1>
  <p class="lead">Every project on the <a href="/open-source">open-source tracker</a> has a readiness badge, a small grade icon and a JSON answer. Show them on your own site, in a list of projects or coins, or next to a dependency. Free, no key, updated after each weekly scan.</p>

  <section class="panel">
    <h2>Badge and icon</h2>
    <p>Replace <code>${repo}</code> with the GitHub name of any tracked project. Link the badge to the project page, so readers can see where the grade comes from.</p>
    ${badgeBlock(repo)}
    <p class="small muted">Grey means no grade (no cryptography found, or not scanned yet) or a scan older than three weeks. The badge's tooltip names the profile and the scan date.</p>
  </section>

  ${graded.length
    ? html`<section class="panel">
    <h2>In a list</h2>
    <p>The icon is 20 pixels high, so it fits a table row.</p>
    <table class="compact badge-list"><tbody>${graded.slice(0, 6).map((e) => html`<tr><td><img src="/open-source/${e.repo}/badge.svg?style=icon" alt="grade ${e.row!.grade}" height="20"></td><td><a href="/open-source/${e.repo}">${e.name}</a></td></tr>`)}</tbody></table>
  </section>`
    : ""}

  <section class="panel">
    <h2>Data</h2>
    <ul>
      <li><code>GET ${siteUrl}/api/v1/projects</code>: all tracked projects</li>
      <li><code>GET ${siteUrl}/api/v1/projects/OWNER/REPO</code>: one project, plus its recent grades, oldest first</li>
    </ul>
    <p>Plain JSON with CORS open, so a page can read it straight from the browser. A project that is not tracked answers 404.</p>
    ${codebox(fetchJs)}
    ${sample ? html`<p class="small muted">Answer for ${example!.name} today</p><div class="codebox"><pre>${sample}</pre></div>` : ""}
    <ul class="small">
      <li><b>grade</b>: A+ to F against the profile, null when no cryptography was found or the project is not scanned yet</li>
      <li><b>weakToday</b>: places weak without any quantum computer (MD5, SHA-1, old TLS, short keys)</li>
      <li><b>quantumVulnerable</b>: places with RSA, elliptic curves or Diffie-Hellman</li>
      <li><b>belowProfile</b>: post-quantum already, but below the profile; <b>ready</b>: already strong enough</li>
      <li><b>sinceLastWeek</b>: only when the grade moved; <b>newScannerRules</b> says the scanner changed in between</li>
    </ul>
  </section>

  <section class="panel">
    <h2>Using it</h2>
    <ul>
      <li>Free for any site or app, commercial ones too. Please link the badge or the grade to the project page.</li>
      <li>The data changes once a week and every answer is cached for five minutes, so there is no need to ask more than once an hour.</li>
      <li>Call it a post-quantum readiness grade. It says what the scanner found in the project's public code, not whether a project, a coin or a company is safe.</li>
      <li>A project missing from the tracker, many projects at once, the full history or a feed of changes: write to <a href="mailto:${contactEmail}">${contactEmail}</a>.</li>
      <li>For your own repository, scan it and upload the result; the <a href="/login">dashboard</a> gives you a badge for it.</li>
    </ul>
  </section>
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: "/badges", description: "Readiness badges, small grade icons and JSON data for every project on the QShift Labs open-source tracker. Free, no key, updated weekly." } },
  );
}
