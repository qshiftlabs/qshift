import { html } from "hono/html";
import { coinJson, coins, maxCoinsPerCall } from "../lib/coins";
import { noCryptoFound, type TrackerEntry } from "../lib/tracker";
import { contactEmail } from "./legal";
import { footer, publicBar } from "./public";
import { gradePill, page, siteUrl, type H } from "./layout";
import { endpoints, pageIntro } from "./parts";
import { projectJson } from "./tracker";
import { deadlinesJson } from "../lib/api";
import { deadlines } from "./deadlines";
import { categoryPages } from "../lib/tracker";

/** markdown, html and icon snippets for one badge; path is open-source/OWNER/REPO or coins/SYMBOL */
export function badgeSnippets(path: string, pageUrl = `${siteUrl}/${path}`) {
  const badge = `${siteUrl}/${path}/badge.svg`;
  return {
    markdown: `[![PQC readiness](${badge})](${pageUrl})`,
    html: `<a href="${pageUrl}"><img src="${badge}" alt="PQC readiness" height="20"></a>`,
    icon: `<a href="${pageUrl}"><img src="${badge}?style=icon" alt="PQC readiness grade" height="20"></a>`,
  };
}

const ciSh = `grade=$(curl -fsS "${siteUrl}/api/v1/check?target=example.com" | jq -r .grade)\necho "post-quantum grade $grade"\ncase "$grade" in A*|B) ;; *) exit 1 ;; esac`;

const codebox = (text: string): H => html`<div class="codebox"><pre>${text}</pre><button type="button" class="btn mini" data-copy="${text}">Copy</button></div>`;

/** badge preview and copy boxes, also on each project page */
export function badgeBlock(repo: string): H {
  const s = badgeSnippets(`open-source/${repo}`);
  return html`<div class="badge-demo"><img src="/open-source/${repo}/badge.svg" alt="PQC readiness badge" height="20"><img src="/open-source/${repo}/badge.svg?style=icon" alt="PQC readiness icon" height="20"></div>
<p class="small muted">Markdown, for a README</p>${codebox(s.markdown)}
<p class="small muted">HTML, the badge or the small icon</p>${codebox(s.html)}${codebox(s.icon)}`;
}

export function apiPage(entries: TrackerEntry[]): H {
  const byRepo = new Map(entries.map((e) => [e.repo, e]));
  const btc = coins.find((c) => c.symbol === "BTC") ?? coins[0];
  const coinSample = btc ? JSON.stringify(coinJson(btc, entries, siteUrl), null, 2) : "";
  const example = entries.find((e) => e.repo === "openssh/openssh-portable" && e.row) ?? entries.find((e) => e.row && !noCryptoFound(e.row));
  const repo = example?.repo ?? "openssh/openssh-portable";
  const projectSample = example ? JSON.stringify({ docs: `${siteUrl}/api`, ...projectJson(example, siteUrl), recentGrades: example.history.slice(-4) }, null, 2) : "";
  const coinSnip = badgeSnippets("coins/BTC", `${siteUrl}/open-source/bitcoin/bitcoin`);
  const dl = deadlinesJson({ place: "EU" }, siteUrl);
  const dlSample = dl.deadlines[0] ? JSON.stringify(dl.deadlines[0], null, 2) : "";
  const fetchJs = `const r = await fetch("${siteUrl}/api/v1/coins?ids=BTC,ETH,SOL");\nconst { coins } = await r.json();\nfor (const c of coins) console.log(c.symbol, c.grade, c.icon);`;
  return page(
    "Post-quantum readiness API: server check, deadlines, open-source grades and badges - QShift Labs",
    html`${publicBar()}
<main class="wrap os badges-page">
  ${pageIntro({ ctx: "free API, no key, CORS open", links: [{ href: "#check", label: "Server check" }, { href: "#projects", label: "Open source" }, { href: "#deadlines", label: "Deadlines" }, { href: "#top-sites", label: "Top websites" }, { href: "#coins", label: "Coins" }, { href: "#fields", label: "Fields" }], title: "API and badges", lead: "Post-quantum readiness data as JSON, badges and icons: grade any public server, read the grades of well-known open-source projects, get the post-quantum deadlines by country with their sources, and follow how many top websites already use post-quantum key exchange." })}

  <dl class="feat uses">
    <div><dt>Monitoring and CI</dt><dd>Grade your servers from a pipeline or a status page and fail the build when the grade drops. <a href="#check">Server check</a></dd></div>
    <div><dt>Compliance and risk tools</dt><dd>Show the dates that apply to a customer's country, each with the document it comes from. <a href="#deadlines">Deadlines</a></dd></div>
    <div><dt>Dependency dashboards</dt><dd>Put the grade of the open-source projects you depend on next to their version. <a href="#projects">Open source</a></dd></div>
    <div><dt>Research and reporting</dt><dd>Monthly share of the most popular websites with post-quantum key exchange. <a href="#top-sites">Top websites</a></dd></div>
    <div><dt>Coin listings and wallets</dt><dd>The grade of a coin's node software, by ticker. <a href="#coins">Coins</a></dd></div>
    <div><dt>READMEs</dt><dd>A badge or a 20 pixel icon that links to the project page. <a href="#projects">Badges</a></dd></div>
  </dl>

  <section class="panel" id="check">
    <h2>Server check</h2>
    <p>Grades the TLS, SSH or mail server at an address, the same check as the <a href="/check">server check page</a>: TLS versions, key exchange groups including ML-KEM, and the certificate.</p>
    ${endpoints(siteUrl, [
      { method: "GET", path: "/api/v1/check?target=example.com", text: html`Runs the check, about 20 short connections; the same address within an hour gives the result already made. From scripts and CI only; a page on another site can read a finished check but not start one` },
      { method: "GET", path: "/api/v1/check?target=ssh://example.com&profile=nist", text: html`<code>ssh://</code>, <code>smtp://</code>, <code>imap://</code> or <code>host:port</code>; profile <code>cnsa2</code> (default), <code>nist</code> or <code>eu</code>` },
      { method: "GET", path: "/api/v1/checks/ID", text: html`A check made before, by its <code>id</code>` },
    ])}
    ${codebox(ciSh)}
    <p class="small muted">Up to 10 new checks an hour from one address; over that the answer is 429. Public addresses and the usual ports only (443, 8443, 22, 25, 587, 465, 143, 993, 110, 995). Answers carry <code>grade</code>, the counts below, <code>nextStep</code>, every <code>findings</code> item with its fix, and <code>server</code> with what the server offered.</p>
  </section>

  <section class="panel" id="projects">
    <h2>Open-source projects</h2>
    <p>Every project on the <a href="/open-source">open-source tracker</a>, by its GitHub name.</p>
    ${endpoints(siteUrl, [
      { method: "GET", path: "/api/v1/projects", text: html`All tracked projects` },
      { method: "GET", path: "/api/v1/projects?category=databases", text: html`One group: ${categoryPages.map((c) => html`<code>${c.slug}</code>`).reduce((acc, x, i) => html`${acc}${i ? ", " : ""}${x}`, html``)}` },
      { method: "GET", path: "/api/v1/projects/OWNER/REPO", text: html`One project, with its recent grades, oldest first` },
      { path: "/open-source/OWNER/REPO/badge.svg", text: html`Add <code>?style=icon</code> for the icon` },
    ])}
    ${badgeBlock(repo)}
    ${projectSample ? html`<p class="small muted">Answer for ${example!.name} today</p><div class="codebox"><pre>${projectSample}</pre></div>` : ""}
  </section>

  <section class="panel" id="deadlines">
    <h2>Deadlines</h2>
    <p>The ${deadlines.length} post-quantum dates on the <a href="/deadlines">deadlines page</a>, by country, regulator and vendor, each with the document and the link it comes from. Checked against the sources on ${dl.checked}.</p>
    ${endpoints(siteUrl, [
      { method: "GET", path: "/api/v1/deadlines", text: html`All dates, oldest first, and the list of places with their codes` },
      { method: "GET", path: "/api/v1/deadlines?place=EU,DE", text: html`Places by name or code, comma separated; <code>vendors</code> for vendor goals` },
      { method: "GET", path: "/api/v1/deadlines?kind=requirement&from=2027-01-01&to=2030", text: html`<code>kind</code>: requirement, recommendation, vendor goal or in effect; <code>from</code> and <code>to</code> as a year or a date` },
    ])}
    ${dlSample ? html`<p class="small muted">One item, from the answer for the EU</p><div class="codebox"><pre>${dlSample}</pre></div>` : ""}
  </section>

  <section class="panel" id="top-sites">
    <h2>Top websites</h2>
    <p>Each month the server check runs over the most popular websites; the <a href="/top-sites">top websites page</a> shows the results.</p>
    ${endpoints(siteUrl, [{ method: "GET", path: "/api/v1/top-sites", text: html`Every finished month with its counts, <code>pace</code> (average change a month from the first finished run to the latest), and <code>running</code> while a run is going` }])}
  </section>

  <section class="panel" id="coins">
    <h2>Coins</h2>
    <p>Ask by ticker symbol or CoinGecko id. A coin's grade is the grade of its main node software; every client we scan is listed with its own grade.</p>
    ${endpoints(siteUrl, [
      { method: "GET", path: "/api/v1/coins", text: html`Every coin we cover` },
      { method: "GET", path: "/api/v1/coins?ids=BTC,ETH,solana", text: html`Up to ${maxCoinsPerCall} at once; ids we do not cover come back in <code>notTracked</code>` },
      { method: "GET", path: "/api/v1/coins/BTC", text: html`One coin` },
      { path: "/coins/BTC/badge.svg", text: html`Add <code>?style=icon</code> for the 20 pixel icon` },
    ])}
    ${codebox(fetchJs)}
    <table class="compact badge-list"><thead><tr><th></th><th>Coin</th><th>Main client</th><th>Clients</th></tr></thead><tbody>${coins.map((c) => {
      const main = byRepo.get(c.clients[0] ?? "");
      return html`<tr><td><img src="/coins/${c.symbol}/badge.svg?style=icon" alt="${main?.row && !noCryptoFound(main.row) ? `grade ${main.row.grade}` : "no grade"}" height="20"></td><td><b>${c.symbol}</b> ${c.name}</td><td><a href="/open-source/${c.clients[0]}">${main?.name ?? c.clients[0]}</a></td><td>${c.clients.length > 1 ? html`${c.clients.map((r) => { const e = byRepo.get(r); return e?.row && !noCryptoFound(e.row) ? gradePill(e.row.grade) : ""; })}` : ""}</td></tr>`;
    })}</tbody></table>
    <p class="small muted">A coin missing here: write to <a href="mailto:${contactEmail}">${contactEmail}</a> with its node software on GitHub. Tokens that live on another chain (ERC-20 and similar) take the grade of that chain.</p>
    <p class="small muted">Badge for a coin</p>
    <div class="badge-demo"><img src="/coins/BTC/badge.svg" alt="PQC readiness badge of Bitcoin" height="20"><img src="/coins/BTC/badge.svg?style=icon" alt="PQC readiness icon of Bitcoin" height="20"></div>
    ${codebox(coinSnip.html)}${codebox(coinSnip.icon)}
    ${coinSample ? html`<p class="small muted">Answer for BTC today</p><div class="codebox"><pre>${coinSample}</pre></div>` : ""}
  </section>

  <section class="panel" id="fields">
    <h2>Fields</h2>
    <dl class="defs">
      <dt>grade</dt><dd>A+ to F against CNSA 2.0, or the profile you asked for; null when no cryptography was found, the project is not scanned yet or the server did not answer. <a href="/faq#grades">What each grade means</a></dd>
      <dt>weakToday</dt><dd>Places that are weak without any quantum computer (MD5, SHA-1, old TLS, short keys)</dd>
      <dt>quantumVulnerable</dt><dd>Places with RSA, elliptic curves or Diffie-Hellman</dd>
      <dt>belowProfile</dt><dd>Post-quantum already, but below the profile</dd>
      <dt>ready</dt><dd>Already strong enough</dd>
      <dt>notes, waiting</dt><dd>Server check only: notes that do not change the grade, and quantum-vulnerable items that wait on others, such as public certificate authorities</dd>
      <dt>sinceLastWeek</dt><dd>Only when the grade moved; <b>newScannerRules</b> says the scanner changed in between</dd>
      <dt>page, badge, icon</dt><dd>Ready addresses, so you do not have to build them</dd>
    </dl>
    <p class="small muted">Grey badges mean no grade, or a scan older than three weeks. A project or coin we do not cover answers 404 with JSON.</p>
  </section>

  <section class="panel">
    <h2>Using it</h2>
    <ul>
      <li>Free for any site or app, commercial ones too. Please link the grade or the badge to its project page, so readers can see where it comes from.</li>
      <li>The data changes once a week and every answer is cached for five minutes, so there is no need to ask more than once an hour.</li>
      <li>Call it a post-quantum readiness grade. It says what the scanner found in the public code, not whether a coin, a project or a company is safe.</li>
      <li>More coins or projects, the full history, a feed of changes or higher volume: write to <a href="mailto:${contactEmail}">${contactEmail}</a>.</li>
      <li>For your own repository, scan it and upload the result; the <a href="/login">dashboard</a> gives you a badge for it.</li>
    </ul>
  </section>
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: "/api", description: "Free post-quantum readiness API: grade any TLS or SSH server, post-quantum deadlines by country with sources, grades of open-source projects and coins, top website statistics, and SVG badges. JSON, no key, CORS open." } },
  );
}
