import { html } from "hono/html";
import { coinJson, coins, maxCoinsPerCall } from "../lib/coins";
import { noCryptoFound, type TrackerEntry } from "../lib/tracker";
import { contactEmail } from "./legal";
import { footer, publicBar } from "./public";
import { gradePill, page, siteUrl, type H } from "./layout";
import { endpoints, pageIntro } from "./parts";
import { projectJson } from "./tracker";

/** markdown, html and icon snippets for one badge; path is open-source/OWNER/REPO or coins/SYMBOL */
export function badgeSnippets(path: string, pageUrl = `${siteUrl}/${path}`) {
  const badge = `${siteUrl}/${path}/badge.svg`;
  return {
    markdown: `[![PQC readiness](${badge})](${pageUrl})`,
    html: `<a href="${pageUrl}"><img src="${badge}" alt="PQC readiness" height="20"></a>`,
    icon: `<a href="${pageUrl}"><img src="${badge}?style=icon" alt="PQC readiness grade" height="20"></a>`,
  };
}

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
  const fetchJs = `const r = await fetch("${siteUrl}/api/v1/coins?ids=BTC,ETH,SOL");\nconst { coins } = await r.json();\nfor (const c of coins) console.log(c.symbol, c.grade, c.icon);`;
  return page(
    "API and badges: post-quantum readiness of coins and open-source projects - QShift Labs",
    html`${publicBar()}
<main class="wrap os badges-page">
  ${pageIntro({ ctx: "free API, no key, CORS open", links: [{ href: "#coins", label: "Coins" }, { href: "#projects", label: "Open-source projects" }, { href: "#fields", label: "Fields" }], title: "API and badges", lead: "The post-quantum readiness grade of coins and well-known open-source projects, as JSON, as a badge and as a small icon. For coin listings, wallets, exchanges, dependency dashboards and READMEs. Updated after each weekly scan." })}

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

  <section class="panel" id="projects">
    <h2>Open-source projects</h2>
    <p>Every project on the <a href="/open-source">open-source tracker</a>, by its GitHub name.</p>
    ${endpoints(siteUrl, [
      { method: "GET", path: "/api/v1/projects", text: html`All tracked projects` },
      { method: "GET", path: "/api/v1/projects/OWNER/REPO", text: html`One project, with its recent grades, oldest first` },
      { path: "/open-source/OWNER/REPO/badge.svg", text: html`Add <code>?style=icon</code> for the icon` },
    ])}
    ${badgeBlock(repo)}
    ${projectSample ? html`<p class="small muted">Answer for ${example!.name} today</p><div class="codebox"><pre>${projectSample}</pre></div>` : ""}
  </section>

  <section class="panel" id="fields">
    <h2>Fields</h2>
    <dl class="defs">
      <dt>grade</dt><dd>A+ to F against CNSA 2.0, null when no cryptography was found or the project is not scanned yet. <a href="/faq#grades">What each grade means</a></dd>
      <dt>weakToday</dt><dd>Places that are weak without any quantum computer (MD5, SHA-1, old TLS, short keys)</dd>
      <dt>quantumVulnerable</dt><dd>Places with RSA, elliptic curves or Diffie-Hellman</dd>
      <dt>belowProfile</dt><dd>Post-quantum already, but below the profile</dd>
      <dt>ready</dt><dd>Already strong enough</dd>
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
    { bodyClass: "site", meta: { path: "/api", description: "Free API and badges with the post-quantum readiness grade of coins (BTC, ETH, SOL and more) and well-known open-source projects. JSON, SVG badges and grade icons, no key, updated weekly." } },
  );
}
