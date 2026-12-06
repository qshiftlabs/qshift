import { html, raw } from "hono/html";
import deadlines from "../../../deadlines/milestones.json";
import globalDeadlines from "../../../deadlines/global.json";
import { trackedProjects } from "../lib/tracker";
import { maxMembers, maxServers, teamPrice } from "../lib/billing";
import { linkMinutes } from "../lib/session";
import { contactEmail } from "./legal";
import { checkForm } from "./check";
import { brand, page, siteUrl, themeToggle, type H } from "./layout";
import { figs, pageIntro, type Fig } from "./parts";
import { aiPrompts } from "../lib/llms";

const githubIcon =
  '<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><path d="M12 .5a11.5 11.5 0 0 0-3.6 22.4c.6.1.8-.3.8-.6v-2c-3.2.7-3.9-1.5-3.9-1.5-.5-1.3-1.3-1.7-1.3-1.7-1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.8-1.6-2.6-.3-5.3-1.3-5.3-5.7 0-1.3.5-2.3 1.2-3.1-.1-.3-.5-1.5.1-3.1 0 0 1-.3 3.2 1.2a11 11 0 0 1 5.8 0C17.3 4.8 18.3 5 18.3 5c.6 1.6.2 2.8.1 3.1.8.8 1.2 1.9 1.2 3.1 0 4.4-2.7 5.4-5.3 5.7.4.4.8 1.1.8 2.2v3.2c0 .3.2.7.8.6A11.5 11.5 0 0 0 12 .5z"/></svg>';
const googleIcon =
  '<svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true"><path fill="#4285F4" d="M23.5 12.3c0-.8-.1-1.6-.2-2.3H12v4.5h6.5a5.6 5.6 0 0 1-2.4 3.6v3h3.9c2.2-2.1 3.5-5.2 3.5-8.8z"/><path fill="#34A853" d="M12 24c3.2 0 6-1.1 8-2.9l-3.9-3c-1.1.7-2.5 1.2-4.1 1.2-3.1 0-5.8-2.1-6.7-5H1.3v3.1A12 12 0 0 0 12 24z"/><path fill="#FBBC05" d="M5.3 14.3a7.2 7.2 0 0 1 0-4.6V6.6h-4a12 12 0 0 0 0 10.8z"/><path fill="#EA4335" d="M12 4.8c1.8 0 3.3.6 4.6 1.8l3.4-3.4A12 12 0 0 0 1.3 6.6l4 3.1c.9-2.9 3.6-4.9 6.7-4.9z"/></svg>';

const siteLinks = () =>
  html`<a href="/check">Check a server</a><a href="/open-source">Open source</a><a href="/top-sites">Top sites</a><a href="/api">API</a><a href="/deadlines">Deadlines</a><a href="/faq">FAQ</a><a href="/pricing">Pricing</a>`;

//on phones the links fold into a menu that needs no script: details opens and closes it
export function publicBar(): H {
  return html`<div class="topbar"><header class="wrap bar">
  ${brand()}
  <nav class="links" aria-label="Site">${siteLinks()}</nav>
  <div class="right">${themeToggle()}<a class="btn" href="/login">Sign in</a>
    <details class="menu">
      <summary class="btn" aria-label="Menu"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg><span>Menu</span></summary>
      <div class="menu-panel"><nav aria-label="Site menu">${siteLinks()}</nav>${themeToggle()}</div>
    </details>
  </div>
</header></div>`;
}

export function footer(): H {
  return html`<footer class="site-foot">
  <div class="wrap foot-grid">
    <div class="foot-brand">${brand()}<p>Finds the cryptography a quantum computer will break, in code and on servers, and says what to replace it with.</p><p class="small"><a href="https://github.com/qshiftlabs/qshift">qshift on GitHub</a>, open source under Apache-2.0</p></div>
    <nav aria-label="Free tools"><h2>Free tools</h2><a href="/check">Check a server</a><a href="/tools/handshake-size">Handshake size</a><a href="/verify">Check a grade</a><a href="/api">API and badges</a></nav>
    <nav aria-label="Research"><h2>Research</h2><a href="/open-source">Open-source tracker</a><a href="/open-source/findings">What we found</a><a href="/top-sites">Top websites</a><a href="/deadlines">Deadlines</a></nav>
    <nav aria-label="QShift Labs"><h2>QShift Labs</h2><a href="/pricing">Pricing</a><a href="/faq">FAQ</a><a href="/contact">Contact</a><a href="/privacy">Privacy</a><a href="/terms">Terms</a><a href="/refunds">Refunds</a></nav>
  </div>
</footer>`;
}

const jurisdictions = new Set(globalDeadlines.items.filter((d) => d.kind !== "vendor goal").map((d) => d.jurisdiction)).size;

/** the free tools and research pages, for the home page and anywhere else that lists them */
export function toolTiles(): { href: string; title: string; text: string; fig: string }[] {
  return [
    { href: "/check", title: "Check a server", text: "TLS versions, key exchange groups and the certificate of any public server, graded with what to change.", fig: "about 20 handshakes" },
    { href: "/open-source", title: "Open-source tracker", text: "Grades of well-known open-source projects from their public code, every finding linked to its line.", fig: `${trackedProjects.length} projects, weekly` },
    { href: "/top-sites", title: "Top websites", text: "How many of the most popular websites already protect their traffic with post-quantum key exchange.", fig: "1000 sites, monthly" },
    { href: "/deadlines", title: "Deadlines by country", text: "When governments, regulators and vendors expect RSA and elliptic curves to be gone, each with its source.", fig: `${globalDeadlines.items.length} dates, ${jurisdictions} places` },
    { href: "/tools/handshake-size", title: "Handshake size", text: "How big a TLS 1.3 handshake gets with ML-KEM and ML-DSA, and whether it still fits in one round trip.", fig: "TLS and QUIC" },
    { href: "/api", title: "API and badges", text: "The grade of every tracked coin and project as JSON, a badge and a small icon. Free, no key.", fig: "JSON, CORS open" },
  ];
}

const prompt = (text: string) => text.replace("{url}", `${siteUrl}/llms.txt`);

export interface HomeLive {
  projects: { total: number; graded: number; ready: number; weak: number };
  sites: { month: string; checked: number; pq: number; done: boolean } | null;
  next: { when: string; place: string; days: number } | null;
  deadlines: { count: number; places: number };
}

/** what the research pages show right now, in one row */
function liveRow(l: HomeLive): H {
  const list: Fig[] = [];
  if (l.projects.graded) {
    list.push({ label: "open-source projects post-quantum ready", value: html`${l.projects.ready}<span class="of"> of ${l.projects.graded}</span>`, tone: l.projects.ready ? "good" : "warn" });
    list.push({ label: "use crypto that is weak already today", value: html`${l.projects.weak}<span class="of"> of ${l.projects.graded}</span>`, tone: "bad" });
  }
  if (l.sites?.done) list.push({ label: `top websites with post-quantum key exchange, ${l.sites.month}`, value: html`${l.sites.pq}<span class="of"> of ${l.sites.checked}</span>`, tone: "good" });
  else if (l.sites?.checked) list.push({ label: `top websites with post-quantum key exchange so far, ${l.sites.month} run`, value: html`${l.sites.pq}<span class="of"> of ${l.sites.checked}</span>`, tone: "good" });
  if (l.next) list.push({ label: "days to the next post-quantum deadline", value: html`${l.next.days}<span class="of sub">${l.next.place}, ${l.next.when}</span>`, tone: "warn" });
  if (list.length === 3) list.push({ label: "post-quantum deadlines tracked", value: html`${l.deadlines.count}<span class="of"> in ${l.deadlines.places} places</span>` });
  if (!list.length) return html``;
  return html`<section class="wrap live-home" aria-labelledby="live-h">
  <div class="live-head"><h2 id="live-h">What the scanner sees right now</h2><span class="muted small">from the <a href="/open-source">tracker</a>, <a href="/top-sites">top websites</a> and <a href="/deadlines">deadlines</a></span></div>
  ${figs(list.slice(0, 4), list.length >= 4 ? 4 : 2)}
</section>`;
}

export function homePage(live?: HomeLive): H {
  return page(
    "QShift Labs - post-quantum readiness for your code and servers",
    html`${publicBar()}
<main>
<section class="wrap hero">
  <div>
    <h1>Know where your crypto stands before your customers ask.</h1>
    <p class="lead">qshift finds RSA, elliptic curves, weak hashes and old TLS in your code, tells you what to replace them with, and grades you against CNSA 2.0.</p>
    <div class="btns"><a class="btn pri" href="/login">Scan your first repo free</a><a class="btn" href="/#how">How it works</a></div>
    <div class="install"><code>go install github.com/qshiftlabs/qshift/cmd/qshift@latest</code><button type="button" class="btn mini" data-copy="go install github.com/qshiftlabs/qshift/cmd/qshift@latest">Copy</button></div>
  </div>
  <div class="term" aria-label="Example scan output">
    <div class="tbar"><i></i><i></i><i></i></div>
<pre><span class="t-m">$</span> qshift scan .

<span class="t-c">critical</span>  src/auth/KeyStore.java:41      <span class="td">RSA-2048 key pair
</span>          <span class="t-p">fix:</span> ML-DSA-87 for signatures
<span class="t-c">critical</span>  server/tls.go:88               <span class="td">TLS curves without ML-KEM
</span>          <span class="t-p">fix:</span> add X25519MLKEM768
<span class="t-h">high</span>      scripts/etag.py:12             <span class="td">MD5
</span><span class="t-o">ok</span>        firmware/Sign.cs:30            <span class="td">ML-DSA-87
</span>
<span class="t-m">412 files scanned, 56 rules: <span class="td tsum">2 critical, 1 high, 1 ok</span></span></pre>
  </div>
</section>
<section class="strip" id="deadlines" aria-label="CNSA 2.0 dates">
  <div class="wrap">
    ${deadlines.milestones.filter((m) => m.timeline).map((m) => html`<div class="d"><b>${m.label}</b><span>${m.short}</span></div>`)}
    <a class="d more" href="/deadlines"><b>All ${globalDeadlines.items.length} dates</b><span>EU, UK, Germany, Canada, Japan and more</span></a>
  </div>
</section>
<section class="wrap quick" aria-labelledby="quick-h">
  <div><h2 id="quick-h">Check a server in a few seconds</h2><p class="muted">See which TLS versions and key exchange groups your website offers, and whether it already uses ML-KEM. Nothing to install.</p></div>
  ${checkForm()}
</section>
<section class="wrap ask" aria-labelledby="ask-h">
  <div><h2 id="ask-h">Or hand it to your AI coding tool</h2><p class="muted">Paste one line into the AI coding tool you already use. It reads <a href="/llms.txt">our instructions for AI tools</a>, installs qshift, scans your code and tells you what to fix first. It all runs on your computer.</p><p class="muted small">Tools that support MCP can keep qshift connected with <code class="nobr">qshift mcp</code>.</p></div>
  <div>
    <div class="composer"><p>${prompt(aiPrompts[0]!.text)}</p><div class="bar"><span class="muted small">${aiPrompts[0]!.label}</span><button type="button" class="btn pri mini" data-copy="${prompt(aiPrompts[0]!.text)}">Copy prompt</button></div></div>
    ${aiPrompts.slice(1).map((p) => html`<div class="prompt-alt"><span><b>${p.label}</b>${prompt(p.text)}</span><button type="button" class="btn mini" data-copy="${prompt(p.text)}">Copy</button></div>`)}
  </div>
</section>
${live ? liveRow(live) : ""}
<section class="wrap tools-home" aria-labelledby="tools-h">
  <h2 id="tools-h">Free tools and research</h2>
  <p class="muted">No sign-in needed. The research pages are made with the same scanner you run on your own code.</p>
  <div class="tool-grid">
    ${toolTiles().map((t) => html`<a class="tool" href="${t.href}"><span class="tool-fig">${t.fig}</span><b>${t.title}</b><span>${t.text}</span></a>`)}
  </div>
</section>
<section class="wrap steps" id="how">
  <h2>From first scan to a badge your customers can check</h2>
  <div class="step"><div class="n">1</div><b>Scan</b><p>Run one command on your laptop or in CI. Python, JavaScript, TypeScript, Java, Kotlin, Go, C#, C/C++, Rust, PHP, Ruby and Swift today, plus the crypto libraries in your dependencies and the TLS and SSH settings in your server configs.</p></div>
  <div class="step"><div class="n">2</div><b>Fix</b><p>Every finding names the replacement: <span class="nobr">ML-KEM</span>, <span class="nobr">ML-DSA</span>, hybrid TLS, or a stronger hash.</p></div>
  <div class="step"><div class="n">3</div><b>Show it</b><p>Upload the result, follow your grade over time and put the readiness badge in your README.</p><div class="shield"><span>PQC readiness</span><span>A</span></div></div>
</section>
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: "/" } },
  );
}

export function pricingPage(teamCheckout = false): H {
  return page(
    "Pricing - QShift Labs",
    html`${publicBar()}
<main class="wrap pricing">
  ${pageIntro({ ctx: "pricing, in US dollars", links: [{ href: "/refunds", label: "Refunds" }, { href: "/faq#price", label: "Questions" }], title: "Pricing", lead: "The scanner is free and open source. The dashboard, the server check and the badges are free too. Team adds a customer pack for security questionnaires, your colleagues and a daily check of your servers." })}
  <div class="plans">
    <section class="panel plan"><p class="plan-flag">For your own code and servers</p><h2>Free</h2><p class="price">$0</p><ul><li>qshift command line tool and GitHub Action</li><li>Dashboard with grades and history</li><li>Free server check</li><li>Readiness badge and signed statement for your README</li><li>Readiness report to print or save as a PDF</li><li><a href="/api">API and badges</a> with the grades of coins and open-source projects</li></ul><a class="btn pri" href="/login">Start free</a></section>
    <section class="panel plan featured"><p class="plan-flag">For suppliers who get asked</p><h2>Team</h2><p class="price">$${teamPrice} <span class="muted small">/ month</span></p><ul><li>Everything in Free</li><li>A customer pack: readiness report, migration plan, crypto inventory (CBOM) and draft questionnaire answers in one download</li><li>Up to ${maxMembers} people in one workspace</li><li>Daily monitoring of up to ${maxServers} servers, with mail alerts when something gets worse</li><li>Billed monthly through Paddle, cancel any time</li><li>Full refund within 30 days, see the <a href="/refunds">refund policy</a></li></ul>${teamCheckout
      ? html`<a class="btn pri" href="/app/settings#plan">Upgrade to Team</a>`
      : html`<a class="btn pri" href="mailto:${contactEmail}?subject=Team%20plan">Ask for Team</a>`}</section>
    <section class="panel plan"><p class="plan-flag">When a customer wants proof</p><h2>Verified report</h2><p class="price">On request</p><ul><li>We run the scan with you</li><li>A person reviews every finding</li><li>Signed report to send to your customer</li></ul><a class="btn" href="/contact">Ask about it</a></section>
  </div>
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: "/pricing", description: "The scanner, dashboard, server check and badges are free. Team adds a customer pack for security questionnaires, colleagues in one workspace and daily monitoring of your servers." } },
  );
}

export function loginPage(opts: { github: boolean; google: boolean; error?: string; next?: string; email?: string }): H {
  return page(
    "Sign in - QShift Labs",
    html`<main class="auth">
  <div class="auth-top">${brand()}<div class="auth-right"><a class="small" href="/">Back to the site</a>${themeToggle()}</div></div>
  <section class="panel auth-card">
    <h1>Sign in</h1>
    <p class="muted">New here? Signing in creates your free workspace.</p>
    ${opts.error ? html`<p class="error" role="alert">${opts.error}</p>` : ""}
    <div class="auth-buttons">
      ${opts.github ? html`<a class="btn wide" href="/auth/github">${raw(githubIcon)}Continue with GitHub</a>` : ""}
      ${opts.google ? html`<a class="btn wide" href="/auth/google">${raw(googleIcon)}Continue with Google</a>` : ""}
    </div>
    ${opts.github || opts.google ? html`<div class="or"><span>or</span></div>` : ""}
    <form method="post" action="/auth/email" class="stack">
      <label for="email">Email</label>
      <input id="email" name="email" type="email" autocomplete="email" required placeholder="you@company.com" value="${opts.email ?? ""}">
      <button class="btn pri wide" type="submit">Email me a sign-in link</button>
    </form>
  </section>
</main>`,
    { bodyClass: "site", meta: { path: "/login" } },
  );
}

export function checkMailPage(email: string, devLink?: string): H {
  return page(
    "Check your email - QShift Labs",
    html`<main class="auth">
  <div class="auth-top">${brand()}<div class="auth-right"><a class="small" href="/">Back to the site</a>${themeToggle()}</div></div>
  <section class="panel auth-card">
    <h1>Check your email</h1>
    <p>We sent a sign-in link to <b>${email}</b>. It works once and for ${linkMinutes} minutes.</p>
    ${devLink ? html`<p class="devnote">Test server: no mail is sent. <a href="${devLink}">Open the sign-in link</a></p>` : ""}
    <p class="muted"><a href="/login">Use another address</a></p>
  </section>
</main>`,
    { bodyClass: "site", meta: { noindex: true } },
  );
}

/** a page with one button that sends a POST, for links opened from mails */
export function followActionPage(title: string, text: string, action: string, label: string): H {
  return page(
    `${title} - QShift Labs`,
    html`<main class="auth">
  <div class="auth-top">${brand()}<div class="auth-right"><a class="small" href="/">Back to the site</a>${themeToggle()}</div></div>
  <section class="panel auth-card"><h1>${title}</h1><p>${text}</p><form method="post" action="${action}"><button class="btn pri wide" type="submit" autofocus>${label}</button></form></section>
</main>`,
    { bodyClass: "site", meta: { noindex: true } },
  );
}

export function messagePage(title: string, text: string, link?: { href: string; label: string }): H {
  return page(
    `${title} - QShift Labs`,
    html`<main class="auth">
  <div class="auth-top">${brand()}<div class="auth-right"><a class="small" href="/">Back to the site</a>${themeToggle()}</div></div>
  <section class="panel auth-card"><h1>${title}</h1><p>${text}</p>${link ? html`<p><a class="btn pri" href="${link.href}">${link.label}</a></p>` : ""}</section>
</main>`,
    { bodyClass: "site", meta: { noindex: true } },
  );
}
