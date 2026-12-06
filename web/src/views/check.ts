import { html } from "hono/html";
import { perIpPerHour, type CheckFinding, type CheckView } from "../lib/check";
import { countFindings, gradeOf, gradeReason, nextStep, plural, profileNames, profiles } from "../lib/grade";
import { bucketOf, bucketText, plainFor, setupFor, type Bucket, type Plain, type Setup, type Step } from "../lib/guide";
import { ago, gradePill, keepEnd, levelLabel, page, type H } from "./layout";
import { methodBlock, pageIntro } from "./parts";
import { footer, publicBar } from "./public";
import { contactEmail } from "./legal";

export function checkForm(value = "", error?: string): H {
  return html`<form method="post" action="/check" class="checkform">
  <label for="target">Server</label>
  <div class="row-in">
    <input id="target" name="target" type="text" required maxlength="270" autocomplete="url" spellcheck="false" placeholder="example.com" value="${value}"${error ? html` aria-invalid="true" aria-describedby="target-err"` : ""}>
    <select name="profile" aria-label="Grading profile"><option value="cnsa2">CNSA 2.0</option><option value="nist">NIST IR 8547</option><option value="eu">EU (ECCG ACM 3.0)</option></select>
    <button class="btn pri" type="submit">Check server</button>
  </div>
  ${error ? html`<p class="error" id="target-err" role="alert">${error}</p>` : ""}
  <p class="muted small">A host name, host:8443, or ssh://host for SSH. About 20 short connections, like a browser opening the page.</p>
</form>`;
}

export function checkPage(opts: { value?: string; error?: string } = {}): H {
  return page(
    "Check a server - QShift Labs",
    html`${publicBar()}
<main class="wrap checkpage">
  ${pageIntro({ ctx: "free tool, TLS and SSH", links: [{ href: "/tools/handshake-size", label: "Handshake size" }, { href: "/top-sites", label: "Top websites" }], title: "Check a server for post-quantum readiness", lead: "Which TLS versions and key exchange groups does your server offer, does it use ML-KEM yet, and what is its certificate signed with? One grade against CNSA 2.0, with what to change." })}
  ${checkForm(opts.value, opts.error)}
  ${methodBlock({
    title: "What this checks, and what it does not",
    defs: [
      { term: "TLS", text: "Every version from SSLv3 to TLS 1.3, every key exchange group (ML-KEM, hybrid and classic), the certificate key and its signature." },
      { term: "SSH", text: "Key exchange methods, host keys, ciphers and MACs." },
      { term: "Grade", text: html`F when the server accepts something weak today, C when it is only quantum-vulnerable, A or B once it uses post-quantum key exchange. <a href="/faq#grades">Every grade</a>.` },
      { term: "Ports", text: `Public addresses only: web on 443 and 8443, SSH on 22, mail on 25, 587, 465, 143, 993, 110 and 995. Up to ${perIpPerHour} checks an hour; a result is kept for an hour and anyone with its link can open it.` },
      { term: "Not covered", text: html`Only what the server offers to anyone. Your code, keys and internal servers need the free <a href="https://github.com/qshiftlabs/qshift">qshift scanner</a>, which runs on your own computer.` },
      { term: "Opt out", text: html`Own a server and do not want it checked here? Write to <a href="mailto:${contactEmail}">${contactEmail}</a> with the names or addresses, and the checker refuses them from then on.` },
    ],
    cta: { title: "Your code, not only your servers", text: "Servers are half of it. The free scanner finds RSA, elliptic curves and weak hashes in your code and dependencies, and names the replacement for each.", buttons: [{ href: "/#how", label: "Scan your code" }, { href: "/top-sites", label: "See the top websites" }] },
  })}
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: "/check", description: "Free check of a server: TLS versions, post-quantum key exchange (ML-KEM), certificate keys and SSH, graded against CNSA 2.0 with what to change. No sign-up." } },
  );
}

const str = (v: unknown) => (typeof v === "string" ? v : "");
const list = (v: unknown) => (Array.isArray(v) ? v.map((x) => (typeof x === "string" ? x : str((x as { name?: unknown }).name))).filter(Boolean) : []);

function software(c: CheckView): { server: string; platform: string; platformName: string } {
  const s = (c.endpoint?.software ?? {}) as Record<string, unknown>;
  return { server: str(s.server), platform: str(s.platform), platformName: str(s.platformName) };
}

function serverDetails(c: CheckView): H {
  const e = c.endpoint;
  if (!e) return html``;
  const rows: [string, string][] = [];
  if (c.target.startsWith("ssh://")) {
    rows.push(["Software", str(e.banner).replace(/^SSH-2\.0-/, "")], ["Key exchange", list(e.kex).join(", ")], ["Host keys", list(e.hostKeys).join(", ")], ["Ciphers", list(e.ciphers).join(", ")]);
  } else {
    const sw = software(c);
    rows.push(["Software", sw.platformName && sw.server && !sw.server.toLowerCase().startsWith(sw.platformName.toLowerCase()) ? `${sw.platformName} (${sw.server})` : sw.server || sw.platformName]);
    rows.push(["Versions", list(e.versions).join(", ")], ["Key exchange groups", list(e.groups).join(", ")], ["A current client gets", str(e.defaultGroup)]);
    const cert = Array.isArray(e.certificates) ? (e.certificates[0] as Record<string, unknown> | undefined) : undefined;
    if (cert) {
      const bits = typeof cert.keyBits === "number" && cert.keyAlgorithm === "RSA" ? `-${cert.keyBits}` : "";
      const until = Date.parse(str(cert.notAfter));
      rows.push(["Certificate", `${str(cert.subject)}, ${str(cert.keyAlgorithm)}${bits} key, signed ${str(cert.signatureAlgorithm)} by ${str(cert.issuer)}${until ? `, valid until ${new Date(until).toISOString().slice(0, 10)}` : ""}`]);
      rows.push(["Trusted by browsers", e.trusted === true ? "yes" : "no"]);
    }
    for (const n of list(e.notes)) rows.push(["Note", n]);
  }
  return html`<section class="panel sec">
  <div class="head"><h2>What the server offers</h2></div>
  <dl class="facts">${rows.filter(([, v]) => v).map(([k, v]) => html`<dt>${k}</dt><dd>${v}</dd>`)}</dl>
</section>`;
}

/** findings of one bucket, the same rule shown once (a chain has several certificates) */
interface Item {
  ruleId: string;
  plain: Plain;
  findings: CheckFinding[];
}

function itemsOf(fs: CheckFinding[]): Item[] {
  const by = new Map<string, Item>();
  for (const f of fs) {
    const it = by.get(f.ruleId);
    if (it) it.findings.push(f);
    else by.set(f.ruleId, { ruleId: f.ruleId, plain: plainFor(f.ruleId, f.description || f.algorithm || f.ruleId), findings: [f] });
  }
  return [...by.values()];
}

function itemView(it: Item, bucket: Bucket, setup: Setup | null, setupRules: Set<string>): H {
  const f = it.findings[0]!;
  const fixes = [...new Set(it.findings.map((x) => x.fix).filter(Boolean))];
  let todo: H = html``;
  if (bucket === "wait") todo = html`<p class="whatdo"><b>What to do:</b> ${fixes[0] ?? "Nothing for now."}</p><p class="muted small">Waiting on ${f.waitingOn}.</p>`;
  else if (setup && setupRules.has(it.ruleId)) todo = html`<p class="whatdo"><b>What to do:</b> see <a href="#how">How to fix it</a> above.</p>`;
  else if (fixes.length && bucket !== "good") todo = html`<p class="whatdo"><b>What to do:</b> ${fixes[0]}</p>`;
  const count = it.findings.length > 1 ? html` <span class="muted">(${it.findings.length} certificates in the chain)</span>` : "";
  const level = bucket === "wait" ? "waiting" : f.level;
  return html`<article class="pfinding lv-${bucket} lv-${level}">
  <p class="lvtag lv-${level}">${levelLabel[level]}</p>
  <h3>${it.plain.title}${count}</h3>
  ${it.plain.why ? html`<p>${it.plain.why}</p>` : ""}
  ${todo}
  <details class="tech"><summary>Technical details</summary>
    <ul>${it.findings.map((x) => html`<li>${x.description || x.algorithm}</li>`)}</ul>
    ${fixes.map((x) => html`<p><b>Fix for engineers:</b> ${x}</p>`)}
    <p class="muted small">Rule ${it.ruleId}${f.algorithm ? html`, ${f.algorithm}` : ""}</p>
  </details>
</article>`;
}

function steps(list: Step[]): H {
  return html`<ol class="howsteps">${list.map(
    (s) => html`<li><p>${s.text}</p>${s.code ? html`<div class="codebox"><pre>${s.code}</pre><button type="button" class="btn mini" data-copy="${s.code}">Copy</button></div>` : ""}</li>`,
  )}</ol>`;
}

function setupView(s: Setup, ssh: boolean): H {
  const said = s.detected ? html`The server says it runs <b>${s.detected}</b>.` : html`The server did not say which software it runs.`;
  if (ssh) {
    return html`<section class="panel sec howto" id="how">
  <h2>How to fix it</h2>
  <p>${said}</p>
  ${steps(s.ownSteps)}
</section>`;
  }
  if (s.platform) {
    return html`<section class="panel sec howto" id="how">
  <h2>How to fix it</h2>
  <p>${said} This site is served through <b>${s.platform}</b>: visitors connect to the servers of ${s.platform}, so these settings are made there, not on your own server.</p>
  ${steps(s.platformSteps)}
</section>`;
  }
  return html`<section class="panel sec howto" id="how">
  <h2>How to fix it</h2>
  <p>${said} Who runs it decides who makes the change. Pick your case:</p>
  <div class="paths">
    <div class="path">
      <h3>A hosting company runs my website</h3>
      <p>You cannot change these settings yourself. Send your hosting company this message:</p>
      <div class="codebox msg"><pre>${s.hostMessage}</pre><button type="button" class="btn mini" data-copy="${s.hostMessage}">Copy</button></div>
      <p class="muted small">If they cannot do it, the Cloudflare option below works with any hosting.</p>
    </div>
    <div class="path">
      <h3>I run the server myself (${s.ownTitle})</h3>
      ${steps(s.ownSteps)}
    </div>
    ${s.cloudflare
      ? html`<div class="path">
      <h3>Quickest for a small website</h3>
      <p>Put the site behind <a href="https://www.cloudflare.com/plans/free/" rel="noopener" target="_blank">Cloudflare's free plan</a>. Cloudflare then answers your visitors and offers post-quantum key exchange to them. Your hosting stays the same: you point your domain's name servers to Cloudflare. Afterwards, in SSL/TLS, Edge Certificates, set Minimum TLS Version to TLS 1.2, and check again here.</p>
    </div>`
      : ""}
  </div>
</section>`;
}

/** one line under the grade: what to do to reach the next grade, in the words of this page */
function headline(c: CheckView, fix: number, wait: number): H {
  return keepEnd(headlineText(c, fix, wait));
}

function headlineText(c: CheckView, fix: number, wait: number): string {
  if (fix > 0) {
    const to = gradeOf({ ...c.counts, critical: 0, high: 0, endpointHigh: 0 });
    return `Fix the ${fix} ${plural(fix, "item", "items")} under Fix now to reach ${to}.`;
  }
  if (c.grade !== "A+" && c.grade !== "A") return nextStep(c.counts, c.profile);
  if (wait > 0) return `Nothing left to fix today. ${wait} ${plural(wait, "item waits", "items wait")} on others and ${plural(wait, "does", "do")} not lower the grade.`;
  if (c.grade === "A") return nextStep(c.counts, c.profile);
  return "Nothing left to fix.";
}

const generic = /could not check this server|no answer|closed port|does not resolve/i;

/** the probe's reason as one sentence; a server that did not answer gets the plain advice */
export function errorText(e: string): string {
  if (generic.test(e)) return "We could not reach this server on that port. Check the name and that the port is open.";
  const t = e.trim().replace(/\.?$/, ".");
  return t.charAt(0).toUpperCase() + t.slice(1);
}

/** counts with each rule once, like the items on the page (a chain has several certificates) */
function itemCounts(fs: CheckFinding[]) {
  const seen = new Set<string>();
  return countFindings(fs.filter((f) => !seen.has(f.ruleId) && !!seen.add(f.ruleId)).map((f) => ({ level: f.level, endpoint: f.endpoint, suppressed: false, waitingOn: f.waitingOn })));
}

export function checkResultPage(c: CheckView, appUrl: string, now = Date.now()): H {
  const shown = c.target.replace(/^tls:\/\//, "").replace(/:443$/, "");
  const ssh = c.target.startsWith("ssh://");
  const buckets: Record<Bucket, CheckFinding[]> = { fix: [], look: [], wait: [], good: [] };
  for (const f of c.findings) buckets[bucketOf(f)].push(f);
  const sw = software(c);
  const setupRules = new Set([...buckets.fix, ...buckets.look].map((f) => f.ruleId));
  const setup = c.error
    ? null
    : setupFor({
        host: shown.replace(/^ssh:\/\//, ""),
        ssh,
        rules: [...setupRules],
        platform: sw.platform,
        platformName: sw.platformName,
        server: ssh ? str(c.endpoint?.banner).replace(/^SSH-2\.0-/, "") : sw.server,
        resultUrl: `${appUrl}/check/${c.id}`,
      });
  const order: Bucket[] = ["fix", "look", "wait", "good"];
  const fixItems = itemsOf(buckets.fix).length;
  const waitItems = itemsOf(buckets.wait).length;
  const body = c.error
    ? html`<section class="panel sec"><h2>Could not check ${shown}</h2><p>${errorText(c.error)}</p></section>`
    : html`<div class="check-top">
  <section class="panel grade">
    <div class="gline"><div class="gletter" aria-label="Readiness grade ${c.grade}">${c.grade}</div><div class="gmeta"><strong>${gradeReason(itemCounts(c.findings), c.profile, c.grade ?? "A")}</strong><span>${headline(c, fixItems, waitItems)}</span></div></div>
    <div class="counts four">${order.map(
      (b) => html`<a class="c-${b}" href="#${b}"><b class="num">${itemsOf(buckets[b]).length}</b><span>${bucketText[b].tile}</span></a>`,
    )}</div>
    <div class="pgrades"><span class="muted small">Same answer, graded against</span>${profiles.map((p) => html`<a href="/check/${c.id}${p === "cnsa2" ? "" : `?profile=${p}`}"${p === c.profile ? html` aria-current="true"` : ""}>${c.grades[p] ? gradePill(c.grades[p]!) : html`<span class="pill">-</span>`}<span>${profileNames[p]}</span></a>`)}<a class="muted small" href="/faq#grades">What the grades mean</a></div>
  </section>
  ${serverDetails(c)}
</div>
${setup ? setupView(setup, ssh) : ""}
${order
  .filter((b) => buckets[b].length)
  .map(
    (b) => html`<section class="panel sec bucket" id="${b}">
  <h2>${bucketText[b].title}</h2>
  ${bucketText[b].intro ? html`<p class="muted">${bucketText[b].intro}</p>` : ""}
  ${itemsOf(buckets[b]).map((it) => itemView(it, b, setup, setupRules))}
</section>`,
  )}
${c.findings.length ? "" : html`<section class="panel sec"><p class="empty">Nothing to report.</p></section>`}`;
  return page(
    `${shown}: post-quantum check - QShift Labs`,
    html`${publicBar()}
<main class="wrap checkpage">
  <p class="crumb"><a href="/check">Check a server</a></p>
  <h1>${shown}</h1>
  <p class="muted">Checked ${ago(c.createdAt, now)} against ${profileNames[c.profile]}.</p>
  ${body}
  <section class="panel sec next">
    <h2>Do you need more than this check?</h2>
    <p>If you only run a website: no. ${fixItems > 0 ? "Fix what is under Fix now, check again here, done." : c.error ? "Check again here once the server answers." : "Check again here after you change the server's settings."} You do not need an account.</p>
    <p>If you build software, or customers ask you about your post-quantum or CNSA 2.0 plans, the server is the small part. Most of the work is in your code, libraries, certificates and keys. A free account adds:</p>
    <ul class="gets">
      <li><b>A scan of your code and dependencies.</b> The qshift tool runs on your computer or in GitHub Actions and finds every RSA, elliptic-curve and other quantum-vulnerable use, each with its fix. Your code stays with you: only the findings are uploaded, and you can leave the code lines out.</li>
      <li><b>One dashboard with grades and history</b> for every repository, so you see the work going down.</li>
      <li><b>A grade customers can check:</b> a signed statement with a check code and a public verify page. It says whether our GitHub workflow ran the scan or you ran it yourself, and customers check it without seeing your code.</li>
      <li><b>A readiness badge</b> for your README.</li>
    </ul>
    <p><a class="btn pri" href="/login">Create a free account</a> <a class="btn" href="/pricing">Pricing</a> <a class="btn" href="/check">Check another server</a></p>
    <p class="small muted">The same result as JSON, for a script or a status page: <a href="/api/v1/checks/${c.id}"><code>/api/v1/checks/${c.id}</code></a>. Run new checks with <a href="/api#check"><code>/api/v1/check?target=</code></a>.</p>
  </section>
</main>
${footer()}`,
    { bodyClass: "site", meta: { noindex: true, path: `/check/${c.id}`, grade: c.error ? undefined : c.grade ?? undefined, description: c.error ? `QShift Labs could not check ${shown}.` : `${shown} gets post-quantum readiness grade ${c.grade} against ${profileNames[c.profile] ?? "CNSA 2.0"}. ${gradeReason(itemCounts(c.findings), c.profile, c.grade ?? "A")} Check your own server for free.` } },
  );
}
