import { html, raw } from "hono/html";
import deadlines from "../../../deadlines/milestones.json";
import type { User, Workspace } from "../env";
import { badgeDays, dayMs } from "../lib/admin";
import { gradeMeaning, grades, nextStep, plural, profileNames, purposeNote, purposeOf, waits, type Counts, type Grade, type Level, type Profile } from "../lib/grade";
import { safeDocUrl } from "../lib/ingest";
import type { FindingRow, Overview, RepoSummary, ScanRow } from "../lib/queries";
import { asAssurance } from "../lib/attest";
import { verifiedWorkflow, verifiedWorkflowTag } from "../lib/github";
import type { Checkout, Subscription } from "../lib/billing";
import { peopleSection, planSection, workspacesSection, type InviteRow, type MemberRow } from "./team";
import { ago, appShell, capital, findingTitle, fmtDate, gradePill, gradeSpark, keepEnd, levelLabel, levelOrder, type H, type NavItem } from "./layout";
import { figs } from "./parts";

export const appNav: NavItem[] = [
  { href: "/app", label: "Overview" },
  { href: "/app/repos", label: "Repositories" },
  { href: "/app/servers", label: "Servers" },
  { href: "/app/report", label: "Report" },
  { href: "/app/settings", label: "Settings" },
];

export interface Ctx {
  user: User;
  ws: Workspace;
  appUrl: string;
  flash?: string;
  /** Paddle checkout settings, null when the upgrade button is off */
  checkout?: Checkout | null;
}

export const shell = (c: Ctx, title: string, active: string, body: H) =>
  appShell({ title, nav: appNav, active, user: c.user, workspace: c.ws, body, flash: c.flash });

// CNSA 2.0 and NIST dates, shared with the scanner
const tlStart = Date.UTC(2026, 0, 1);
const tlEnd = Date.UTC(2036, 0, 1);
const milestones = deadlines.milestones
  .filter((m) => m.timeline)
  .map((m) => ({ at: Date.parse(m.date + "T00:00:00Z"), date: m.label, text: m.short, low: m.low }));
const years = Array.from({ length: 10 }, (_, i) => 2026 + i).filter((y) => y > 2026);
const pct = (t: number) => Math.min(100, Math.max(0, ((t - tlStart) / (tlEnd - tlStart)) * 100)).toFixed(1);

/** where the Today marker goes: its own place, or moved off a milestone dot it would cover */
function todayLeft(now: number): string {
  const p = Number(pct(now));
  const near = milestones.find((m) => Math.abs(Number(pct(m.at)) - p) < 2.5);
  if (!near) return `${p}%`;
  return near.at > now ? `calc(${pct(near.at)}% - 22px)` : `calc(${pct(near.at)}% + 22px)`;
}

export function timeline(now: number): H {
  const next = milestones.find((m) => m.at > now);
  const days = next ? Math.ceil((next.at - now) / dayMs) : 0;
  return html`<section class="panel tl">
  <h2>CNSA 2.0 timeline</h2>
  <p class="muted">${next ? `${days} ${plural(days, "day", "days")} until ${next.date}` : "All CNSA 2.0 dates have passed"}</p>
  <div class="ruler" role="img" aria-label="CNSA 2.0 dates: ${milestones.map((m) => `${m.date} ${m.text}`).join("; ")}">
    <div class="track"><i class="track-done" style="width:${pct(now)}%"></i>${next ? html`<i class="track-next" style="left:${pct(now)}%;width:${(Number(pct(next.at)) - Number(pct(now))).toFixed(1)}%"></i>` : ""}</div>
    ${years.filter((y) => !milestones.some((m) => Math.abs(Number(pct(m.at)) - Number(pct(Date.UTC(y, 0, 1)))) < 2.5)).map((y) => html`<span class="yt${y % 5 === 0 ? " major" : ""}" style="left:${pct(Date.UTC(y, 0, 1))}%">${y}</span>`)}
    <div class="today" style="left:${todayLeft(now)}"><span>Today</span></div>
    ${milestones.map(
      (m) => html`<div class="ms${m.low ? " low" : ""}${Number(pct(m.at)) > 70 ? " end" : ""}${m === next ? " next" : m.at < now ? " past" : " far"}" style="left:${pct(m.at)}%"><i class="stem"></i><i class="dot"></i><div class="lb"><b>${m.date}</b>${m.text}${m === next ? html`<em>in ${days} ${plural(days, "day", "days")}</em>` : ""}</div></div>`,
    )}
  </div>
  <ul class="tl-list">${milestones.map((m) => html`<li class="${m === next ? "next" : ""}"><b>${m.date}</b>${m.text}</li>`)}</ul>
</section>`;
}

/** profiles the newest scans were graded against */
function profilesOf(o: Overview): Profile[] {
  return [...new Set(o.repos.map((r) => r.last?.profile).filter((p): p is Profile => !!p))].sort();
}

function gradeCard(o: Overview): H {
  const g = o.grade ?? "A";
  const ps = profilesOf(o);
  const trend =
    o.prevGrade && o.prevGrade !== g
      ? grades.indexOf(g) < grades.indexOf(o.prevGrade)
        ? `Up from ${o.prevGrade} a month ago. `
        : `Down from ${o.prevGrade} a month ago. `
      : "";
  const t = o.totals;
  const scanned = o.repos.filter((r) => r.last).length;
  const extra = [t.info ? `${t.info} ${plural(t.info, "note", "notes")}` : "", t.waiting ? `${t.waiting} waiting on others` : ""].filter(Boolean).join(" and ");
  return html`<section class="panel grade">
  <div class="gline"><div class="gletter" aria-label="Readiness grade ${g}">${g}</div><div class="gmeta"><strong>Readiness grade</strong><span>${trend}${keepEnd(nextStep(t, ps.length === 1 ? ps[0] : "cnsa2"))}</span></div></div>
  <div class="counts four">
    <a class="c-high" href="/app/repos?level=high"><b class="num">${t.high}</b><span>${levelLabel.high}</span></a>
    <a class="c-crit" href="/app/repos?level=critical"><b class="num">${t.critical}</b><span>${levelLabel.critical}</span></a>
    <a class="c-medium" href="/app/repos"><b class="num">${t.medium}</b><span>${levelLabel.medium}</span></a>
    <a class="c-ok" href="/app/repos"><b class="num">${t.ok}</b><span>${levelLabel.ok}</span></a>
  </div>
  <p class="muted small counted">Findings in the latest scan of ${scanned} ${plural(scanned, "repository", "repositories")}, added up${extra ? `, plus ${extra}` : ""}.</p>
</section>`;
}

function repoTable(repos: RepoSummary[], limit?: number): H {
  const list = limit ? repos.slice(0, limit) : repos;
  return html`<table class="dash">
  <thead><tr><th scope="col">Grade</th><th scope="col">Repository</th><th scope="col">${levelLabel.high}</th><th scope="col">${levelLabel.critical}</th><th scope="col" class="hide-sm">Last scans</th></tr></thead>
  <tbody>
  ${list.map(
    (r) => html`<tr>
      <td>${r.last ? gradePill(r.last.grade) : html`<span class="pill">-</span>`}</td>
      <td class="cell"><a class="rowlink" href="/app/repos/${r.id}"><b>${r.name}</b></a><span>${r.last ? html`scanned ${ago(r.last.created_at)}<span class="hide-sm langs" title="${r.last.languages.replace(/,/g, ", ")}">, ${langShort(r.last.languages)}</span>` : "No scan yet"}</span></td>
      <td class="num${r.last?.high ? " t-high" : " t-zero"}">${r.last?.high ?? 0}</td><td class="num${r.last?.critical ? " t-crit" : " t-zero"}">${r.last?.critical ?? 0}</td>
      <td class="hide-sm">${gradeSpark(r.history)}</td>
    </tr>`,
  )}
  </tbody>
</table>`;
}

//where a rule looks, to tell apart fixes with the same title
const ruleAreas: [string, string][] = [["conf-ssh", "SSH"], ["conf-tls", "TLS"], ["conf-groups", "TLS"], ["conf-openssl", "OpenSSL config"], ["c-", "C/C++"], ["cs-", "C#"], ["go-", "Go"], ["java-", "Java"], ["js-", "JavaScript"], ["php-", "PHP"], ["py-", "Python"], ["ruby-", "Ruby"], ["rust-", "Rust"], ["swift-", "Swift"]];
const ruleArea = (id: string) => ruleAreas.find(([p]) => id.startsWith(p))?.[1] ?? "";

function fixList(o: Overview): H {
  if (!o.fixes.length) return html`<p class="empty">Nothing weak today or quantum-vulnerable in the latest scans.</p>`;
  const title = (f: Overview["fixes"][number]) => findingTitle({ ...f, key_size: 0 });
  const twice = new Set(o.fixes.map(title).filter((t, i, all) => all.indexOf(t) !== i));
  return html`<p class="muted small">Weak today comes first: it holds the grade at D, or F on a live server, whatever else you fix. Each line is one rule in one repository.</p>
  ${o.fixes.map(
    (f) => html`<div class="fix">
      <div><span class="lvtag lv-${f.level}">${levelLabel[f.level]}</span><b>${title(f)}${twice.has(title(f)) && ruleArea(f.rule_id) ? ` in ${ruleArea(f.rule_id)}` : ""}${f.count > 1 ? html` <span class="muted">${f.count} places</span>` : ""}</b>
      <code>${f.repo}/${f.endpoint || `${f.path}:${f.line}`}${f.count > 1 ? " and more" : ""}</code>
      <div class="to">${f.fix}</div></div>
      <a class="btn mini" href="/app/repos/${f.repo_id}?rule=${encodeURIComponent(f.rule_id)}">Open</a>
    </div>`,
  )}`;
}

export function overviewView(c: Ctx, o: Overview, hasKey: boolean, now = Date.now()): H {
  if (!o.repos.length) return shell(c, "Get started", "/app", onboarding(c, hasKey));
  const scanned = o.lastScanAt ? `last scan ${ago(o.lastScanAt, now)}` : "no scans yet";
  return shell(
    c,
    "Overview",
    "/app",
    html`<div class="top">
  <div><h1>Post-quantum readiness</h1><p>${c.ws.name}, ${o.repos.length} ${plural(o.repos.length, "repository", "repositories")}, ${scanned}</p></div>
  <div class="btns"><a class="btn" href="/app/scan">Add a repository</a><a class="btn pri" href="/app/report">Open report</a></div>
</div>
${c.ws.disabled ? html`<div class="flash warn" role="status">This workspace is paused. New scans are not accepted. Contact us to turn it back on.</div>` : ""}
<div class="hero">${gradeCard(o)}${timeline(now)}</div>
<div class="cols">
  <section class="panel sec"><div class="head"><h2>Repositories</h2>${o.repos.length > 6 ? html`<a href="/app/repos">See all ${o.repos.length}</a>` : ""}</div>${repoTable(o.repos, 6)}</section>
  <section class="panel sec"><div class="head"><h2>Fix these first</h2>${o.fixTotal > o.fixes.length ? html`<span class="muted small">${o.fixes.length} of ${o.fixTotal} rules, by repository</span>` : ""}</div>${fixList(o)}</section>
</div>`,
  );
}

export function uploadHelp(appUrl: string, key?: string): H {
  const k = key ?? "YOUR_UPLOAD_KEY";
  const site = appUrl.replace(/\/$/, "");
  const verified = `name: qshift
on:
  push:
    branches: [main]
  workflow_dispatch:
  schedule:
    - cron: "17 4 * * 1"
jobs:
  qshift:
    permissions:
      contents: read
      id-token: write
    uses: ${verifiedWorkflow}@${verifiedWorkflowTag}
    with:
      site: ${site}
    secrets:
      upload-key: \${{ secrets.QSHIFT_KEY }}`;
  const local = `qshift scan . --format json > qshift.json
curl -fsS -X POST "${site}/api/v1/scans?repo=my-app" \\
  -H "Authorization: Bearer ${k}" --data-binary @qshift.json`;
  return html`<div class="howto">
  <h3>On GitHub <span class="tag good">verified</span></h3>
  <p class="muted">Save the key as a repository secret named QSHIFT_KEY, then add this file as <code>.github/workflows/qshift.yml</code>. It scans every push to main, once a week, and when you start it by hand.</p>
  <div class="codebox"><pre>${verified}</pre><button type="button" class="btn mini" data-copy="${verified}">Copy</button></div>
  <p class="muted small">The scan runs on GitHub's machines with our workflow. Only the result comes to us, never your code. GitHub signs which repository and commit was scanned, so the badge says verified. Lines of code are left out; add <code>snippets: true</code> under <code>with:</code> to see them in the dashboard.</p>
  <h3>From your computer or another CI <span class="tag">self-reported</span></h3>
  <p class="muted">Install qshift with <code>go install github.com/qshiftlabs/qshift/cmd/qshift@latest</code>, then run:</p>
  <div class="codebox"><pre>${local}</pre><button type="button" class="btn mini" data-copy="${local}">Copy</button></div>
  <p class="muted small">We only see the result you send, so the badge says self-reported. Add <code>--no-snippets</code> to the scan to leave the lines of code out.</p>
</div>`;
}

function addBody(c: Ctx, hasKey: boolean): H {
  return html`<div class="onboard">
  <section class="panel step-card">
    <div class="n">1</div>
    <div><h2>Create an upload key</h2><p class="muted">It lets your scans reach this dashboard. You see it once, so copy it right away.</p>
    <form method="post" action="/app/keys"><input type="hidden" name="label" value="First key"><button class="btn pri" type="submit">${hasKey ? "Create another key" : "Create upload key"}</button></form>
    ${hasKey ? html`<p class="muted small">You already have a key under Settings. Use it in step 2, or create a new one.</p>` : ""}</div>
  </section>
  <section class="panel step-card">
    <div class="n">2</div>
    <div><h2>Scan</h2><p class="muted">Two ways, same rules and the same grade. The badge and the signed statement say which way it was made.</p>${uploadHelp(c.appUrl)}</div>
  </section>
</div>`;
}

function onboarding(c: Ctx, hasKey: boolean): H {
  return html`<div class="top"><div><h1>Welcome, let's run your first scan</h1><p>Two steps, about two minutes.</p></div></div>
${addBody(c, hasKey)}
${timeline(Date.now())}`;
}

export function addRepoView(c: Ctx, hasKey: boolean): H {
  return shell(
    c,
    "Add a repository",
    "/app/repos",
    html`<div class="top"><div><p class="crumb"><a href="/app/repos">Repositories</a></p><h1>Add a repository</h1><p>Two steps, about two minutes.</p></div></div>
${addBody(c, hasKey)}`,
  );
}

export function reposView(c: Ctx, o: Overview, level?: string): H {
  if (!o.repos.length) {
    const cmd = `qshift scan . --format json > qshift.json
curl -fsS -X POST "${c.appUrl.replace(/\/$/, "")}/api/v1/scans?repo=OWNER/NAME" \\
  -H "Authorization: Bearer YOUR_UPLOAD_KEY" --data-binary @qshift.json`;
    return shell(
      c,
      "Repositories",
      "/app/repos",
      html`<div class="top"><div><h1>Repositories</h1><p>No repositories yet</p></div><div class="btns"><a class="btn pri" href="/app/scan">Add a repository</a></div></div>
<section class="panel sec emptystate">
  <h2>No repositories yet</h2>
  <p class="muted">A repository appears here with its first uploaded scan. Run this in the repository, with an upload key from <a href="/app/settings">Settings</a>:</p>
  <div class="codebox"><pre>${cmd}</pre><button type="button" class="btn mini" data-copy="${cmd}">Copy</button></div>
  <p class="muted small">Or scan on GitHub with our workflow: <a href="/app/scan">Add a repository</a> shows both ways.</p>
</section>`,
    );
  }
  const filtered = level === "critical" ? o.repos.filter((r) => (r.last?.critical ?? 0) > 0) : level === "high" ? o.repos.filter((r) => (r.last?.high ?? 0) > 0) : o.repos;
  return shell(
    c,
    "Repositories",
    "/app/repos",
    html`<div class="top"><div><h1>Repositories</h1><p>${filtered.length} of ${o.repos.length} shown${level ? `, only those with ${levelLabel[level]!.toLowerCase()} findings` : ""}</p></div>
<div class="btns">${level ? html`<a class="btn" href="/app/repos">Show all</a>` : ""}<a class="btn pri" href="/app/scan">Add a repository</a></div></div>
<section class="panel sec">${filtered.length ? repoTable(filtered) : html`<p class="empty">No repository matches.</p>`}</section>`,
  );
}


export function repoView(
  c: Ctx,
  d: { repo: { id: string; name: string; public_badge: number }; scans: ScanRow[]; last: ScanRow | null; findings: FindingRow[] },
  opts: { level?: string; rule?: string; slug: string },
): H {
  //a critical finding nobody can fix yet gets its own tab, like the grade treats it
  const tab = (f: FindingRow) => (waits({ level: f.level as Level, waitingOn: f.waiting_on }) ? "waiting" : f.level);
  const counts: Record<string, number> = {};
  for (const f of d.findings) if (!f.suppressed) counts[tab(f)] = (counts[tab(f)] ?? 0) + 1;
  const suppressedCount = d.findings.filter((f) => f.suppressed).length;
  let list = d.findings;
  if (opts.level === "suppressed") list = list.filter((f) => f.suppressed);
  else if (opts.level) list = list.filter((f) => tab(f) === opts.level && !f.suppressed);
  if (opts.rule) list = list.filter((f) => f.rule_id === opts.rule);
  const tabs = levelOrder.filter((l) => counts[l]);
  const badgeUrl = `${c.appUrl}/badge/${opts.slug}/${d.repo.name}.svg`;
  const verifyUrl = `${c.appUrl}/v/${opts.slug}/${d.repo.name}`;
  const signedList = d.scans.filter((s) => s.signed && Date.now() - s.created_at < badgeDays * dayMs);
  const badgeMd = `[![PQC readiness](${badgeUrl})](${verifyUrl})`;
  return shell(
    c,
    d.repo.name,
    "/app/repos",
    html`<div class="top"><div><p class="crumb"><a href="/app/repos">Repositories</a></p><h1>${d.repo.name}</h1>
<p>${d.last ? `Scanned ${ago(d.last.created_at)}${d.last.branch ? ` on ${d.last.branch}` : ""}${d.last.commit_sha ? `, commit ${d.last.commit_sha.slice(0, 8)}` : ""}, ${d.last.files} ${plural(d.last.files, "file", "files")}` : "No scan yet"}</p>
${d.last ? assuranceLine(d.last) : ""}${d.last ? settingsLine(d.last) : ""}</div>
${d.last ? html`<div class="repo-grade">${gradePill(d.last.grade)}<span>${keepEnd(nextStep(d.last, d.last.profile))} <em class="muted">Graded against ${profileNames[d.last.profile] ?? d.last.profile}.</em></span></div>` : ""}</div>
<div class="cols wide-left">
<section class="panel sec">
  <div class="tabs" role="tablist">
    <a href="?" class="${!opts.level ? "on" : ""}">All</a>
    ${tabs.map((l) => html`<a href="?level=${l}" class="${opts.level === l ? "on" : ""}">${levelLabel[l]} <span class="num">${counts[l]}</span></a>`)}
    ${suppressedCount ? html`<a href="?level=suppressed" class="${opts.level === "suppressed" ? "on" : ""}">Ignored <span class="num">${suppressedCount}</span></a>` : ""}
  </div>
  ${opts.rule ? html`<p class="muted small">Showing rule ${opts.rule}. <a href="?">Show all</a></p>` : ""}
  ${list.length ? (opts.rule ? list.map((f) => findingItem(f, true)) : findingGroups(list)) : html`<p class="empty">No findings here.</p>`}
</section>
<div class="side">
<section class="panel sec">
  <div class="head"><h2>Badge</h2></div>
  ${d.repo.public_badge
    ? html`<p><img src="/badge/${opts.slug}/${d.repo.name}.svg" alt="PQC readiness badge"></p><p class="muted small">Paste this in your README:</p>
      <div class="codebox"><pre>${badgeMd}</pre><button type="button" class="btn mini" data-copy="${badgeMd}">Copy</button></div>
      <p class="muted small">The badge links to the <a href="/v/${opts.slug}/${d.repo.name}">public verify page</a>, where anyone can check the signed statement.</p>
      <form method="post" action="/app/repos/${d.repo.id}/badge"><input type="hidden" name="on" value="0"><button class="linkish" type="submit">Turn badge off</button></form>`
    : html`<p class="muted">Show your grade in your README. Anyone can see the grade and scan date, nothing else.</p>
      <form method="post" action="/app/repos/${d.repo.id}/badge"><input type="hidden" name="on" value="1"><button class="btn pri" type="submit">Turn badge on</button></form>`}
</section>
${signedList.length
  ? html`<section class="panel sec">
  <div class="head"><h2>Signed statements</h2></div>
  <p class="muted">The grade of each scan, signed by QShift Labs with ML-DSA-87 and valid for ${badgeDays} days. Give a customer the check code: they type it at <a href="/verify">${c.appUrl.replace(/^https?:\/\//, "")}/verify</a> to see the grade, the date and whether it is still valid. Or send the file: <code>qshift verify FILE</code> checks it offline. Neither needs access to your code.</p>
  <table class="compact"><tbody>${signedList.map(
    (s) => html`<tr><td>${gradePill(s.grade)}</td><td>${s.check_code ? html`<code class="ccode">${s.check_code}</code> ` : ""}${fmtDate(s.created_at)}${s.revoked_at ? html`<br><span class="muted small">Cancelled ${fmtDate(s.revoked_at)}</span>` : ""}</td>
    <td>${s.revoked_at
      ? ""
      : html`<a class="linkish" href="/app/repos/${d.repo.id}/statement.json?scan=${s.id}">Download</a>
      <form method="post" action="/app/repos/${d.repo.id}/scans/${s.id}/cancel" data-confirm="Cancel this statement? qshift verify and the verify page will show it as not valid, and the badge turns grey if it is the latest scan. This cannot be undone." data-ok="Cancel statement" data-no="Keep it"><button class="linkish danger" type="submit">Cancel</button></form>`}</td></tr>`,
  )}</tbody></table>
</section>`
  : ""}
<section class="panel sec">
  <div class="head"><h2>Scan history</h2></div>
  <table class="compact"><tbody>${d.scans.slice(0, 12).map(
    (s) => html`<tr><td>${gradePill(s.grade)}</td><td>${fmtDate(s.created_at)}<br><span class="muted small">${s.high} weak today, ${s.critical} quantum-vulnerable, ${asAssurance(s.assurance)}</span></td></tr>`,
  )}</tbody></table>
</section>
${c.ws.role === "owner"
  ? html`<form method="post" action="/app/repos/${d.repo.id}/delete" data-confirm="Delete ${d.repo.name} with all its scans and findings? Its signed statements will show as cancelled. This cannot be undone." data-ok="Delete repository"><button class="linkish danger" type="submit">Delete this repository</button></form>`
  : ""}
</div>
</div>`,
  );
}

function assuranceLine(s: ScanRow): H {
  if (asAssurance(s.assurance) === "verified") {
    return html`<div class="assure"><span class="tag good">verified</span><span>Scanned on GitHub by our workflow${s.source_url ? html`, from <code>${s.source_url}</code>` : ""}. GitHub's signed token proved the repository and commit.</span></div>`;
  }
  return html`<div class="assure"><span class="tag">self-reported</span><span>You ran this scan and uploaded it. <a href="/app/scan">Scan it on GitHub with our workflow</a> to make the badge say verified.</span></div>`;
}

/** findings of the same rule and algorithm under one line, places inside */
function findingGroups(list: FindingRow[]): H[] {
  const groups = new Map<string, FindingRow[]>();
  for (const f of list) {
    const k = `${f.suppressed ? 1 : 0}|${f.level}|${waits({ level: f.level as Level, waitingOn: f.waiting_on }) ? 1 : 0}|${findingTitle(f)}`;
    groups.set(k, [...(groups.get(k) ?? []), f]);
  }
  //keep the level order, biggest group first inside a level
  const order = [...groups.values()].map((g, i) => ({ g, i, lv: levelOrder.indexOf(g[0]!.level as Level) + (g[0]!.suppressed ? 100 : 0) }));
  order.sort((a, b) => a.lv - b.lv || b.g.length - a.g.length || a.i - b.i);
  return order.map(({ g }) => {
    if (g.length === 1) return findingItem(g[0]!, false);
    const f = g[0]!;
    const waiting = waits({ level: f.level as Level, waitingOn: f.waiting_on });
    return html`<details class="fgroup lv-${waiting ? "waiting" : f.level}">
  <summary><span class="lv">${f.suppressed ? "Ignored" : levelLabel[waiting ? "waiting" : f.level]}</span><span class="what"><b>${findingTitle(f)} <span class="fcount">${g.length} places</span></b><code>${f.endpoint || `${f.path}:${f.line}`} and ${g.length - 1} more</code></span><span class="more">Show all</span></summary>
  <div class="fgroup-body">
    ${f.fix && !f.suppressed && g.every((x) => x.fix === f.fix) ? html`<p class="to"><b>${waiting ? "What to do" : "Fix"}:</b> ${f.fix}</p>` : ""}
    ${g.map((x) => findingItem(x, false))}
  </div>
</details>`;
  });
}

function findingItem(f: FindingRow, open: boolean): H {
  const where = f.endpoint || `${f.path}:${f.line}`;
  const waiting = waits({ level: f.level as Level, waitingOn: f.waiting_on });
  const fixable = !f.suppressed && !waiting && (f.level === "critical" || f.level === "high" || f.level === "medium");
  return html`<details class="finding lv-${waiting ? "waiting" : f.level}"${open ? raw(" open") : ""}>
  <summary><span class="lv">${f.suppressed ? "Ignored" : levelLabel[waiting ? "waiting" : f.level]}</span><span class="what"><b>${findingTitle(f)}</b><code>${where}</code></span><span class="more">${fixable ? "Show fix" : "Details"}</span></summary>
  <div class="body">
    ${f.snippet ? html`<pre class="snippet">${f.snippet}</pre>` : ""}
    <p>${f.level === "info" && f.description ? `Found: ${f.algorithm || f.rule_id}${f.key_size ? ` ${f.key_size}` : ""}.` : f.description}</p>
    ${f.level === "info" ? html`<p class="muted">A note only: it does not change the grade.</p>` : ""}
    ${f.level === "critical" && !waiting && purposeOf(f.primitive ?? "") ? html`<p class="muted"><b>${capital(purposeOf(f.primitive ?? ""))}</b>: ${purposeNote[purposeOf(f.primitive ?? "")]}.</p>` : ""}
    ${waiting ? html`<p class="muted">Waiting on ${f.waiting_on}: nobody can fix this yet, so it does not lower the grade.</p>` : ""}
    ${f.fix ? html`<p class="to"><b>${waiting ? "What to do" : "Fix"}:</b> ${f.fix}</p>` : ""}
    ${f.suppressed ? html`<p class="muted">Ignored in code: ${f.suppress_reason}</p>` : !fixable ? "" : html`<p class="muted small">Not a problem here? Add <code>qshift:ignore ${f.rule_id} your reason</code> as a comment on that line.</p>`}
    ${safeDocUrl(f.fix_doc_url) ? html`<p><a href="${safeDocUrl(f.fix_doc_url)}" rel="noopener noreferrer" target="_blank">Read the guide</a></p>` : ""}
    <p class="muted small">Rule ${f.rule_id}</p>
  </div>
</details>`;
}

export interface KeyRow {
  id: string;
  prefix: string;
  label: string;
  created_at: number;
  last_used_at: number | null;
}

export function settingsView(
  c: Ctx,
  keys: KeyRow[],
  members: MemberRow[],
  newKey?: string,
  team: { invites: InviteRow[]; sub: Subscription | null; workspaces: { id: string; name: string; role: string }[] } = { invites: [], sub: null, workspaces: [] },
): H {
  return shell(
    c,
    "Settings",
    "/app/settings",
    html`<div class="top"><div><h1>Settings</h1><p>${c.ws.name}</p></div></div>
${newKey
  ? html`<section class="panel newkey" role="status"><h2>Your new upload key</h2><p>Copy it now. For your safety it is not shown again.</p>
    <div class="codebox"><pre>${newKey}</pre><button type="button" class="btn mini pri" data-copy="${newKey}">Copy key</button></div>
    ${uploadHelp(c.appUrl, newKey)}</section>`
  : ""}
<div class="cols">
<section class="panel sec" id="upload">
  <div class="head"><h2>Upload keys</h2></div>
  <p class="muted lead-gap">Scans from your computer or CI use a key. Make one per place, so you can turn one off without touching the others.</p>
  ${keys.length
    ? html`<table><thead><tr><th scope="col">Name</th><th scope="col">Key</th><th scope="col">Last used</th><th></th></tr></thead><tbody>
      ${keys.map(
        (k) => html`<tr><td>${k.label || "Key"}</td><td><code>qsk_${k.prefix}...</code></td><td>${k.last_used_at ? ago(k.last_used_at) : "never"}</td>
        <td><form method="post" action="/app/keys/${k.id}/revoke" data-confirm="Turn off this key? Scans that use it will stop uploading." data-ok="Turn off key"><button class="linkish danger" type="submit">Turn off</button></form></td></tr>`,
      )}</tbody></table>`
    : html`<p class="empty">No keys yet.</p>`}
  <form method="post" action="/app/keys" class="inline-form"><label for="label" class="sr-only">Key name</label><input id="label" name="label" placeholder="Name, for example GitHub CI" maxlength="60"><button class="btn pri" type="submit">Create key</button></form>
  ${!newKey ? uploadHelp(c.appUrl) : ""}
</section>
<div class="side">
${planSection(c, team.sub)}
${workspacesSection(c, team.workspaces)}
<section class="panel sec">
  <div class="head"><h2>Workspace</h2></div>
  <form method="post" action="/app/settings" class="stack"><label for="name">Name</label><input id="name" name="name" value="${c.ws.name}" maxlength="80" required><button class="btn" type="submit">Save name</button></form>
</section>
<section class="panel sec" id="snippets">
  <div class="head"><h2>Code lines</h2></div>
  ${c.ws.store_snippets
    ? html`<p class="muted">Each finding keeps the line of code it was found in, so you can see it here without opening the repository.</p>
      <form method="post" action="/app/settings/snippets" data-confirm="Stop keeping code lines? The ones already stored are deleted. File names, line numbers and findings stay."><input type="hidden" name="store" value="0"><button class="btn" type="submit">Stop keeping code lines</button></form>`
    : html`<p class="muted">Code lines are not kept: uploads are stored without them, with file, line and finding only. Server findings keep the server's own answer.</p>
      <form method="post" action="/app/settings/snippets"><input type="hidden" name="store" value="1"><button class="btn" type="submit">Keep code lines again</button></form>`}
  <p class="muted small">To keep code off our servers entirely, scan with <code>--no-snippets</code>, or set <code>snippets: false</code> in <code>.qshift.yml</code>.</p>
</section>
${peopleSection(c, members, team.invites)}
${c.ws.role === "owner"
  ? html`<section class="panel sec danger-zone">
  <div class="head"><h2>Delete everything</h2></div>
  <p class="muted">Deletes this workspace with all repositories, scans, findings and keys, and your account. Signed statements you gave out show as cancelled from then on. This cannot be undone.</p>
  <form method="post" action="/app/settings/delete" class="stack"><label for="confirm">Type <code>${c.ws.slug}</code> to confirm</label><input id="confirm" name="confirm" autocomplete="off" spellcheck="false" required><button class="btn danger" type="submit">Delete workspace and account</button></form>
</section>`
  : html`<section class="panel sec danger-zone">
  <div class="head"><h2>Leave this workspace</h2></div>
  <p class="muted">You lose access to its repositories, servers and reports. The owner can invite you again.</p>
  <form method="post" action="/app/leave" data-confirm="Leave ${c.ws.name}? You lose access until the owner invites you again." data-ok="Leave workspace"><button class="btn danger" type="submit">Leave workspace</button></form>
</section>`}
</div>
</div>`,
  );
}

/** first three languages, then how many more */
function langShort(list: string): string {
  const all = list.split(",").filter(Boolean);
  if (!all.length) return "no supported files";
  return all.length > 3 ? `${all.slice(0, 3).join(", ")} and ${all.length - 3} more` : all.join(", ");
}

export function reportView(c: Ctx, o: Overview, now = Date.now()): H {
  if (!o.repos.some((r) => r.last)) {
    return shell(
      c,
      "Report",
      "/app/report",
      html`<div class="top"><div><h1>Readiness report</h1><p>Nothing to report yet</p></div></div>
<section class="panel sec emptystate">
  <h2>Nothing to report yet</h2>
  <p class="muted">The report sums up the latest scan of each repository. Upload a first scan and it is ready to print or save as a PDF.</p>
  <p><a class="btn pri" href="/app/scan">Add a repository</a></p>
</section>`,
    );
  }
  const ps = profilesOf(o);
  const against = ps.length ? ps.map((p) => profileNames[p]).join(" and ") : profileNames.cnsa2;
  return shell(
    c,
    "Report",
    "/app/report",
    html`<div class="top noprint"><div><h1>Readiness report</h1><p>Ready to send to a customer. Print it or save it as a PDF.</p></div>
<div class="btns"><a class="btn" href="/app/pack">Customer pack</a><button type="button" class="btn pri" data-print>Save as PDF</button></div></div>
<article class="panel report">
  <header><div><h2>Post-quantum readiness report</h2><p>${c.ws.name}, ${fmtDate(now)}</p></div><div class="gletter small">${o.grade ?? "-"}</div></header>
  <h3>Summary</h3>
  ${figs([{ label: "weak today", value: o.totals.high, tone: o.totals.high ? "bad" : undefined }, { label: "quantum-vulnerable", value: o.totals.critical, tone: o.totals.critical ? "warn" : undefined }, { label: "below the profile", value: o.totals.medium }, { label: "ready", value: o.totals.ok, tone: o.totals.ok ? "good" : undefined }], 4)}
  <p>${o.repos.length} ${plural(o.repos.length, "repository", "repositories")} scanned with qshift and graded against ${against}. Quantum-vulnerable means public-key cryptography a future quantum computer could break; weak today means it can be attacked now.${o.totals.info ? ` Plus ${o.totals.info} ${plural(o.totals.info, "note", "notes")} that do not change the grade.` : ""}${o.totals.waiting
    ? ` ${o.totals.waiting} more ${plural(o.totals.waiting, "item is", "items are")} quantum-vulnerable but ${plural(o.totals.waiting, "waits", "wait")} on others, for example public certificate authorities, and ${plural(o.totals.waiting, "does", "do")} not lower the grade.`
    : ""}</p>
  <h3>Repositories</h3>
  <table class="dash"><thead><tr><th scope="col">Grade</th><th scope="col">Repository</th><th scope="col" class="num">${levelLabel.high}</th><th scope="col" class="num">${levelLabel.critical}</th><th scope="col">Last scan</th></tr></thead><tbody>
  ${o.repos.map((r) => html`<tr><td>${r.last ? gradePill(r.last.grade) : html`<span class="pill">-</span>`}</td><td><b>${r.name}</b></td><td class="num${r.last?.high ? " t-high" : " t-zero"}">${r.last?.high ?? 0}</td><td class="num${r.last?.critical ? " t-crit" : " t-zero"}">${r.last?.critical ?? 0}</td><td>${r.last ? fmtDate(r.last.created_at) : "-"}</td></tr>`)}
  </tbody></table>
  <h3>CNSA 2.0 and NIST dates</h3>
  <dl class="rep-dates">${deadlines.milestones.map((m) => html`<dt>${m.label}</dt><dd>${m.text} <span class="muted">${m.source}</span></dd>`)}</dl>
  <h3>Grades</h3>
  <table class="compact rep-grades"><tbody>${grades.map((g) => html`<tr><td>${gradePill(g)}</td><td>${gradeMeaning[g]}</td></tr>`)}</tbody></table>
  <p class="small muted">Quantum-vulnerable items that nobody can fix yet, because they wait on others, do not lower the grade and are counted apart.</p>
  <h3>Scope and limitations</h3>
  <p class="small">This report lists what the qshift scanner found in the repositories named above on the dates shown. A scanner reports what it finds; it cannot prove that no other cryptography is in use. Findings marked as ignored in code are listed in the dashboard with their reason. It is the result of an automated scan, not an audit by a third party, and does not imply approval by any government agency.</p>
</article>`,
  );
}

export type { Grade };

const jsonList = (s: string): string[] => {
  try {
    const v = JSON.parse(s) as unknown;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
};

/** what the scan's config left out or rated differently, and what it could not read */
function settingsLine(s: ScanRow): H {
  const excluded = jsonList(s.excluded);
  const warnings = jsonList(s.warnings);
  if (!excluded.length && !s.level_changes && !warnings.length) return html``;
  return html`<div class="scan-notes small">
  ${excluded.length ? html`<p>Left out by the config file: ${excluded.map((e, i) => html`${i ? ", " : ""}<code>${e}</code>`)}</p>` : ""}
  ${s.level_changes ? html`<p>${s.level_changes} ${plural(s.level_changes, "finding", "findings")} rated at a level set in the config file.</p>` : ""}
  ${warnings.length ? html`<details><summary>${warnings.length} ${plural(warnings.length, "warning", "warnings")} from the scan</summary><ul>${warnings.map((w) => html`<li>${w}</li>`)}</ul></details>` : ""}
</div>`;
}
