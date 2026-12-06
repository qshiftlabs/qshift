import { html, raw } from "hono/html";
import type { User } from "../env";
import { badgeDays, checkFailMin, checkFailShare, groupChecks, trackerLateDays, dayMs, type CheckRow, type CustomerRow, type ExpiringBadge, type Health, type Kpis, type RepoScanRow, type StuckSignup, type SubscriberRow } from "../lib/admin";
import type { StatsSummary } from "../lib/stats";
import { planLabel, teamPrice } from "../lib/billing";
import { plural, profileShortNames } from "../lib/grade";
import { schemePorts } from "../lib/check";
import { ago, appShell, fmtDate, gradePill, levelLabel, type H, type NavItem } from "./layout";

export function adminNav(attention: number): NavItem[] {
  return [
    { href: "/admin", label: "Today", badge: attention || undefined },
    { href: "/admin/visitors", label: "Visitors" },
    { href: "/admin/customers", label: "Customers" },
    { href: "/admin/scans", label: "Scans" },
    { href: "/admin/subscribers", label: "Subscribers" },
    { href: "/admin/activity", label: "Activity" },
    { href: "/admin/optouts", label: "Opt-outs" },
  ];
}

interface Ctx {
  user: User;
  attention: number;
  flash?: string;
}

const shell = (c: Ctx, title: string, active: string, body: H) =>
  appShell({ title, nav: adminNav(c.attention), active, user: c.user, brandLabel: "QShift Admin", body, flash: c.flash });

const icon = {
  user: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg>',
  badge: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 2l3 6 6 1-4.5 4.5L17 20l-5-3-5 3 .5-6.5L3 9l6-1z"/></svg>',
  mail: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/></svg>',
  pulse: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg>',
};

/** the number to compare with is always shown, and the change in percent when there is one */
function change(now: number, before: number, unit: string): H {
  if (before === 0) return html`<small class="muted">${before} ${unit}</small>`;
  const p = Math.round(((now - before) / before) * 100);
  return html`<small class="${p < 0 ? "down" : ""}">${p >= 0 ? "+" : ""}${p}%, ${before} ${unit}</small>`;
}

function chart(days: { day: number; n: number }[], one = "scan", many = "scans"): H {
  const max = Math.max(1, ...days.map((d) => d.n));
  const w = 100 / days.length;
  const total = days.reduce((a, d) => a + d.n, 0);
  return html`<svg class="bars" viewBox="0 0 100 50" preserveAspectRatio="none" role="img" aria-label="${many} per day, ${total} in ${days.length} days">
  ${days.map((d, i) => {
    const h = (d.n / max) * 48;
    const wd = new Date(d.day).getUTCDay();
    return html`<rect x="${(i * w + w * 0.15).toFixed(2)}" y="${(50 - h).toFixed(2)}" width="${(w * 0.7).toFixed(2)}" height="${Math.max(h, 0.4).toFixed(2)}" rx="0.6" class="${wd === 0 || wd === 6 ? "wk" : ""}"><title>${fmtDate(d.day)}: ${d.n}</title></rect>`;
  })}
</svg>
<div class="axisx"><span>${fmtDate(days[0]!.day)}</span><span>${total} ${plural(total, one, many)} in ${days.length} days</span><span>Today</span></div>`;
}

export interface TodayData {
  k: Kpis;
  stuck: StuckSignup[];
  expiring: ExpiringBadge[];
  failed: number;
  days: { day: number; n: number }[];
  recent: CustomerRow[];
  paying: number;
  health: Health;
  problems: string[];
  stats: StatsSummary;
}

const monthName = (m: string) => new Date(`${m}-01T00:00:00Z`).toLocaleDateString("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });

/** one line of the health list: ok, warn or bad, what it is and how it stands */
const healthLine = (state: "ok" | "warn" | "bad", name: string, text: H | string, href?: string) =>
  html`<li class="hl-${state}"><span class="hl-dot" aria-hidden="true"></span><b>${href ? html`<a href="${href}">${name}</a>` : name}</b><span>${text}</span><span class="sr-only">${state === "ok" ? "fine" : state === "warn" ? "look soon" : "needs you"}</span></li>`;

function healthList(h: Health, failedMails: number, now = Date.now()): H {
  const late = h.trackerLast == null || now - h.trackerLast > trackerLateDays * dayMs;
  const tracker = h.trackerLast == null
    ? healthLine(h.trackerTotal ? "bad" : "ok", "Open-source tracker", "no scan stored yet", "/open-source")
    : healthLine(late ? "bad" : h.trackerFresh < h.trackerTotal ? "warn" : "ok", "Open-source tracker", `last scan ${ago(h.trackerLast)}, ${h.trackerFresh} of ${h.trackerTotal} projects this week`, "/open-source");
  const sv = h.survey;
  const left = sv && !sv.finishedAt ? Math.max(0, Math.ceil((sv.total - sv.done) / 20)) : 0;
  const survey = !sv
    ? healthLine("ok", "Top websites", "no run yet, the first starts with the month", "/top-sites")
    : sv.finishedAt
      ? healthLine("ok", "Top websites", `${monthName(sv.month)} finished ${ago(sv.finishedAt)}, ${sv.total} sites`, "/top-sites")
      : healthLine("ok", "Top websites", html`${monthName(sv.month)}: ${sv.done} of ${sv.total} <span class="hl-bar" aria-hidden="true"><i style="width:${Math.round((sv.done / Math.max(1, sv.total)) * 100)}%"></i></span> about ${left} ${plural(left, "hour", "hours")} left`, "/top-sites");
  const bad = h.checksToday >= checkFailMin && h.checksFailedToday / h.checksToday > checkFailShare;
  const checks = healthLine(bad ? "bad" : h.checksFailedToday ? "warn" : "ok", "Server checks", h.checksToday ? `${h.checksToday} today, ${h.checksFailedToday ? `${h.checksFailedToday} without an answer` : "all answered"}` : "none yet today", h.checksFailedToday ? "/admin/scans?show=failed" : "/admin/scans");
  const mails = healthLine(failedMails ? "bad" : "ok", "Mails", failedMails ? `${failedMails} could not be sent in 7 days` : "all sent in 7 days", "/admin/activity");
  return html`<ul class="health">${tracker}${survey}${checks}${mails}</ul>`;
}

export function todayView(c: Ctx, d: TodayData): H {
  const { k, stuck, expiring, failed, health: h } = d;
  const todos: H[] = [];
  if (d.problems.includes("tracker"))
    todos.push(html`<div class="todo"><div class="ico i-warn">${raw(icon.pulse)}</div><div><b>The open-source tracker is late</b><span>No weekly scan for over ${trackerLateDays} days; look at the scan workflow runs</span></div>
    <a class="btn mini" href="/open-source">Open</a></div>`);
  if (d.problems.includes("checks"))
    todos.push(html`<div class="todo"><div class="ico i-warn">${raw(icon.pulse)}</div><div><b>Most server checks today got no answer</b><span>${h.checksFailedToday} of ${h.checksToday}; the probe service may be down</span></div>
    <a class="btn mini" href="/admin/scans?show=failed">Look</a></div>`);
  if (expiring.length)
    todos.push(html`<div class="todo"><div class="ico i-badge">${raw(icon.badge)}</div><div><b>${expiring.length} ${plural(expiring.length, "badge expires", "badges expire")} this week</b><span>${expiring
      .slice(0, 3)
      .map((e) => e.repo)
      .join(", ")}${expiring.length > 3 ? ", ..." : ""}, expire without a fresh scan</span></div>
    <form method="post" action="/admin/actions/badge-reminders"><button class="btn mini pri" type="submit">Email owners</button></form></div>`);
  if (stuck.length)
    todos.push(html`<div class="todo"><div class="ico i-mail">${raw(icon.user)}</div><div><b>${stuck.length} new ${plural(stuck.length, "customer has", "customers have")} not scanned yet</b><span>${stuck
      .slice(0, 3)
      .map((s) => s.email)
      .join(", ")}${stuck.length > 3 ? ", ..." : ""}</span></div>
    <form method="post" action="/admin/actions/setup-tips"><button class="btn mini pri" type="submit">Send setup tips</button></form></div>`);
  if (failed)
    todos.push(html`<div class="todo"><div class="ico i-pay">${raw(icon.mail)}</div><div><b>${failed} ${plural(failed, "mail", "mails")} could not be sent</b><span>In the last 7 days</span></div>
    <a class="btn mini" href="/admin/activity">Look</a></div>`);
  const t = d.stats.totals;

  return shell(
    c,
    "Today",
    "/admin",
    html`<div class="top"><div><h1>Today</h1><p>${new Date().toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", timeZone: "UTC" })}, what needs you first</p></div>
<div class="btns"><a class="btn" href="/admin/customers.csv">Export customers (CSV)</a></div></div>
<div class="kpis">
  <section class="panel kpi"><span>Server checks today</span><b class="num">${h.checksToday}</b>${change(h.checksToday, h.checksSameTimeLastWeek, "by this time last week")}</section>
  <section class="panel kpi"><span>Visitors today</span><b class="num">${t.visitors.today}</b><small class="muted">${t.visitors.week} in 7 days, ${t.views.today} page views today</small></section>
  <section class="panel kpi"><span>Code scans today</span><b class="num">${k.scansToday}</b>${change(k.scansToday, k.scansSameTimeLastWeek, "by this time last week")}</section>
  <section class="panel kpi"><span>API calls today</span><b class="num">${t.api.today}</b><small class="muted">${t.api.week} in 7 days, ${t.badge.week} badges shown</small></section>
</div>
<div class="kpis">
  <section class="panel kpi"><span>Customers</span><b class="num">${k.workspaces}</b><small class="muted">+${k.newWorkspaces30} in 30 days, team accounts not counted</small></section>
  <section class="panel kpi"><span>People</span><b class="num">${k.users}</b><small class="muted">signed up, team accounts not counted</small></section>
  <section class="panel kpi"><span>Team</span><b class="num">${d.paying}</b><small class="muted">paying ${plural(d.paying, "workspace", "workspaces")}, $${d.paying * teamPrice} a month</small></section>
  <section class="panel kpi"><span>Active badges</span><b class="num">${k.activeBadges}</b><small class="muted">scanned in the last ${badgeDays} days</small></section>
</div>
<div class="row">
  <section class="panel sec"><div class="head"><h2>Needs you</h2></div>${todos.length ? todos : html`<p class="empty">Nothing needs you today.</p>`}</section>
  <section class="panel sec"><div class="head"><h2>Site health</h2></div>${healthList(h, failed)}</section>
</div>
<div class="cols even">
  <section class="panel sec"><div class="head"><h2>Server checks per day</h2><div class="legend"><span><i></i>Weekdays</span><span><i class="wk"></i>Weekend</span></div></div>${chart(h.checkDays, "check", "checks")}</section>
  <section class="panel sec"><div class="head"><h2>Code scans per day</h2><div class="legend"><span><i></i>Weekdays</span><span><i class="wk"></i>Weekend</span></div></div>${chart(d.days)}</section>
</div>
<section class="panel sec"><div class="head"><h2>Newest customers</h2><a href="/admin/customers">All ${k.workspaces}</a></div>${customerTable(d.recent)}</section>`,
  );
}

const eventLabels: Record<string, string> = {
  signup: "Signed up with",
  "key.create": "Made upload key",
  "key.revoke": "Turned off an upload key",
  "pack.download": "Downloaded the customer pack",
  "repo.delete": "Deleted repository",
  "statement.cancel": "Cancelled a statement",
  "badge.on": "Turned badge on for",
  "badge.off": "Turned badge off for",
  "snippets.on": "Keeps code lines",
  "snippets.off": "Stopped keeping code lines",
  "workspace.delete": "Deleted workspace and account",
  "admin.pause": "Paused by an admin",
  "admin.resume": "Turned back on by an admin",
  "admin.setup_tips": "Sent setup tips",
  "admin.badge_reminders": "Sent badge reminders",
  "admin.plan": "Plan changed",
  "admin.optout": "Added to the opt-out list",
  "admin.optin": "Took off the opt-out list",
  billing: "Plan now",
  "invite.create": "Invited",
  "invite.cancel": "Cancelled an invite",
  "member.join": "Joined the team",
  "member.leave": "Left the team",
  "member.remove": "Removed a member",
  "server.add": "Started watching server",
  "server.remove": "Stopped watching server",
};
/** history line in words, unknown actions as they are */
function eventText(action: string, detail: string): string {
  const label = eventLabels[action];
  if (!label) return detail ? `${action}: ${detail}` : action;
  if (!detail || /^[0-9a-f-]{36}$/.test(detail)) return label;
  return ["signup", "invite.create", "billing"].includes(action) ? `${label} ${detail}` : `${label} "${detail}"`;
}

export function customerTable(rows: CustomerRow[]): H {
  if (!rows.length) return html`<p class="empty">No customers found.</p>`;
  return html`<table>
<thead><tr><th scope="col">Grade</th><th scope="col">Customer</th><th scope="col">Repos</th><th scope="col">Last scan</th><th scope="col">Status</th></tr></thead>
<tbody>${rows.map(
    (r) => html`<tr>
  <td>${r.grade ? gradePill(r.grade) : html`<span class="pill">-</span>`}</td>
  <td class="cell"><a class="rowlink" href="/admin/customers/${r.id}"><b>${r.name}</b></a><span>${r.owner_email}, ${planLabel(r.plan, r.sub_status)}</span></td>
  <td class="num">${r.repos}</td>
  <td>${r.last_scan ? ago(r.last_scan) : html`<span class="muted">never</span>`}</td>
  <td>${r.disabled ? html`<span class="tag bad">Paused</span>` : r.badges ? html`<span class="tag good">${r.badges} ${plural(r.badges, "badge", "badges")}</span>` : r.last_scan ? html`<span class="tag">Active</span>` : html`<span class="tag warn">No scan yet</span>`}</td>
</tr>`,
  )}</tbody></table>`;
}

export function customersView(c: Ctx, rows: CustomerRow[], q: string): H {
  return shell(
    c,
    "Customers",
    "/admin/customers",
    html`<div class="top"><div><h1>Customers</h1><p>${rows.length} shown${q ? ` for "${q}"` : ""}</p></div>
<div class="btns"><a class="btn" href="/admin/customers.csv">Export CSV</a></div></div>
<section class="panel sec">
  <form method="get" class="inline-form search-form" role="search"><label for="q" class="sr-only">Search customers</label><input id="q" name="q" value="${q}" placeholder="Name or email"><button class="btn" type="submit">Search</button>${q ? html`<a class="btn" href="/admin/customers">Clear</a>` : ""}</form>
  ${customerTable(rows)}
</section>`,
  );
}

export interface CustomerDetail {
  ws: { id: string; slug: string; name: string; disabled: number; created_at: number; plan: string; sub_status: string; next_billed_at: number | null; cancel_at: number | null };
  members: { email: string; name: string; role: string; last_login_at: number | null }[];
  repos: { id: string; name: string; public_badge: number; grade: string | null; last_scan: number | null; critical: number | null; high: number | null; check_code: string | null }[];
  events: { at: number; action: string; target: string; detail: string }[];
  servers: { target: string; profile: string; grade: string | null; error: string | null; last_checked_at: number | null }[];
}

export function customerView(c: Ctx, d: CustomerDetail): H {
  return shell(
    c,
    d.ws.name,
    "/admin/customers",
    html`<div class="top"><div><p class="crumb"><a href="/admin/customers">Customers</a></p><h1>${d.ws.name}</h1><p>Since ${fmtDate(d.ws.created_at)}${d.ws.disabled ? ", paused" : ""}. ${planLabel(d.ws.plan, d.ws.sub_status)}${d.ws.cancel_at ? `, ends ${fmtDate(d.ws.cancel_at)}` : d.ws.next_billed_at && d.ws.plan === "team" ? `, next bill ${fmtDate(d.ws.next_billed_at)}` : ""}</p></div>
<div class="btns">
  <form method="post" action="/admin/customers/${d.ws.id}/pause" data-confirm="${d.ws.disabled ? "Turn this workspace back on?" : "Pause this workspace? Uploads are refused and badges stop showing."}" data-ok="${d.ws.disabled ? "Turn back on" : "Pause workspace"}"><input type="hidden" name="paused" value="${d.ws.disabled ? "0" : "1"}"><button class="btn ${d.ws.disabled ? "pri" : "danger"}" type="submit">${d.ws.disabled ? "Turn back on" : "Pause"}</button></form>
</div></div>
<div class="cols">
<section class="panel sec"><div class="head"><h2>Repositories</h2></div>
${d.repos.length
  ? html`<table><thead><tr><th scope="col">Grade</th><th scope="col">Repository</th><th scope="col">${levelLabel.high}</th><th scope="col">${levelLabel.critical}</th><th scope="col">Last scan</th></tr></thead><tbody>
  ${d.repos.map(
    (r) => html`<tr><td>${r.grade ? gradePill(r.grade) : "-"}</td><td class="cell"><b>${r.name}</b><span>${r.public_badge ? html`Badge on, <a href="/v/${d.ws.slug}/${r.name}">public verify page</a>` : "Badge off"}${r.check_code ? html`, <a href="/verify?code=${r.check_code}">check code ${r.check_code}</a>` : ""}</span></td><td class="num">${r.high ?? 0}</td><td class="num">${r.critical ?? 0}</td><td>${r.last_scan ? ago(r.last_scan) : "never"}</td></tr>`,
  )}
  </tbody></table>`
  : html`<p class="empty">No scans uploaded yet.</p>`}
</section>
<div class="side">
${d.servers.length
  ? html`<section class="panel sec"><div class="head"><h2>Watched servers</h2></div>
<table class="compact"><tbody>${d.servers.map((v) => html`<tr><td>${v.grade ? gradePill(v.grade) : html`<span class="pill">-</span>`}</td><td><b>${serverName(v.target)}</b><br><span class="muted small">${profileShort[v.profile] ?? v.profile}, ${v.last_checked_at ? `checked ${ago(v.last_checked_at)}` : "not checked yet"}${v.error ? `, ${v.error.slice(0, 80)}` : ""}</span></td></tr>`)}</tbody></table></section>`
  : ""}
<section class="panel sec"><div class="head"><h2>People</h2></div>
<table class="compact"><tbody>${d.members.map((m) => html`<tr><td>${m.name && m.name !== m.email ? html`<b>${m.name}</b><br><span class="muted small">${m.email}</span>` : html`<b>${m.email}</b>`}</td><td>${m.role}<br><span class="muted small">${m.last_login_at ? `seen ${ago(m.last_login_at)}` : "never signed in"}</span></td></tr>`)}</tbody></table></section>
<section class="panel sec"><div class="head"><h2>History</h2></div>
${d.events.length ? html`<ul class="events">${d.events.map((e) => html`<li><span class="muted small">${ago(e.at)}</span> ${eventText(e.action, e.detail)}</li>`)}</ul>` : html`<p class="empty">Nothing yet.</p>`}</section>
</div></div>`,
  );
}

export function activityView(c: Ctx, mails: { to_addr: string; subject: string; status: string; created_at: number }[], events: { at: number; email: string | null; action: string; target: string; detail: string }[]): H {
  return shell(
    c,
    "Activity",
    "/admin/activity",
    html`<div class="top"><div><h1>Activity</h1><p>Mails the site sent and what people did</p></div></div>
<div class="cols even">
<section class="panel sec"><div class="head"><h2>Mails</h2></div>
<table><thead><tr><th scope="col">To</th><th scope="col">Subject</th><th scope="col">Status</th><th scope="col">When</th></tr></thead><tbody>
${mails.map((m) => html`<tr><td>${m.to_addr}</td><td>${m.subject}</td><td><span class="tag ${m.status.startsWith("failed") ? "bad" : "good"}">${m.status}</span></td><td>${ago(m.created_at)}</td></tr>`)}
</tbody></table></section>
<section class="panel sec"><div class="head"><h2>Events</h2></div>
<ul class="events">${events.map((e) => html`<li><span class="muted small">${ago(e.at)}</span> ${e.email ?? "system"}: ${eventText(e.action, e.detail)}</li>`)}</ul></section>
</div>`,
  );
}

export function optoutsView(c: Ctx, rows: { value: string; note: string; created_at: number }[], error = "", value = "", note = ""): H {
  return shell(
    c,
    "Opt-outs",
    "/admin/optouts",
    html`<div class="top"><div><h1>Opt-outs</h1><p>Servers whose owners asked not to be checked. The free check and Team monitoring refuse them.</p></div></div>
<section class="panel sec"><div class="head"><h2>Add</h2></div>
<form method="post" action="/admin/optouts" class="inline-form">
  <label for="ov" class="sr-only">Host name or address</label><input id="ov" name="value" required maxlength="260" placeholder="example.com, 203.0.113.7 or 203.0.113.0/24" value="${value}"${error ? html` aria-invalid="true" aria-describedby="ov-err"` : ""}>
  <label for="on" class="sr-only">Note</label><input id="on" name="note" maxlength="200" placeholder="Who asked, and when" value="${note}">
  <button class="btn pri" type="submit">Add</button>
</form>
${error ? html`<p class="error" id="ov-err" role="alert">${error}</p>` : ""}
<p class="muted small">A name covers its subdomains. An address or range is refused after DNS, so every name that points there is covered. Saved results of a listed name are deleted.</p></section>
<section class="panel sec"><div class="head"><h2>On the list</h2></div>
${rows.length
      ? html`<table><thead><tr><th scope="col">Server</th><th scope="col">Note</th><th scope="col">Added</th><th scope="col"><span class="sr-only">Remove</span></th></tr></thead><tbody>
${rows.map((r) => html`<tr><td><b>${r.value}</b></td><td>${r.note}</td><td>${ago(r.created_at)}</td><td><form method="post" action="/admin/optouts/remove" data-confirm="Take ${r.value} off the list? It can be checked again." data-ok="Remove"><input type="hidden" name="value" value="${r.value}"><button class="btn mini" type="submit">Remove</button></form></td></tr>`)}
</tbody></table>`
      : html`<p class="empty">Nobody asked yet.</p>`}
</section>`,
  );
}

const pageNames: Record<string, string> = {
  "/": "Home",
  "/check": "Server check",
  "/check/result": "Server check results",
  "/pricing": "Pricing",
  "/contact": "Contact",
  "/privacy": "Privacy",
  "/terms": "Terms",
  "/refunds": "Refunds",
  "/open-source": "Open source",
  "/top-sites": "Top sites",
  "/open-source/*": "Open source project",
  "/verify": "Check a code",
  "/login": "Sign in",
  "/v/repo": "Public repository pages",
  "/api": "API and badges",
  "/faq": "Questions",
  "/deadlines": "Deadlines by country",
  "/tools/handshake-size": "Handshake size calculator",
};

function countTable(rows: { key: string; n: number }[], head: string, name: (k: string) => string, empty: string, countHead = "Last 7 days"): H {
  if (!rows.length) return html`<p class="empty">${empty}</p>`;
  return html`<table class="compact"><thead><tr><th scope="col">${head}</th><th scope="col" class="num">${countHead}</th></tr></thead><tbody>${rows.map((r) => html`<tr><td>${name(r.key)}</td><td class="num">${r.n}</td></tr>`)}</tbody></table>`;
}

export function visitorsView(c: Ctx, s: StatsSummary): H {
  const t = s.totals;
  const kpi = (label: string, x: { today: number; week: number; month: number }, note: string) =>
    html`<section class="panel kpi"><span>${label}</span><b class="num">${x.today}</b><small class="muted">today, ${x.week} in 7 days, ${x.month} in 30 days${note ? `, ${note}` : ""}</small></section>`;
  return shell(
    c,
    "Visitors",
    "/admin/visitors",
    html`<div class="top"><div><h1>Visitors</h1><p>Counted on the server, no cookies. Bots and your own visits are left out.</p></div></div>
<div class="kpis">
  ${kpi("Visitors", t.visitors, "")}
  ${kpi("Page views", t.views, "")}
  ${kpi("Server checks", t.check, "check page and API")}
  ${kpi("Reports opened", t.report, "readiness report in the dashboard")}
</div>
<div class="kpis">
  ${kpi("Codes and public pages looked at", t.verify, "")}
  ${kpi("Statements downloaded", t.statement, "")}
  ${kpi("Badges shown", t.badge, "on other sites")}
  ${kpi("API calls", t.api, "every /api/v1 address")}
</div>
<section class="panel sec"><div class="head"><h2>Visitors per day</h2><div class="legend"><span><i></i>Weekdays</span><span><i class="wk"></i>Weekend</span></div></div>${chart(s.visitorDays, "visitor", "visitors")}</section>
<div class="cols even">
  <section class="panel sec"><div class="head"><h2>Pages</h2></div>${countTable(s.pages, "Page", (k) => pageNames[k] ?? k, "No page views yet.")}</section>
  <section class="panel sec"><div class="head"><h2>Came from</h2></div>${countTable(s.refs, "Site", (k) => k, "No visits from other sites yet.")}</section>
</div>
<div class="cols even">
  <section class="panel sec"><div class="head"><h2>Servers checked most</h2><a href="/admin/scans">All checks</a></div>${countTable(s.servers, "Server", serverName, "No server checks in the last 7 days.", "Checks, 7 days")}</section>
  <section class="panel sec"><div class="head"><h2>API calls by address</h2><a href="/api">API page</a></div>${countTable(s.api, "Address", (k) => k, "No API calls counted by address yet.")}</section>
</div>`,
  );
}


const repoLink = (r: RepoScanRow) => (r.source_url.startsWith("https://github.com/") ? html`<a href="${r.source_url}" rel="noopener noreferrer" target="_blank">${r.repo}</a>` : html`${r.repo}`);

export function scansView(c: Ctx, scans: RepoScanRow[], checks: CheckRow[], failedOnly = false): H {
  return shell(
    c,
    "Scans",
    "/admin/scans",
    html`<div class="top"><div><h1>Scans</h1><p>Repositories customers scanned and websites people checked, newest first</p></div></div>
${checksSection(checks, failedOnly)}
<section class="panel sec"><div class="head"><h2>Repositories (${scans.length})</h2></div>
${scans.length
      ? html`<table><thead><tr><th scope="col">When</th><th scope="col">Grade</th><th scope="col">Repository</th><th scope="col">Customer</th><th scope="col">How</th><th scope="col">Commit</th></tr></thead><tbody>
${scans.map(
  (r) => html`<tr><td title="${new Date(r.created_at).toISOString()}">${ago(r.created_at)}</td><td>${gradePill(r.grade)}</td><td><b>${repoLink(r)}</b>${r.branch ? html`<span class="muted small"> ${r.branch}</span>` : ""}</td>
<td class="cell"><a class="rowlink" href="/admin/customers/${r.workspace_id}">${r.workspace}</a><span>${r.owner_email ?? ""}</span></td>
<td><span class="tag ${r.assurance === "verified" ? "good" : ""}">${r.assurance}</span><span class="muted small"> ${r.tool_version}</span></td><td><code>${r.commit_sha.slice(0, 8)}</code></td></tr>`,
)}
</tbody></table>`
      : html`<p class="empty">No scans yet.</p>`}
</section>`,
  );
}

const profileShort = profileShortNames as Record<string, string>;
/** host without the scheme, and without the port when it is the usual one */
function serverName(target: string): string {
  const m = /^([a-z]+):\/\/(.+?)(?::(\d+))?$/.exec(target);
  if (!m) return target;
  return m[3] && m[3] !== schemePorts[m[1]!] ? `${m[2]}:${m[3]}` : m[2]!;
}

function checksSection(checks: CheckRow[], failedOnly: boolean): H {
  const groups = groupChecks(checks);
  const servers = new Set(checks.map((r) => r.target)).size;
  const visitors = new Set(checks.map((r) => r.visitor)).size;
  const failed = checks.filter((r) => !r.grade).length;
  return html`<section class="panel sec"><div class="head"><h2>Website checks</h2>
  <nav class="chips" aria-label="Which checks"><a class="chip" href="/admin/scans"${failedOnly ? "" : html` aria-current="page"`}>All</a><a class="chip" href="/admin/scans?show=failed"${failedOnly ? html` aria-current="page"` : ""}>Without an answer</a></nav></div>
${checks.length
    ? html`<dl class="figs c4 admin-figs"><div><dt>${failedOnly ? "checks without an answer" : "checks"}</dt><dd>${checks.length}</dd></div><div><dt>servers</dt><dd>${servers}</dd></div><div><dt>visitors</dt><dd>${visitors}</dd></div><div><dt>without an answer</dt><dd class="${failed ? "warn" : ""}">${failed}</dd></div></dl>
<table><thead><tr><th scope="col">When</th><th scope="col">Server</th><th scope="col">Grades</th><th scope="col">Visitor</th></tr></thead><tbody>
${groups.map(
  (g) => html`<tr><td title="${new Date(g.created_at).toISOString()}">${ago(g.created_at)}</td>
<td><a href="/check/${g.id}"><b>${serverName(g.target)}</b></a>${g.target.startsWith("tls://") ? "" : html` <span class="tag">${g.target.split("://")[0]}</span>`}${g.error ? html`<span class="muted small check-err">${g.error.slice(0, 140)}</span>` : ""}</td>
<td><span class="pgr">${g.grades.map((x) => html`<a href="/check/${x.id}?profile=${x.profile}" title="${profileShort[x.profile] ?? x.profile}">${x.grade ? gradePill(x.grade) : html`<span class="tag bad">none</span>`}<span>${profileShort[x.profile] ?? x.profile}</span></a>`)}</span></td>
<td><code>${g.visitor}</code></td></tr>`,
)}
</tbody></table><p class="muted small">The last 30 days, up to 500 checks. One visitor checking the same server again within 15 minutes, often with another profile, is one row. Visitor is the start of a one-way hash of the address: the same code means the same visitor, the address itself is not kept.</p>`
    : html`<p class="empty">${failedOnly ? "Every check got an answer." : "No checks yet."}</p>`}
</section>`;
}

export function subscribersView(c: Ctx, rows: SubscriberRow[]): H {
  const confirmed = rows.filter((r) => r.confirmed_at);
  const people = new Set(confirmed.map((r) => r.email)).size;
  const weekly = new Set(confirmed.filter((r) => r.weekly).map((r) => r.email)).size;
  return shell(
    c,
    "Subscribers",
    "/admin/subscribers",
    html`<div class="top"><div><h1>Subscribers</h1><p>People who follow open-source projects on the tracker</p></div><a class="btn" href="/admin/subscribers.csv">Download CSV</a></div>
<div class="kpis">
  <section class="panel kpi"><span>Confirmed people</span><b class="num">${people}</b><small class="muted">${confirmed.length} ${plural(confirmed.length, "project", "projects")} followed</small></section>
  <section class="panel kpi"><span>Weekly summary</span><b class="num">${weekly}</b><small class="muted">the others get grade changes only</small></section>
  <section class="panel kpi"><span>Not confirmed</span><b class="num">${rows.length - confirmed.length}</b><small class="muted">never clicked the mail link</small></section>
</div>
<section class="panel sec"><div class="head"><h2>Follows</h2></div>
${rows.length
      ? html`<table><thead><tr><th scope="col">Email</th><th scope="col">Project</th><th scope="col">Mails</th><th scope="col">Status</th><th scope="col">Since</th></tr></thead><tbody>
${rows.map(
  (r) => html`<tr><td>${r.email}</td><td><a href="/open-source/${r.project}">${r.project}</a></td>
<td>${r.weekly ? "Weekly summary and grade changes" : "Grade changes only"}<span class="muted small">${r.alerts ? html` (${r.alerts} sent)` : ""}${r.weekly_sent_at ? html`, last weekly ${ago(r.weekly_sent_at)}` : ""}</span></td>
<td>${r.confirmed_at ? html`<span class="tag good">confirmed</span>` : html`<span class="tag warn">waiting for click</span>`}</td><td>${fmtDate(r.created_at)}</td></tr>`,
)}
</tbody></table>`
      : html`<p class="empty">Nobody follows a project yet.</p>`}
</section>`,
  );
}
