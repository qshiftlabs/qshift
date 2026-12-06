import { html } from "hono/html";
import { maxMembers, maxServers, teamPrice, type Subscription } from "../lib/billing";
import { toView } from "../lib/check";
import { plural, profileNames, waits, type Profile } from "../lib/grade";
import { certUntil, hostOf as host, type ServerRow } from "../lib/monitor";
import { shell, type Ctx } from "./app";
import { errorText } from "./check";
import { ago, fmtDate, gradePill, gradeSpark, levelLabel, type H } from "./layout";

export interface MemberRow {
  id: string;
  email: string;
  name: string;
  role: string;
}

export interface InviteRow {
  id: string;
  email: string;
  created_at: number;
}

export interface ServerItem extends ServerRow {
  history: { created_at: number; grade: string | null; error: string | null }[];
}

const contact = html`<a href="mailto:hello@qshiftlabs.com">hello@qshiftlabs.com</a>`;

export function teamList(): H {
  return html`<dl class="feat">
  <div><dt>Customer pack</dt><dd>Readiness report, migration plan, crypto inventory (CBOM) and draft questionnaire answers in one download</dd></div>
  <div><dt>Servers</dt><dd>A daily check of up to ${maxServers} servers, with a mail to everyone when something gets worse</dd></div>
  <div><dt>People</dt><dd>Up to ${maxMembers} people in the workspace</dd></div>
  <div><dt>Price</dt><dd><b class="feat-price">$${teamPrice}</b> a month for the whole workspace, billed through Paddle</dd></div>
</dl>`;
}

/** the upgrade button with Paddle.js; only the owner pays, and without Paddle settings there is no button at all */
export function upgrade(c: Ctx): H {
  if (!c.checkout) return html`<p class="muted small">To get Team, write to ${contact}.</p>`;
  if (c.ws.role !== "owner") return html`<p class="muted small">Ask the owner of the workspace to upgrade.</p>`;
  const k = c.checkout;
  return html`<button type="button" class="btn pri" data-paddle-checkout data-env="${k.sandbox ? "sandbox" : "live"}" data-token="${k.token}" data-price="${k.priceId}" data-email="${c.user.email}" data-workspace="${c.ws.id}" data-success="${c.appUrl}/app/settings?done=upgraded#plan">Upgrade to Team</button>
<script src="https://cdn.paddle.com/paddle/v2/paddle.js" defer></script><script src="/js/billing.js" defer></script>`;
}

function subLine(sub: Subscription | null): H {
  if (!sub?.sub_status) return html`<p class="muted">Team is on for this workspace.</p>`;
  if (sub.cancel_at) return html`<p class="muted">Cancelled. Team stays on until ${fmtDate(sub.cancel_at)}, then the workspace moves to Free.</p>`;
  if (sub.sub_status === "past_due") return html`<p class="muted">The last payment did not go through. Paddle tries again, and Team stays on meanwhile. Check the card under Manage billing.</p>`;
  if (sub.sub_status === "trialing") return html`<p class="muted">Trial${sub.next_billed_at ? `, first bill on ${fmtDate(sub.next_billed_at)}` : ""}.</p>`;
  return html`<p class="muted">Active${sub.next_billed_at ? `, next bill on ${fmtDate(sub.next_billed_at)}` : ""}.</p>`;
}

export function planSection(c: Ctx, sub: Subscription | null): H {
  if (c.ws.plan === "team") {
    return html`<section class="panel sec" id="plan">
  <div class="head"><h2>Plan</h2><span class="tag good">Team</span></div>
  ${subLine(sub)}
  ${c.ws.role === "owner" && sub?.paddle_customer_id
    ? html`<p><a class="btn" href="/app/billing/portal">Manage billing</a></p><p class="muted small">Invoices, card and cancelling are on Paddle's page.</p>`
    : c.ws.role === "owner"
      ? html`<p class="muted small">Questions about billing: ${contact}.</p>`
      : ""}
</section>`;
  }
  return html`<section class="panel sec" id="plan">
  <div class="head"><h2>Plan</h2><span class="tag">Free</span></div>
  ${sub?.sub_status === "canceled" ? html`<p class="muted">Your Team subscription has ended.</p>` : ""}
  <p class="muted">Team adds:</p>
  ${teamList()}
  ${upgrade(c)}
</section>`;
}

export function workspacesSection(c: Ctx, list: { id: string; name: string; role: string }[]): H {
  if (list.length < 2) return html``;
  return html`<section class="panel sec" id="workspaces">
  <div class="head"><h2>Your workspaces</h2></div>
  <table class="compact"><tbody>${list.map(
    (w) => html`<tr><td><b>${w.name}</b><br><span class="muted small">${w.role}</span></td>
    <td>${w.id === c.ws.id ? html`<span class="muted small">Open now</span>` : html`<form method="post" action="/app/workspace"><input type="hidden" name="id" value="${w.id}"><button class="btn mini" type="submit">Open</button></form>`}</td></tr>`,
  )}</tbody></table>
</section>`;
}

export function peopleSection(c: Ctx, members: MemberRow[], invites: InviteRow[]): H {
  const owner = c.ws.role === "owner";
  const team = c.ws.plan === "team";
  return html`<section class="panel sec" id="people">
  <div class="head"><h2>People</h2>${team ? html`<span class="muted small">${members.length + invites.length} of ${maxMembers}</span>` : ""}</div>
  <table class="compact"><tbody>${members.map(
    (m) => html`<tr><td>${m.name ? html`<b>${m.name}</b><br><span class="muted small">${m.email}</span>` : html`<b>${m.email}</b>`}</td><td>${m.role}</td>
    <td>${owner && m.role !== "owner"
      ? html`<form method="post" action="/app/members/${m.id}/remove" data-confirm="Remove ${m.email} from ${c.ws.name}? They lose access at once." data-ok="Remove"><button class="linkish danger" type="submit">Remove</button></form>`
      : ""}</td></tr>`,
  )}
  ${invites.map(
    (i) => html`<tr><td><b>${i.email}</b><br><span class="muted small">Invited ${ago(i.created_at)}, not joined yet</span></td><td>invite</td>
    <td>${owner ? html`<form method="post" action="/app/invites/${i.id}/cancel"><button class="linkish danger" type="submit">Cancel</button></form>` : ""}</td></tr>`,
  )}</tbody></table>
  ${team && owner
    ? html`<form method="post" action="/app/invites" class="inline-form"><label for="invite" class="sr-only">Email of a colleague</label><input id="invite" name="email" type="email" required placeholder="colleague@company.com" autocomplete="off"><button class="btn pri" type="submit">Invite</button></form>
    <p class="muted small">They get a mail and join when they sign in with that address. Members see everything here; only the owner invites, removes people, deletes repositories and servers, and pays.</p>`
    : team
      ? html`<p class="muted small">Only the owner can invite people.</p>`
      : members.length > 1
        ? html`<p class="muted small">Team has ended for this workspace. Everyone here keeps access, but new people can only be invited with Team.</p>`
        : html`<p class="muted small">Invite colleagues with Team. <a href="#plan">See Plan</a></p>`}
</section>`;
}


function serverRow(c: Ctx, s: ServerItem, now: number): H {
  const profile = (s.profile in profileNames ? s.profile : "cnsa2") as Profile;
  const v = s.result ? toView({ id: s.id, target: s.target, profile, created_at: s.last_checked_at ?? now, error: null, result: s.result }) : null;
  const fix = v ? v.findings.filter((f) => (f.level === "high" || f.level === "critical") && !waits(f)) : [];
  const until = v ? certUntil(v.endpoint) : null;
  const grades = s.history.filter((h) => h.grade).map((h) => h.grade!);
  const status = !s.last_checked_at
    ? "Not checked yet"
    : s.error
      ? `No answer ${ago(s.last_checked_at, now)}${s.fails > 1 ? `, ${s.fails} times in a row` : ""}. ${errorText(s.error)}`
      : `Checked ${ago(s.last_checked_at, now)}`;
  return html`<tr class="srv">
  <td>${s.grade ? gradePill(s.grade) : html`<span class="pill">-</span>`}</td>
  <td class="cell"><b>${host(s.target)}</b><span>${profileNames[profile]}, ${status}${until ? `, certificate until ${fmtDate(until)}` : ""}</span>
    ${v || s.history.length
      ? html`<details><summary>${fix.length ? `${fix.length} ${plural(fix.length, "thing", "things")} to fix` : "Details"}</summary>
      ${v ? html`<p class="small">${v.next}</p>` : ""}
      ${fix.length ? html`<ul>${fix.map((f) => html`<li><b>${levelLabel[f.level]}</b>: ${f.algorithm || f.ruleId}. ${f.fix}</li>`)}</ul>` : ""}
      ${s.history.length ? html`<p class="small muted">Last checks: ${s.history.slice(-7).map((h, i) => `${i ? ", " : ""}${fmtDate(h.created_at)} ${h.grade ?? "no answer"}`).join("")}</p>` : ""}
    </details>`
      : ""}
    <div class="acts">
      ${c.ws.plan === "team" ? html`<form method="post" action="/app/servers/${s.id}/check"><button class="linkish" type="submit">Check now</button></form>` : ""}
      ${c.ws.role === "owner"
        ? html`<form method="post" action="/app/servers/${s.id}/delete" data-confirm="Stop watching ${host(s.target)}? Its check history is deleted too." data-ok="Remove server"><button class="linkish danger" type="submit">Remove</button></form>`
        : ""}
    </div>
  </td>
  <td class="hide-sm">${grades.length > 1 ? gradeSpark(grades) : html`<span class="muted small">${grades.length ? "first check" : "-"}</span>`}</td>
</tr>`;
}

export function serversView(c: Ctx, servers: ServerItem[], form?: { value: string; error: string }, now = Date.now()): H {
  const team = c.ws.plan === "team";
  return shell(
    c,
    "Servers",
    "/app/servers",
    html`<div class="top"><div><h1>Servers</h1><p>${team ? `${servers.length} of ${maxServers} servers, checked once a day` : "Daily server monitoring comes with Team"}</p></div></div>
${team
  ? html`<section class="panel sec">
  <form method="post" action="/app/servers" class="checkform">
    <label for="target">Add a server</label>
    <div class="row-in">
      <input id="target" name="target" type="text" required maxlength="270" autocomplete="off" spellcheck="false" placeholder="example.com" value="${form?.value ?? ""}"${form?.error ? html` aria-invalid="true" aria-describedby="target-err"` : ""}>
      <select name="profile" aria-label="Grading profile"><option value="cnsa2">CNSA 2.0</option><option value="nist">NIST IR 8547</option><option value="eu">EU (ECCG ACM 3.0)</option></select>
      <button class="btn pri" type="submit">Add server</button>
    </div>
    ${form?.error ? html`<p class="error" id="target-err" role="alert">${form.error}</p>` : ""}
    <p class="muted small">A host name, host:8443, ssh://host for SSH, or a mail server such as smtp://mail.example.com or mail.example.com:993. It is checked right away, then once a day. Everyone in the workspace gets one mail a day at most when the grade gets worse, a new weak or quantum-vulnerable finding shows up, the certificate ends within 21 days, or the server does not answer twice in a row.</p>
  </form>
</section>`
  : html`<section class="panel sec">
  <h2>Watch your servers every day</h2>
  <p class="muted">${servers.length ? "Team has ended for this workspace, so these servers are no longer checked. They stay listed with their last results." : "With Team, your servers are checked once a day like the free server check, and everyone in the workspace hears about it when something gets worse."}</p>
  ${teamList()}
  ${upgrade(c)}
</section>`}
${servers.length
  ? html`<section class="panel sec"><table>
  <thead><tr><th scope="col">Grade</th><th scope="col">Server</th><th scope="col" class="hide-sm">Last checks</th></tr></thead>
  <tbody>${servers.map((s) => serverRow(c, s, now))}</tbody></table></section>`
  : team
    ? html`<section class="panel sec"><p class="empty">No servers yet. Add the first one above.</p></section>`
    : ""}`,
  );
}
