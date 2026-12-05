import { html, raw } from "hono/html";
import type { HtmlEscapedString } from "hono/utils/html";
import type { User, Workspace } from "../env";
import { grades, type Grade } from "../lib/grade";

export type H = HtmlEscapedString | Promise<HtmlEscapedString>;

const icons = {
  sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
  moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>',
};

export const themeToggle = () => html`<div class="toggle" role="group" aria-label="Color theme">
  <button type="button" data-set-theme="light" aria-label="Light">${raw(icons.sun)}<span class="tl">Light</span></button>
  <button type="button" data-set-theme="dark" aria-label="Dark">${raw(icons.moon)}<span class="tl">Dark</span></button>
</div>`;

/** link previews need absolute addresses; the test server points to the live images too */
export const siteUrl = "https://qshiftlabs.com";
const defaultDescription = "Find quantum-vulnerable and weak cryptography in your code and servers, see what to replace it with, and get one grade against CNSA 2.0. Free server check and open-source scanner.";

export interface PageMeta {
  description?: string;
  /** path of the page itself, for og:url and the canonical link */
  path?: string;
  /** grade shown on the preview image */
  grade?: string;
  /** own preview image, absolute, instead of the grade image */
  image?: string;
  imageAlt?: string;
  noindex?: boolean;
}

/** preview image of a grade, or of the site */
export const ogImage = (grade?: string) => `${siteUrl}/og/${grade && /^(A\+|[A-DF])$/.test(grade) ? `grade-${grade.replace("+", "p")}` : "qshiftlabs"}.png`;

function metaTags(title: string, m: PageMeta): H {
  const description = m.description ?? defaultDescription;
  const image = m.image ?? ogImage(m.grade);
  return html`<meta name="description" content="${description}">
${m.noindex ? html`<meta name="robots" content="noindex">` : ""}${m.path ? html`<link rel="canonical" href="${siteUrl}${m.path}">` : ""}
<meta property="og:site_name" content="QShift Labs">
<meta property="og:type" content="website">
<meta property="og:title" content="${title.replace(/ - QShift Labs$/, "")}">
<meta property="og:description" content="${description}">
${m.path ? html`<meta property="og:url" content="${siteUrl}${m.path}">` : ""}
<meta property="og:image" content="${image}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${m.imageAlt ?? (m.grade ? `Post-quantum readiness grade ${m.grade}` : "QShift Labs: post-quantum readiness for your code and servers")}">
<meta name="twitter:card" content="summary_large_image">
<meta name="theme-color" content="#0E1A2B">`;
}

export function page(title: string, body: H, opts: { bodyClass?: string; meta?: PageMeta } = {}): H {
  return html`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title>
${metaTags(title, opts.meta ?? {})}
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/css/theme.css">
<script src="/js/theme.js"></script>
<script src="/js/app.js" defer></script>
</head>
<body class="${opts.bodyClass ?? ""}">
${body}
</body>
</html>`;
}

export const brand = (label = "QShift Labs") => html`<a class="brand" href="/"><img class="logo" src="/favicon.svg" alt="" width="28" height="28">${label}</a>`;

export interface NavItem {
  href: string;
  label: string;
  badge?: number;
}

export function appShell(opts: { title: string; nav: NavItem[]; active: string; user: User; workspace?: Workspace | null; brandLabel?: string; body: H; flash?: string }): H {
  const initials = (opts.user.name || opts.user.email.split("@")[0]!)
    .split(/[\s._-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((s) => s[0]!.toUpperCase())
    .join("");
  return page(
    `${opts.title} - QShift Labs`,
    html`<div class="app">
  <aside class="rail">
    ${brand(opts.brandLabel)}
    <nav aria-label="Main">
      ${opts.nav.map(
        (n) => html`<a href="${n.href}" class="${n.href === opts.active ? "on" : ""}" ${n.href === opts.active ? raw('aria-current="page"') : ""}>${n.label}${n.badge ? html`<span class="badge">${n.badge}</span>` : ""}</a>`,
      )}
    </nav>
    <div class="foot">
      ${opts.user.is_admin ? html`<a class="switch" href="${opts.brandLabel ? "/app" : "/admin"}">${opts.brandLabel ? "Open my dashboard" : "Open admin"}</a>` : ""}
      ${themeToggle()}
      <div class="who"><span class="av">${initials}</span><span class="who-text"><b>${opts.workspace?.name ?? opts.user.name}</b><span>${opts.user.email}</span></span></div>
      ${opts.workspace && opts.workspace.count > 1 && !opts.brandLabel ? html`<a class="switch" href="/app/settings#workspaces">Switch workspace</a>` : ""}
      <form method="post" action="/logout"><button class="linkish" type="submit">Sign out</button></form>
    </div>
  </aside>
  <main class="main" id="main">
    ${opts.flash ? html`<div class="flash" role="status">${opts.flash}</div>` : ""}
    ${opts.body}
  </main>
</div>`,
    { meta: { noindex: true } },
  );
}

/** one name per level, used on every page */
export const levelLabel: Record<string, string> = { critical: "Quantum-vulnerable", high: "Weak today", medium: "Below profile", info: "Note", ok: "Ready", waiting: "Waiting on others" };

/** the order findings are listed in: weak today first, since it caps the grade at D or F */
export const levelOrder = ["high", "critical", "medium", "info", "ok", "waiting"];

export const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** a finding's heading: the algorithm, or for a note the rule's own sentence, starting with a capital */
export function findingTitle(f: { level: string; algorithm: string; rule_id: string; key_size?: number; description?: string }): string {
  if (f.level === "info" && f.description) return capital(f.description.replace(/\.$/, ""));
  const t = f.algorithm || f.rule_id;
  return capital(f.key_size && !t.includes(String(f.key_size)) ? `${t} ${f.key_size}` : t);
}

/** keeps "to reach C." on one line at the end of a sentence */
export function keepEnd(s: string): H {
  const m = /^(.*\s)(to reach [A-F]\+?\.)$/.exec(s);
  return m ? html`${m[1]}<span class="nobr">${m[2]}</span>` : html`${s}`;
}

export const gradePill = (g: string) => html`<span class="pill g${g.replace("+", "p")}" title="Grade ${g}">${g}</span>`;

export function ago(ms: number, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 60) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h ago`;
  const d = Math.round(h / 24);
  if (d === 1) return "yesterday";
  if (d < 60) return `${d} days ago`;
  return new Date(ms).toISOString().slice(0, 10);
}

export function fmtDate(ms: number): string {
  return new Date(ms).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

/** small line chart of grades, A+ at the top */
export function gradeSpark(list: string[]): H {
  if (list.length < 2) return html`<span class="muted small">first scan</span>`;
  const w = 90,
    hgt = 24;
  const y = (g: string) => 3 + (grades.indexOf(g as Grade) / (grades.length - 1)) * (hgt - 6);
  const pts = list.map((g, i) => `${Math.round((i / (list.length - 1)) * w)},${y(g).toFixed(1)}`).join(" ");
  return html`<svg class="spark" width="${w}" height="${hgt}" role="img" aria-label="Grades of the last scans: ${list.join(", ")}"><polyline fill="none" stroke="currentColor" stroke-width="2" points="${pts}"/></svg>`;
}
