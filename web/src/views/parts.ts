import { html } from "hono/html";
import type { H } from "./layout";

/** shared building blocks of the public pages, so every page looks the same */

export interface IntroLink {
  href: string;
  label: string;
}

/** the top of a page: context line with links, big title, one paragraph under it */
export function pageIntro(o: { ctx: string; links?: IntroLink[]; title: H | string; lead?: H | string; live?: boolean }): H {
  return html`<p class="eyebrow-line">${o.live ? html`<span class="live-dot"></span>` : ""}<span class="ctx">${o.ctx}</span>${(o.links ?? []).map((l) => html`<a href="${l.href}">${l.label}</a>`)}</p>
<h1 class="dash-h1">${o.title}</h1>
${o.lead ? html`<p class="dash-sub">${o.lead}</p>` : ""}`;
}

export interface Fig {
  label: string;
  value: string | number;
  note?: string;
  tone?: "bad" | "warn" | "good";
}

/** a grid of figures with a small label above each */
export function figs(list: Fig[], cols: 2 | 3 | 4 = 2): H {
  return html`<dl class="figs c${cols}">${list.map((f) => html`<div><dt>${f.label}</dt><dd class="${f.tone ?? ""}">${f.value}${f.note ? html`<small>${f.note}</small>` : ""}</dd></div>`)}</dl>`;
}

/** a number with a thin bar of its share of the total */
export function meter(n: number, total: number, tone: "bad" | "warn" | "good" = "bad"): H {
  const pct = total ? Math.round((n / total) * 100) : 0;
  return html`<span class="meter ${tone}"><span class="meter-n"><b>${n}</b><span class="muted">of ${total}</span></span><span class="meter-bar"><i style="width:${pct}%"></i></span></span>`;
}

/** panel heading with a note on the right */
export function panelHead(title: H | string, note?: H | string): H {
  return html`<div class="panel-head"><h2>${title}</h2>${note ? html`<span class="muted small">${note}</span>` : ""}</div>`;
}

/** the blue box that ends a page with what to do next */
export function ctaPanel(title: string, text: string, buttons: { href: string; label: string }[]): H {
  return html`<aside class="cta-panel"><h2>${title}</h2><p>${text}</p><div class="btns">${buttons.map((b, i) => html`<a class="btn ${i ? "ghost" : "light"}" href="${b.href}">${b.label}</a>`)}</div></aside>`;
}
