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
  value: H | string | number;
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

export interface Tab {
  id: string;
  label: string;
  count?: number;
  body: H;
}

/** switch between views of the same data; without script every view shows one under the other */
export function tabs(label: string, list: Tab[]): H {
  return html`<div class="tabset" data-tabs>
  <div class="tab-list" role="tablist" aria-label="${label}">${list.map((t, i) => html`<button type="button" role="tab" id="tab-${t.id}" aria-controls="tp-${t.id}" aria-selected="${i === 0 ? "true" : "false"}" tabindex="${i === 0 ? "0" : "-1"}">${t.label}${t.count !== undefined ? html`<span class="tab-n">${t.count}</span>` : ""}</button>`)}</div>
  ${list.map((t) => html`<div class="tab-panel" role="tabpanel" id="tp-${t.id}" aria-labelledby="tab-${t.id}">${t.body}</div>`)}
</div>`;
}

/** a small line of values from 0 to 100, with the change in points and a word for it */
export function trend(values: number[], what: string): H {
  if (values.length < 2) return html`<span class="trend none">after two weekly runs</span>`;
  const w = 64,
    h = 20;
  const lo = Math.max(0, Math.min(...values) - 4),
    hi = Math.min(100, Math.max(...values) + 4);
  const y = (v: number) => (h - 3 - ((v - lo) / Math.max(1, hi - lo)) * (h - 6)).toFixed(1);
  const pts = values.map((v, i) => `${Math.round((i / (values.length - 1)) * w)},${y(v)}`).join(" ");
  const d = values[values.length - 1]! - values[0]!;
  const tone = d > 0.5 ? "up" : d < -0.5 ? "down" : "flat";
  const word = tone === "up" ? "better" : tone === "down" ? "worse" : "no change";
  return html`<span class="trend ${tone}"><svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" aria-label="${what}: ${values.map((v) => `${Math.round(v)}%`).join(", ")}"><polyline fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" points="${pts}"/><circle cx="${w}" cy="${y(values[values.length - 1]!)}" r="2.4" fill="currentColor"/></svg><span><b>${d > 0 ? "+" : ""}${d.toFixed(1)} pts</b><small>${word}, ${values.length} weeks</small></span></span>`;
}

export interface Def {
  term: string;
  text: H | string;
}

/** "how it is measured" block: terms on the left, a call to action on the right */
export function methodBlock(o: { title: string; id?: string; intro?: H | string; defs: Def[]; cta?: { title: string; text: string; buttons: { href: string; label: string }[] } }): H {
  return html`<section class="os-method${o.cta ? "" : " solo"}"${o.id ? html` id="${o.id}"` : ""}>
  <div>
    <h2>${o.title}</h2>${o.intro ? html`<div class="method-intro">${o.intro}</div>` : ""}
    <dl class="defs">${o.defs.map((d) => html`<dt>${d.term}</dt><dd>${d.text}</dd>`)}</dl>
  </div>
  ${o.cta ? ctaPanel(o.cta.title, o.cta.text, o.cta.buttons) : ""}
</section>`;
}

/** a progress bar with a label */
export function progress(n: number, total: number, label: H | string, active = false): H {
  const pct = total ? Math.min(100, Math.round((n / total) * 100)) : 0;
  return html`<div class="progress${active ? " active" : ""}"><div class="progress-bar" role="progressbar" aria-valuemin="0" aria-valuemax="${total}" aria-valuenow="${n}"><i style="width:${pct}%"></i></div><p>${label}</p></div>`;
}

export interface Endpoint { method?: string; path: string; text: H | string }

/** API addresses: method chip, path in mono, what it gives */
export function endpoints(base: string, list: Endpoint[]): H {
  return html`<div class="eps"><p class="eps-base">Base <code>${base}</code></p><ul>${list.map((e) => html`<li><span class="ep-m">${e.method ?? "SVG"}</span><code>${e.path}</code><span class="ep-t">${e.text}</span></li>`)}</ul></div>`;
}
