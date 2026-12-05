// Draws the link preview image of every tracked project from the site's open-source.json.
// Usage: node render-cards.mjs <site> <out dir>   (needs @resvg/resvg-js)
import fs from "node:fs";
import path from "node:path";
import { Resvg } from "@resvg/resvg-js";

const [site = "https://qshiftlabs.com", out = "cards"] = process.argv.slice(2);
const here = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));
const fonts = ["sora-400.ttf", "sora-700.ttf"].map((f) => path.join(here, "fonts", f));
const logo = fs.readFileSync(path.join(here, "..", "web", "public", "favicon.svg"), "utf8").replace("<svg ", '<svg x="80" y="64" width="52" height="52" ');

const colors = { "A+": ["#0F3B33", "#5EE0A8"], A: ["#0F3B33", "#5EE0A8"], B: ["#16392F", "#7FD9A3"], C: ["#3D2F10", "#FFC861"], D: ["#43260F", "#FFA15C"], F: ["#45182A", "#FF7A85"] };
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const day = (iso) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

/** font size that keeps a bold line inside the given width (Sora bold is about 0.62 em per character) */
const fit = (text, width, max, min) => Math.max(min, Math.min(max, Math.floor(width / (text.length * 0.62))));

export function cardSvg(p) {
  const none = !p.grade;
  const [bg, fg] = none ? ["#1B2A40", "#AFC0D8"] : colors[p.grade] ?? colors.C;
  const mark = none ? "?" : p.grade;
  const nameSize = fit(p.name, 760, 68, 38);
  const stats = none
    ? []
    : [
        [p.weakToday, "weak today"],
        [p.quantumVulnerable, "quantum-vulnerable"],
        [p.belowProfile, "below the profile"],
      ];
  const statSvg = stats
    .map(
      ([n, label], i) =>
        `<text x="${80 + i * 270}" y="430" font-size="64" font-weight="700" fill="#E3EAF5">${n}</text><text x="${80 + i * 270}" y="468" font-size="24" fill="#AFC0D8">${label}</text>`,
    )
    .join("");
  const lead = none
    ? `<text x="80" y="420" font-size="30" fill="#AFC0D8">No cryptography found, so no grade</text>`
    : "";
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" font-family="Sora">
<defs><radialGradient id="a" cx="1" cy="0" r="0.9"><stop offset="0" stop-color="#7F97FF" stop-opacity="0.16"/><stop offset="1" stop-color="#7F97FF" stop-opacity="0"/></radialGradient>
<radialGradient id="b" cx="0" cy="1" r="0.7"><stop offset="0" stop-color="#3FD0C9" stop-opacity="0.10"/><stop offset="1" stop-color="#3FD0C9" stop-opacity="0"/></radialGradient></defs>
<rect width="1200" height="630" fill="#0E1A2B"/><rect width="1200" height="630" fill="url(#a)"/><rect width="1200" height="630" fill="url(#b)"/>
${logo}<text x="150" y="101" font-size="28" font-weight="700" fill="#E3EAF5">QShift Labs</text><text x="1120" y="101" font-size="24" fill="#8296B3" text-anchor="end">Post-quantum readiness</text>
<text x="80" y="250" font-size="${nameSize}" font-weight="700" fill="#E3EAF5">${esc(p.name)}</text>
<text x="80" y="300" font-size="28" fill="#8296B3">github.com/${esc(p.repo)}</text>
${statSvg}${lead}
<rect x="870" y="170" width="250" height="250" rx="44" fill="${bg}" stroke="${fg}" stroke-opacity="0.35" stroke-width="4"/>
<text x="995" y="${none ? 345 : 340}" font-size="${mark.length > 1 ? 120 : 150}" font-weight="700" fill="${fg}" text-anchor="middle">${esc(mark)}</text>
<text x="80" y="566" font-size="24" font-weight="700" fill="#E3EAF5">qshiftlabs.com/open-source</text>
<text x="1120" y="566" font-size="24" fill="#8296B3" text-anchor="end">Graded against CNSA 2.0, ${day(p.scannedAt)}</text>
</svg>`;
}

const gradeOrder = ["A+", "A", "B", "C", "D", "F"];

/** preview of a group of projects: how many sit at each grade, as numbers and one stacked bar */
export function groupCardSvg(g) {
  const graded = g.projects.filter((p) => p.grade);
  const count = (gr) => graded.filter((p) => p.grade === gr).length;
  const ready = count("A+") + count("A");
  const titleSize = fit(g.title, 1040, 64, 40);
  const stats = [
    [graded.length, "projects graded"],
    [count("D") + count("F"), "weak today (D or F)"],
    [count("C"), "quantum-vulnerable (C)"],
    [ready, "post-quantum ready"],
  ];
  let x = 80;
  const bar = gradeOrder
    .filter((gr) => count(gr))
    .map((gr) => {
      const w = Math.round((1040 * count(gr)) / Math.max(graded.length, 1));
      const [, fg] = colors[gr];
      const seg = `<rect x="${x}" y="470" width="${w}" height="18" fill="${fg}"/>${w > 60 ? `<text x="${x + 8}" y="520" font-size="22" font-weight="700" fill="${fg}">${count(gr)} at ${gr}</text>` : ""}`;
      x += w;
      return seg;
    })
    .join("");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" font-family="Sora">
<defs><radialGradient id="a" cx="1" cy="0" r="0.9"><stop offset="0" stop-color="#7F97FF" stop-opacity="0.16"/><stop offset="1" stop-color="#7F97FF" stop-opacity="0"/></radialGradient>
<clipPath id="c"><rect x="80" y="470" width="1040" height="18" rx="9"/></clipPath></defs>
<rect width="1200" height="630" fill="#0E1A2B"/><rect width="1200" height="630" fill="url(#a)"/>
${logo}<text x="150" y="101" font-size="28" font-weight="700" fill="#E3EAF5">QShift Labs</text><text x="1120" y="101" font-size="24" fill="#8296B3" text-anchor="end">Open-source tracker</text>
<text x="80" y="200" font-size="30" fill="#8296B3">Post-quantum readiness of</text>
<text x="80" y="${200 + titleSize + 8}" font-size="${titleSize}" font-weight="700" fill="#E3EAF5">${esc(g.title)}</text>
${stats.map(([n, label], i) => `<text x="${80 + i * 265}" y="390" font-size="56" font-weight="700" fill="#E3EAF5">${n}</text><text x="${80 + i * 265}" y="424" font-size="20" fill="#AFC0D8">${label}</text>`).join("")}
<rect x="80" y="470" width="1040" height="18" rx="9" fill="#1B2A40"/><g clip-path="url(#c)">${bar.replace(/<text[^>]*>[^<]*<\/text>/g, "")}</g>${(bar.match(/<text[^>]*>[^<]*<\/text>/g) ?? []).join("")}
<text x="80" y="580" font-size="24" font-weight="700" fill="#E3EAF5">qshiftlabs.com${esc(g.path)}</text>
<text x="1120" y="580" font-size="24" fill="#8296B3" text-anchor="end">Graded against CNSA 2.0, ${day(g.scannedAt)}</text>
</svg>`;
}

export function render(svg) {
  return new Resvg(svg, { font: { fontFiles: fonts, loadSystemFonts: false, defaultFontFamily: "Sora" }, fitTo: { mode: "width", value: 1200 } }).render().asPng();
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"))) {
  const res = await fetch(`${site}/open-source.json`);
  if (!res.ok) throw new Error(`open-source.json: HTTP ${res.status}`);
  const data = await res.json();
  const { projects } = data;
  fs.mkdirSync(out, { recursive: true });
  let n = 0;
  for (const p of projects) {
    if (!p.commit) continue;
    fs.writeFileSync(path.join(out, `${p.repo.replace("/", "__")}.png`), render(cardSvg(p)));
    fs.writeFileSync(path.join(out, `${p.repo.replace("/", "__")}.commit`), p.commit);
    n++;
  }
  //one image for the whole list and one per category page
  const latest = projects.map((p) => p.scannedAt).filter(Boolean).sort().pop();
  for (const g of [{ id: "all", title: "open source", path: "/open-source" }, ...(data.categories ?? []).map((c) => ({ id: c.id, title: c.title, path: `/open-source/${c.slug}` }))]) {
    const members = projects.filter((p) => g.id === "all" || p.category === g.id);
    if (!members.some((p) => p.commit)) continue;
    fs.writeFileSync(path.join(out, `category__${g.id}.png`), render(groupCardSvg({ ...g, projects: members, scannedAt: latest })));
    fs.writeFileSync(path.join(out, `category__${g.id}.commit`), "");
    n++;
  }
  console.log(`${n} cards in ${out}`);
}
