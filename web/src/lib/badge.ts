// Readiness badges as SVG: the wide badge for READMEs and a small grade icon for lists and tables.
import { noCryptoFound, type TrackerEntry } from "./tracker";
import { profileNames, type Profile } from "./grade";

export const gradeColor: Record<string, string> = { "A+": "#0E7A50", A: "#14855C", B: "#2E8B57", C: "#B7700A", D: "#C2531B", F: "#B01F35" };
export const greyBadge = "#6B7A90";

/** a tracker scan older than this shows grey: the weekly scan has not run for a while */
export const staleTrackerDays = 21;

const esc = (s: string) => s.replace(/[&<>"]/g, (ch) => `&#${ch.charCodeAt(0)};`);

export function badgeSvg(label: string, value: string, color: string, title = `${label}: ${value}`): string {
  const charW = 6.6;
  const lw = Math.round(label.length * charW + 14);
  const vw = Math.round(value.length * charW + 14);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${lw + vw}" height="20" role="img" aria-label="${esc(title)}">
<title>${esc(title)}</title>
<clipPath id="r"><rect width="${lw + vw}" height="20" rx="3"/></clipPath>
<g clip-path="url(#r)"><rect width="${lw}" height="20" fill="#2B3A55"/><rect x="${lw}" width="${vw}" height="20" fill="${color}"/></g>
<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">
<text x="${lw / 2}" y="14">${esc(label)}</text><text x="${lw + vw / 2}" y="14">${esc(value)}</text></g>
</svg>`;
}

/** square grade icon, 20 px high */
export function iconSvg(value: string, color: string, title: string): string {
  const w = value.length > 1 ? 26 : 20;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" viewBox="0 0 ${w} 20" role="img" aria-label="${esc(title)}">
<title>${esc(title)}</title>
<rect width="${w}" height="20" rx="4" fill="${color}"/>
<text x="${w / 2}" y="14.5" fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="12" font-weight="bold" text-anchor="middle">${esc(value)}</text>
</svg>`;
}

export interface TrackerBadge {
  /** text on the wide badge */
  value: string;
  /** text on the icon */
  short: string;
  color: string;
  title: string;
}

/** what the badges of a tracker project show */
export function trackerBadge(e: TrackerEntry | undefined, now = Date.now(), shownName = e?.name): TrackerBadge {
  if (!e) return { value: "not tracked", short: "?", color: greyBadge, title: "PQC readiness: not on the QShift Labs tracker" };
  const r = e.row;
  if (!r) return { value: "not scanned", short: "?", color: greyBadge, title: `PQC readiness of ${shownName}: not scanned yet` };
  const when = new Date(r.scanned_at).toISOString().slice(0, 10);
  if (noCryptoFound(r)) return { value: "no crypto found", short: "?", color: greyBadge, title: `PQC readiness of ${shownName}: no cryptography found, so no grade (scanned ${when})` };
  const stale = now - r.scanned_at > staleTrackerDays * 86400000;
  return {
    value: r.grade,
    short: r.grade,
    color: stale ? greyBadge : (gradeColor[r.grade] ?? greyBadge),
    title: `PQC readiness of ${shownName}: grade ${r.grade} against ${profileNames[r.profile as Profile] ?? r.profile}, scanned ${when}${stale ? ", an old scan" : ""}`,
  };
}
