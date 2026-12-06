import { html } from "hono/html";
import { badgeDays, dayMs } from "../lib/admin";
import { asAssurance, assuranceText, scopeFor, type Statement } from "../lib/attest";
import { profileNames } from "../lib/grade";
import { fmtDate, page, type H } from "./layout";
import { methodBlock, pageIntro } from "./parts";
import { footer, publicBar } from "./public";

export interface VerifyScan {
  id: string;
  grade: string;
  created_at: number;
  commit_sha: string;
  branch: string;
  statement: string | null;
  revoked_at: number | null;
  assurance: string;
  source_url: string;
  check_code: string | null;
}

type Check = { ok: boolean; keyid: string; statement: Statement | null } | null;

export function verifyPage(appUrl: string, slug: string, repo: string, scans: VerifyScan[], check: Check, now = Date.now()): H {
  const last = scans[0]!;
  const st = check?.statement ?? null;
  const expires = last.created_at + badgeDays * dayMs;
  const expired = now > expires || !!last.revoked_at;
  const jsonUrl = `${appUrl}/v/${slug}/${repo}.json`;
  //the signed statement wins over the database row when there is one
  const assurance = asAssurance(st ? (st.assurance ?? "self-reported") : last.assurance);
  const source = st ? (st.subject.source ?? "") : last.source_url;
  const how =
    assurance === "verified"
      ? `The QShift Labs workflow scanned commit ${last.commit_sha.slice(0, 12)} on a GitHub machine, so the owner could not change the result`
      : `This is the result the owner uploaded on ${fmtDate(last.created_at)}, unchanged since`;

  let status: H;
  if (!check) {
    status = html`<p class="vstate warn"><b>Not signed.</b> This scan was stored before the site signed statements. The grade below comes from the site itself.</p>`;
  } else if (!check.ok) {
    status = html`<p class="vstate bad"><b>Signature does not check out</b> against the current QShift Labs key. Do not rely on this statement.</p>`;
  } else if (last.revoked_at) {
    status = html`<p class="vstate bad"><b>Cancelled by the owner</b> on ${fmtDate(last.revoked_at)}. The signature is real, but the owner no longer stands behind this statement.</p>`;
  } else if (now > expires) {
    status = html`<p class="vstate warn"><b>Signature valid, statement expired</b> on ${fmtDate(expires)}. Scans are valid for ${badgeDays} days; ask the owner for a new scan.</p>`;
  } else {
    status = html`<p class="vstate good"><b>Signature valid.</b> ${how}: signed by QShift Labs with ML-DSA-87, key ${check.keyid}. Valid until ${fmtDate(expires)}.</p>`;
  }

  const code = last.check_code ?? st?.scan.code ?? "";
  const r = st?.result;
  const rows: [string, string][] = [
    ["Repository", repoLabel(repo, assurance)],
    ["How it was made", assuranceText[assurance]],
    ...(source ? ([["Source", source]] as [string, string][]) : []),
    ...(st?.subject.run ? ([["GitHub run", st.subject.run]] as [string, string][]) : []),
    ["Commit", last.commit_sha ? `${last.commit_sha.slice(0, 12)}${last.branch ? ` on ${last.branch}` : ""}` : "not given"],
    ["Scanned", fmtDate(last.created_at)],
    ...(code ? ([["Check code", `${code} (anyone can check it at ${appUrl.replace(/^https?:\/\//, "")}/verify)`]] as [string, string][]) : []),
    ...(st ? ([["Profile", profileNames[st.scan.profile as keyof typeof profileNames] ?? st.scan.profile], ["Scanner", `qshift ${st.scan.toolVersion ?? ""}, ${st.scan.files} files`]] as [string, string][]) : []),
    ...(r ? ([["Findings", `${r.critical} quantum-vulnerable, ${r.high} weak today, ${r.medium} below the profile, ${r.ok} ready, ${r.waiting ? `${r.waiting} waiting on others (nobody can fix them yet), ` : ""}${r.suppressed} accepted by the team`]] as [string, string][]) : []),
  ];

  return page(
    `${repo}: post-quantum readiness - QShift Labs`,
    html`${publicBar()}
<main class="wrap checkpage verifypage">
  <h1>${repo}</h1>
  ${status}
  <div class="check-top">
    <section class="panel grade">
      <div class="gline"><div class="gletter${expired ? " stale" : ""}" aria-label="Readiness grade ${last.grade}">${last.grade}</div><div class="gmeta"><strong>Readiness grade, ${assurance}</strong><span>${last.revoked_at ? "Cancelled" : expired ? "Expired" : `Valid until ${fmtDate(expires)}`}</span></div></div>
      ${code ? html`<p class="vcode">Check code <a href="/verify?code=${code}"><code class="ccode">${code}</code></a></p>` : ""}
    </section>
    <section class="panel sec">
      <div class="head"><h2>What was scanned</h2></div>
      <dl class="facts">${rows.map(([k, v]) => html`<dt>${k}</dt><dd>${v}</dd>`)}</dl>
    </section>
  </div>
  ${scans.length > 1
    ? html`<section class="panel sec"><div class="head"><h2>Earlier scans</h2></div>
    <table class="compact"><thead><tr><th scope="col">Date</th><th scope="col">Grade</th><th scope="col">How</th><th scope="col">Commit</th></tr></thead><tbody>
    ${scans.slice(1).map((s) => html`<tr><td>${fmtDate(s.created_at)}</td><td>${s.grade}${s.revoked_at ? " (cancelled)" : ""}</td><td>${asAssurance(s.assurance)}</td><td><code>${s.commit_sha.slice(0, 12) || "-"}</code></td></tr>`)}
    </tbody></table></section>`
    : ""}
  ${last.statement
    ? html`<section class="panel sec next">
    <h2>Check it yourself</h2>
    <p>The statement is a JSON file signed with ML-DSA-87, the post-quantum signature of FIPS 204. The qshift command checks it against the QShift Labs key built into it, so you do not have to trust this page:</p>
    <div class="codebox"><pre>qshift verify ${jsonUrl}</pre></div>
    <p><a class="btn" href="/v/${slug}/${repo}.json">Download the signed statement</a> <a class="btn" href="/.well-known/qshift-keys.json">Public key</a></p>
  </section>`
    : ""}
  <section class="panel sec about">
    <h2>Scope</h2>
    <p class="muted">${scopeFor[assurance]}</p>
  </section>
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: `/v/${slug}/${repo}`, grade: last.revoked_at ? undefined : last.grade, description: `${repo} has post-quantum readiness grade ${last.grade} (${assurance}), signed by QShift Labs with ML-DSA-87. Check what was scanned, when, and whether the grade is still valid.` } },
  );
}

//only a verified scan proves which repository it was; a self-reported name is whatever the owner typed
const repoLabel = (repo: string, a: string) => (a === "verified" ? `${repo} (checked by GitHub's token)` : `${repo} (name given by the owner, not checked)`);

export interface CodeScan extends VerifyScan {
  repo: string;
  slug: string;
  public_badge: number;
  profile: string;
  files: number;
  excluded: string;
  level_changes: number;
  newer: number;
}

/** /verify: anyone types a check code and sees whether the grade it stands for is real and still valid */
export function codePage(opts: { value?: string; error?: string; scan?: CodeScan; check?: Check; now?: number } = {}): H {
  const now = opts.now ?? Date.now();
  const s = opts.scan;
  let result: H = html``;
  if (s) {
    const st = opts.check?.statement ?? null;
    const assurance = asAssurance(st ? (st.assurance ?? "self-reported") : s.assurance);
    const expires = s.created_at + badgeDays * dayMs;
    let excluded: string[] = [];
    try {
      excluded = JSON.parse(s.excluded) as string[];
    } catch {
      excluded = [];
    }
    let state: H;
    let word: string;
    if (!opts.check?.ok) {
      word = "Not valid";
      state = html`<p class="vstate bad"><b>Not valid.</b> The signature of this statement does not check out against the current QShift Labs key. Do not rely on it.</p>`;
    } else if (s.revoked_at) {
      word = "Cancelled";
      state = html`<p class="vstate bad"><b>Cancelled</b> by the owner on ${fmtDate(s.revoked_at)}. The owner no longer stands behind this grade.</p>`;
    } else if (now > expires) {
      word = "Expired";
      state = html`<p class="vstate warn"><b>Real, but expired</b> on ${fmtDate(expires)}. A grade is valid for ${badgeDays} days after the scan; ask the owner for a new one.</p>`;
    } else {
      word = `Valid until ${fmtDate(expires)}`;
      state = html`<p class="vstate good"><b>Valid.</b> QShift Labs signed this grade on ${fmtDate(s.created_at)} with ML-DSA-87, key ${opts.check.keyid}. ${assurance === "verified" ? "The scan ran in the QShift Labs workflow on GitHub, so the owner could not change the result." : "The owner ran the scan and uploaded the result: QShift Labs did not see the code."}</p>`;
    }
    const r = st?.result;
    const rows: [string, H | string][] = [
      ["Repository", s.source_url && assurance === "verified" ? html`<a href="${s.source_url}" rel="nofollow noopener">${s.repo}</a> (checked by GitHub's token)` : repoLabel(s.repo, assurance)],
      ["Workspace", s.slug],
      ["How it was made", assuranceText[assurance]],
      ["Commit", s.commit_sha ? `${s.commit_sha.slice(0, 12)}${s.branch ? ` on ${s.branch}` : ""}` : "not given"],
      ["Scanned", `${fmtDate(s.created_at)}, ${s.files} files, ${profileNames[s.profile as keyof typeof profileNames] ?? s.profile} profile`],
      ...(r ? ([["Findings", `${r.critical} quantum-vulnerable, ${r.high} weak today, ${r.medium} below the profile, ${r.ok} ready${r.waiting ? `, ${r.waiting} waiting on others` : ""}, ${r.suppressed} accepted by the team`]] as [string, string][]) : []),
      ...(excluded.length ? ([["Left out by the repository's settings", excluded.join(", ")]] as [string, string][]) : []),
      ...(s.level_changes ? ([["Levels changed by the repository's settings", `${s.level_changes} findings`]] as [string, string][]) : []),
    ];
    result = html`<section class="coderesult" aria-live="polite">
  ${state}
  <div class="check-top">
    <section class="panel grade">
      <div class="gline"><div class="gletter${word.startsWith("Valid") ? "" : " stale"}" aria-label="Readiness grade ${s.grade}">${s.grade}</div><div class="gmeta"><strong>Readiness grade, ${assurance}</strong><span>${word}</span></div></div>
    </section>
    <section class="panel sec">
      <div class="head"><h2>${opts.value}</h2></div>
      <dl class="facts">${rows.map(([k, v]) => html`<dt>${k}</dt><dd>${v}</dd>`)}</dl>
    </section>
  </div>
  ${s.newer ? html`<p class="muted">The owner has scanned this repository again since. This code stands for the scan above only.</p>` : ""}
  ${s.public_badge ? html`<p><a class="btn" href="/v/${s.slug}/${s.repo}">Latest public result and signed statement</a></p>` : ""}
</section>`;
  }
  return page(
    "Check a readiness grade - QShift Labs",
    html`${publicBar()}
<main class="wrap checkpage verifypage">
  ${pageIntro({ ctx: "signed grades", links: [{ href: "/faq#verified", label: "What a verified grade is" }], title: "Check a readiness grade", lead: 'Anyone can write "post-quantum readiness A". A grade from QShift Labs comes with a check code: type it here to see what was scanned, when, and whether the grade is still valid.' })}
  <form method="get" action="/verify" class="checkform">
    <label for="code">Check code</label>
    <div class="row-in">
      <input id="code" name="code" type="text" required maxlength="20" autocomplete="off" spellcheck="false" autocapitalize="characters" placeholder="QS-7F3K-9P2M" value="${opts.value ?? ""}"${opts.error ? html` aria-invalid="true" aria-describedby="code-err"` : ""}>
      <button class="btn pri" type="submit">Check</button>
    </div>
    ${opts.error ? html`<p class="error" id="code-err" role="alert">${opts.error}</p>` : ""}
    <p class="muted small">Ask the owner for it. The owner finds the code in the job summary of a GitHub scan, in the dashboard under Signed statements, and in the signed statement file.</p>
  </form>
  ${result}
  ${methodBlock({
    title: "What a valid code tells you",
    defs: [
      { term: "Signed", text: "QShift Labs signed this grade for this repository and commit, on that date, and the owner has not cancelled it." },
      { term: "Verified", text: "The scan ran in the QShift Labs workflow on GitHub's own machines, and GitHub confirmed which repository and commit it was." },
      { term: "Self-reported", text: "The owner ran the scan and uploaded the result. The signature shows it was not changed after the upload." },
      { term: "Not an audit", text: "Either way it is the result of an automated scan, not a review by a third party." },
    ],
    cta: { title: "Get a grade like this", text: "Scan your repositories in CI, keep the history and hand customers a check code they can look up here.", buttons: [{ href: "/pricing", label: "See the plans" }, { href: "/faq#verified", label: "What a verified grade is" }] },
  })}
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: "/verify", description: "Type the check code of a QShift Labs readiness grade to see what was scanned, when, and whether the grade is still valid." } },
  );
}
