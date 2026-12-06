import { html } from "hono/html";
import { gradeMeaning, grades } from "../lib/grade";
import { teamPrice } from "../lib/billing";
import { contactEmail } from "./legal";
import { footer, publicBar } from "./public";
import { gradePill, page, type H } from "./layout";
import { pageIntro } from "./parts";

interface Faq {
  id: string;
  q: string;
  a: H;
}

const faqs = (): Faq[] => [
  {
    id: "what",
    q: "What does qshift do?",
    a: html`<p>It finds cryptography that a future quantum computer will break (RSA, elliptic curves, Diffie-Hellman) and cryptography that is weak already today (MD5, SHA-1, DES, RC4, old TLS, short keys). It looks in source code, dependencies, certificates, keys, server config files and live TLS and SSH servers, names the replacement for every finding and gives one grade.</p>`,
  },
  {
    id: "upload",
    q: "Does my code leave my computer?",
    a: html`<p>No. The scanner is an open-source command line tool and runs where you run it. Only if you choose to upload a result does it reach this site, and then it is the findings (file, line, algorithm), not your code. A verified scan runs in our reusable workflow on GitHub's own runners, so the code never leaves GitHub either.</p>`,
  },
  {
    id: "grades",
    q: "What do the grades mean?",
    a: html`<p>The grade follows what is most urgent first:</p><table class="compact faq-grades"><tbody>${grades.map((g) => html`<tr><td>${gradePill(g)}</td><td>${gradeMeaning[g]}</td></tr>`)}</tbody></table><p>Almost all software today is a C: it uses RSA or elliptic curves, like nearly everything on the internet.</p>`,
  },
  {
    id: "checksum",
    q: "I use MD5 only for a checksum. Why a D?",
    a: html`<p>The scanner cannot tell a checksum from a security use in most languages, so it reports every MD5 and SHA-1 with its line. Where the code says so itself, it counts as fine: Python's <code>usedforsecurity=False</code>, or a comment on the line, <code>qshift:ignore RULE-ID reason</code>. The grade follows on the next scan. A D says "check this", not "this is broken".</p>`,
  },
  {
    id: "bitcoin",
    q: "Why is Bitcoin a C and curl a D? Bitcoin is the one a quantum computer breaks.",
    a: html`<p>D means something can be attacked today, without a quantum computer. C means only quantum-vulnerable public-key crypto is in use, which is the normal state of almost all software. Bitcoin Core has secp256k1 everywhere but nothing weak today, so it is a C. That does not make it better prepared: each project page lists the quantum-vulnerable places separately, and for Bitcoin they are in the hundreds.</p>`,
  },
  {
    id: "cnsa",
    q: "Why CNSA 2.0? Is that not too strict?",
    a: html`<p>CNSA 2.0 is the strictest published profile (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384), with fixed dates, so it is a clear yardstick. For most software it is stricter than needed: ML-KEM-768, as browsers use it, counts as post-quantum but below that profile. The scanner also has <code>--profile nist</code> (any NIST standardized post-quantum algorithm is fine) and <code>--profile eu</code> (the ECCG agreed mechanisms). The <a href="/deadlines">deadlines page</a> has the CNSA 2.0 dates and those of the EU, the UK, Germany, France, Canada, Australia, Japan and others.</p>`,
  },
  {
    id: "accuracy",
    q: "How does it find things, and how accurate is it?",
    a: html`<p>Rules are patterns per language, gated by imports, so a pattern only fires in a file that uses that crypto library. Certificates, keys, lock files and server configs are parsed, and live servers get real TLS and SSH handshakes. The rules are YAML files in the <a href="https://github.com/qshiftlabs/qshift/tree/main/rules">repository</a>, so you can read why something matched.</p><p>It can miss what a data flow analysis would catch, and it can match code that is never called. On the weak cipher and weak hash cases of the OWASP Benchmark for Java it finds all of them with no false alarms. Of 123 random quantum-vulnerable findings from 20 projects checked by hand, the algorithm was right every time and 93% were real uses in the project's own code.</p>`,
  },
  {
    id: "audit",
    q: "Is a grade the same as an audit?",
    a: html`<p>No. A scanner reports which algorithms it finds in the code and config it was given. It does not see protocol defences, how a project is deployed, or crypto it has no rule for. A good grade means nothing obvious was found, not that a project is ready.</p>`,
  },
  {
    id: "keys",
    q: "It lists private keys in my repository. Those are test keys.",
    a: html`<p>On the open-source tracker, private keys committed to a public repository do not count toward the grade, since a real secret there would be public already. They are still listed. In a private repository the scanner does report them, because there they can be real. Test and example folders are skipped by default; <code>--tests</code> shows them without grading them.</p>`,
  },
  {
    id: "verified",
    q: "What is a verified grade?",
    a: html`<p>A scan that runs in our reusable workflow on GitHub's runners uploads its result with GitHub's own token, so the site knows which repository and commit it came from. The site then signs a statement with ML-DSA-87, which anyone can check offline with <code>qshift verify</code> or on <a href="/verify">Check a grade</a>. It proves which scan produced the grade, not that the scan found everything.</p>`,
  },
  {
    id: "server",
    q: "What does the server check do?",
    a: html`<p><a href="/check">Check a server</a> makes about 20 short connections, like a browser opening a page, and reports the TLS versions, the key exchange groups (ML-KEM, hybrid and classic), the certificate, or the SSH methods. Only public addresses and the usual web, mail and SSH ports. To keep a server out of the checks, write to <a href="mailto:${contactEmail}">${contactEmail}</a>.</p>`,
  },
  {
    id: "api",
    q: "Can I use this data in my own site or tool?",
    a: html`<p>Yes. The <a href="/api">free API</a> runs the server check for any public address, lists the post-quantum deadlines by country with their sources, and gives the grade of every tracked open-source project and coin, the top websites statistics, and a badge and a small grade icon. JSON, no key, open to any site, commercial ones too.</p>`,
  },
  {
    id: "tools",
    q: "Does it work with AI coding tools, CI and pre-commit?",
    a: html`<p>Yes. <code>qshift mcp</code> is a Model Context Protocol server with read-only scan, explain and probe tools, and <a href="/llms.txt">llms.txt</a> tells a coding tool how to use qshift. There is a GitHub Action for every push, and a pre-commit hook that scans only the staged files.</p>`,
  },
  {
    id: "price",
    q: "What does it cost?",
    a: html`<p>The scanner and the GitHub Action are open source under Apache-2.0. They, the server check, the dashboard, the badges and the API are free. The Team plan, $${teamPrice} a month, adds a customer pack for security questionnaires, a shared workspace and daily server monitoring. See <a href="/pricing">pricing</a>.</p>`,
  },
  {
    id: "wrong",
    q: "A finding is wrong. Where do I tell you?",
    a: html`<p>Open an issue on <a href="https://github.com/qshiftlabs/qshift/issues">GitHub</a> or write to <a href="mailto:${contactEmail}">${contactEmail}</a>. Every finding on the site links to its line, so a link is enough. Wrong rules are fixed in the next release, and the tracker picks it up in its weekly scan.</p>`,
  },
];

export function faqPage(): H {
  const list = faqs();
  return page(
    "Questions about qshift and post-quantum readiness grades - QShift Labs",
    html`${publicBar()}
<main class="wrap os faq">
  ${pageIntro({ ctx: `${list.length} questions`, links: [{ href: "/contact", label: "Ask another" }], title: "Questions", lead: "What qshift checks, what the grades mean and what they do not." })}
  <div class="faq-layout">
    <nav class="faq-toc" aria-label="Questions"><ol>${list.map((f) => html`<li><a href="#${f.id}">${f.q}</a></li>`)}</ol></nav>
    <div class="faq-list">${list.map((f) => html`<section class="faq-item" id="${f.id}"><h2>${f.q}</h2>${f.a}</section>`)}</div>
  </div>
  <p class="muted">Something else? Write to <a href="mailto:${contactEmail}">${contactEmail}</a>.</p>
</main>
${footer()}`,
    { bodyClass: "site", meta: { path: "/faq", description: "What qshift checks, what the post-quantum readiness grades A+ to F mean, how accurate the scanner is, and what the free API and server check do." } },
  );
}

