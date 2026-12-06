import { html } from "hono/html";
import { page, type H } from "./layout";
import { pageIntro } from "./parts";
import { footer, publicBar } from "./public";

export const contactEmail = "hello@qshiftlabs.com";

export const sourceUrl = "https://github.com/qshiftlabs/qshift";
const mail = html`<a href="mailto:${contactEmail}">${contactEmail}</a>`;

function legal(title: string, updated: string, body: H): H {
  return page(
    `${title} - QShift Labs`,
    html`${publicBar()}
<main class="wrap legal">
  ${pageIntro({ ctx: updated ? `last changed ${updated}` : "QShift Labs", title })}
  ${body}
</main>
${footer()}`,
    { bodyClass: "site" },
  );
}

export function refundsPage(): H {
  return legal(
    "Refund policy",
    "5 December 2026",
    html`<p>This policy covers the Team plan of qshiftlabs.com. The scanner, the dashboard and the server check are free and need no refund.</p>
<h2>30 days, no questions</h2>
<ul>
  <li>Within 30 days of any payment for the Team plan, you can ask for a full refund of that payment. You do not need to give a reason.</li>
  <li>Ask by writing to ${mail} from the address of the workspace owner, or reply to the receipt Paddle sent you. Name the workspace or the order number from the receipt.</li>
  <li>Paddle, our reseller and merchant of record, pays the refund back to the card or account you paid with, usually within 5 to 10 working days.</li>
</ul>
<h2>After a refund</h2>
<p>The subscription ends with the refund and the workspace moves to the Free plan. It keeps its repositories, scans and history; the Team parts (more members and daily server monitoring) stop.</p>
<h2>Cancelling without a refund</h2>
<p>You can also cancel any time under Settings, Manage billing. You then keep the Team features until the end of the period you paid for, and nothing more is charged.</p>`,
  );
}

export function contactPage(): H {
  return legal(
    "Contact",
    "",
    html`<p>Write to ${mail} about anything: your account, your data, the scanner or this site.</p>
<p>Questions about the scanner itself are also welcome as issues on <a href="${sourceUrl}">GitHub</a>.</p>
<p>To report a security problem in qshift or this site, write to ${mail} with "security" in the subject.</p>`,
  );
}

export function privacyPage(): H {
  return legal(
    "Privacy",
    "4 December 2026",
    html`<p>QShift Labs (${mail}) is responsible for the personal data this site processes. In short: we keep what the service needs, nothing for advertising, and you can delete it all from your settings.</p>
<h2>What we keep and why</h2>
<ul>
  <li><b>Your account:</b> e-mail address, and the name and picture GitHub or Google give us when you sign in with them. Needed to run your account (contract).</li>
  <li><b>Scan results you upload:</b> repository name, commit, findings with file names and line numbers, and the matching lines of code unless you turn that off. Needed to show your dashboard and sign statements (contract). Findings are kept for the newest 20 scans of each repository.</li>
  <li><b>Sign-in mails:</b> the address and time of each sign-in link we send, to stop abuse (legitimate interest).</li>
  <li><b>Following an open-source project:</b> your e-mail address, the project and whether you also asked for the weekly summary, kept until you stop the mails with the link in each of them (consent). Requests you do not confirm are deleted after 7 days.</li>
  <li><b>Free server checks:</b> the server name you check and a hash of your IP address, to limit how many checks one visitor can run (legitimate interest).</li>
  <li><b>Verified scans:</b> GitHub's token for the run, so it cannot be used twice. It names the repository and the run, not you.</li>
  <li><b>Team plan:</b> the people invited to a workspace, the servers it watches with their daily results, and from Paddle the customer and subscription number, its status and the next billing date. We never see or keep card details.</li>
</ul>
<p>We use no advertising or tracking cookies. The only cookies are for signing in: a short-lived one while GitHub or Google confirm who you are, and the sign-in cookie itself.</p>
<h2>Who processes it for us</h2>
<ul>
  <li>Cloudflare (hosting and database of this site)</li>
  <li>OVH (runs the free server check)</li>
  <li>Resend (sends the sign-in mails and alerts)</li>
  <li>Paddle (sells the Team plan as reseller and processes the payment data, as its own controller for that payment)</li>
  <li>GitHub and Google, only if you choose to sign in with them</li>
</ul>
<p>Some of them process data outside the EU under the European Commission's standard contractual clauses or adequacy decisions.</p>
<h2>Your rights</h2>
<p>You can see, correct, export and delete your data. Settings, Delete everything removes your workspace, scans, keys and account at once. For anything else, write to ${mail}. You can also complain to the data protection authority where you live or work.</p>`,
  );
}

export function termsPage(): H {
  return legal(
    "Terms",
    "5 December 2026",
    html`<p>These terms apply to qshiftlabs.com, run by QShift Labs. The qshift scanner itself is open source under the Apache License 2.0, which has its own terms.</p>
<h2>What the service is</h2>
<p>qshift is an automated scanner. A grade or signed statement says what the scanner found in the files or servers it was given, at that time. It is not an audit by a third party, it cannot prove that no other cryptography is in use, and it does not imply approval by any government agency.</p>
<h2>Your part</h2>
<ul>
  <li>Upload only results of code you may share with us, and check only servers you may check.</li>
  <li>Keep upload keys secret. Anything sent with your key counts as sent by you.</li>
  <li>Do not present a self-reported grade as verified, or a cancelled or expired statement as valid.</li>
  <li>Do not use the service to attack, overload or probe systems of others.</li>
</ul>
<p>We may pause a workspace that breaks these rules, and cancel its statements.</p>
<h2>Server checks</h2>
<p>A server check opens about 20 short connections to the server, the same kind a browser opens, and reads only what the server offers to anyone. It runs from probe.qshift.dev. Server owners who do not want their servers checked can write to <a href="mailto:${contactEmail}">${contactEmail}</a> with the host names or IP addresses; we put them on a list that the checker refuses, including Team monitoring.</p>
<h2>Paid plan</h2>
<ul>
  <li>The Team plan is sold by Paddle, our reseller and merchant of record. You buy it from Paddle, and Paddle's terms apply to the purchase.</li>
  <li>It is billed monthly, in advance, at the price shown when you buy it.</li>
  <li>You can cancel any time under Settings, Manage billing. You keep the Team features until the end of the period you paid for; then the workspace moves to Free and keeps its data.</li>
  <li>Within 30 days of any payment you can ask for a full refund of it, without giving a reason. See the <a href="/refunds">refund policy</a>.</li>
</ul>
<h2>No warranty</h2>
<p>The service is provided as it is. We work to make the results right, but we do not promise that they are complete or free of errors, and we are not liable for decisions made on them, except where the law does not allow this to be limited.</p>
<h2>Changes</h2>
<p>We tell you by e-mail before changes that affect you take effect. Questions about these terms: ${mail}.</p>`,
  );
}
