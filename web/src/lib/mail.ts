import type { Env } from "../env";
import { isDev } from "../env";
import { newId } from "./crypto";

export interface Mail {
  to: string;
  subject: string;
  text: string;
  kind: string;
  /** what the mail is about, for example the repo of a badge reminder */
  ref?: string;
  /** main link, shown as a button in the HTML part; a text paragraph that is only this url is left out there */
  button?: { label: string; url: string };
  /** one-click unsubscribe link (RFC 8058) for mails people asked for */
  unsubscribe?: string;
}

const resendBody = (env: Env, m: Mail) => ({
  from: env.MAIL_FROM,
  to: [m.to],
  subject: m.subject,
  text: m.text,
  html: mailHtml(m),
  ...(m.unsubscribe ? { headers: { "List-Unsubscribe": `<${m.unsubscribe}>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" } } : {}),
});

const logMail = (env: Env, m: Mail, status: string, now: number) =>
  env.DB.prepare("INSERT INTO mail_log (id, to_addr, subject, kind, body, status, created_at, ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").bind(
    newId(), m.to, m.subject, m.kind, isDev(env) ? m.text : "", status, now, m.ref ?? "",
  );

/** up to 100 mails in one Resend call (one subrequest), so a batch fits the Workers limits */
export async function sendMailBatch(env: Env, mails: Mail[]): Promise<boolean> {
  if (!mails.length) return true;
  let status = "logged";
  if (env.RESEND_API_KEY) {
    const r = await fetch("https://api.resend.com/emails/batch", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify(mails.slice(0, 100).map((m) => resendBody(env, m))),
    });
    status = r.ok ? "sent" : `failed ${r.status}`;
  } else if (!isDev(env)) {
    status = "failed no mail key";
  }
  const now = Date.now();
  await env.DB.batch(mails.slice(0, 100).map((m) => logMail(env, m, status, now)));
  return status === "sent" || status === "logged";
}

const esc = (s: string) => s.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]!);

/** HTML part built from the text: one paragraph per blank-line block, plus the button */
export function mailHtml(m: Mail): string {
  const blocks = m.text.split(/\n\s*\n/).map((b) => b.trim()).filter((b) => b && b !== m.button?.url);
  const p = (b: string) => `<p style="margin:0 0 16px;font-size:15px;line-height:1.55;color:#1B2638">${esc(b).replace(/\n/g, "<br>")}</p>`;
  const btn = m.button
    ? `<p style="margin:4px 0 22px"><a href="${esc(m.button.url)}" style="display:inline-block;background:#3F51D6;color:#ffffff;text-decoration:none;font-weight:600;font-size:15px;padding:12px 22px;border-radius:9px">${esc(m.button.label)}</a></p>`
    : "";
  const first = blocks.length && m.button ? 1 : 0;
  return `<!doctype html><html><body style="margin:0;padding:0;background:#F2F5FA">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#F2F5FA"><tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#ffffff;border:1px solid #DFE6F1;border-radius:14px"><tr><td style="padding:28px 28px 12px;font-family:Arial,Helvetica,sans-serif">
<p style="margin:0 0 22px;font-size:17px;font-weight:700;color:#0E1A2B">QShift Labs</p>
${blocks.slice(0, first).map(p).join("")}${btn}${blocks.slice(first).map(p).join("")}
</td></tr></table>
<p style="margin:16px 0 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;color:#6B7A90">QShift Labs, hello@qshiftlabs.com</p>
</td></tr></table></body></html>`;
}

/** sends through Resend when a key is set; in dev without a key the mail only lands in mail_log (shown at /dev/mail) */
export async function sendMail(env: Env, m: Mail): Promise<boolean> {
  let status = "logged";
  if (env.RESEND_API_KEY) {
    const r = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify(resendBody(env, m)),
    });
    status = r.ok ? "sent" : `failed ${r.status}`;
  } else if (!isDev(env)) {
    status = "failed no mail key";
  }
  await logMail(env, m, status, Date.now()).run();
  return status === "sent" || status === "logged";
}
