import type { Env } from "../env";
import { unconfirmedDays } from "./follow";
import { badgeDays, dayMs } from "./admin";
import { statsCleanup } from "./stats";

/** how long rows that only serve limits, sign-in and the admin views are kept */
export const keepDays = { loginLinks: 2, checks: 30, mailLog: 180, auditLog: 730, serverResults: 90, paddleEvents: 30 };

export const cleanupHourUtc = 3;

/** runs once a day from the cron trigger: drops expired and old rows that nothing reads any more */
export async function cleanup(env: Env, now = Date.now()): Promise<void> {
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now),
    env.DB.prepare("DELETE FROM login_links WHERE created_at < ?").bind(now - keepDays.loginLinks * dayMs),
    env.DB.prepare("DELETE FROM tracker_follows WHERE confirmed_at IS NULL AND created_at < ?").bind(now - unconfirmedDays * dayMs),
    env.DB.prepare("DELETE FROM tracker_alerts WHERE sent_at < ?").bind(now - keepDays.checks * dayMs),
    env.DB.prepare("DELETE FROM checks WHERE created_at < ?").bind(now - keepDays.checks * dayMs),
    env.DB.prepare("DELETE FROM mail_log WHERE created_at < ?").bind(now - keepDays.mailLog * dayMs),
    env.DB.prepare("DELETE FROM audit_log WHERE at < ?").bind(now - keepDays.auditLog * dayMs),
    env.DB.prepare("DELETE FROM github_tokens WHERE exp < ?").bind(Math.floor(now / 1000) - 3600),
    statsCleanup(env, now),
    env.DB.prepare("DELETE FROM server_results WHERE created_at < ?").bind(now - keepDays.serverResults * dayMs),
    env.DB.prepare("DELETE FROM invites WHERE expires_at < ?").bind(now),
    env.DB.prepare("DELETE FROM paddle_events WHERE received_at < ?").bind(now - keepDays.paddleEvents * dayMs),
    //an expired statement no longer needs to be on the cancelled list
    env.DB.prepare("DELETE FROM deleted_statements WHERE created_at < ?").bind(now - badgeDays * dayMs - dayMs),
  ]);
}
