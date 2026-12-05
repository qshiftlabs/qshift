export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  APP_URL: string;
  ENVIRONMENT: string;
  ADMIN_EMAILS: string;
  MAIL_FROM: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  RESEND_API_KEY?: string;
  /** qshift serve address for the free server check, e.g. https://probe.internal:8080 */
  PROBE_URL?: string;
  PROBE_TOKEN?: string;
  /** base64 32-byte ML-DSA-87 seed that signs readiness statements */
  SIGNING_KEY?: string;
  /** base64 ML-DSA-87 public keys of earlier SIGNING_KEYs, comma separated: their statements still check out */
  PAST_PUBLIC_KEYS?: string;
  /** reusable workflow whose GitHub runs count as verified (default qshiftlabs/qshift/.github/workflows/verified-scan.yml) */
  VERIFIED_WORKFLOW?: string;
  /** Paddle Billing for the Team plan: "sandbox" (default) or "live" */
  PADDLE_ENV?: string;
  PADDLE_API_KEY?: string;
  /** public client-side token for Paddle.js; without it or PADDLE_PRICE_ID there is no upgrade button */
  PADDLE_CLIENT_TOKEN?: string;
  PADDLE_PRICE_ID?: string;
  PADDLE_WEBHOOK_SECRET?: string;
}

export interface User {
  id: string;
  email: string;
  name: string;
  avatar_url: string;
  is_admin: number;
}

export interface Workspace {
  id: string;
  slug: string;
  name: string;
  plan: string;
  disabled: number;
  store_snippets: number;
  role: string;
  /** how many workspaces the user is in */
  count: number;
}

export type AppVars = {
  user: User | null;
  workspace: Workspace | null;
  /** the page loads Paddle.js, so the CSP lets Paddle's hosts in */
  paddle?: boolean;
};

export type AppEnv = { Bindings: Env; Variables: AppVars };

//never on the public site, whatever ENVIRONMENT says: dev mode shows sign-in links on the page
export const isDev = (env: Env) => env.ENVIRONMENT === "dev" && !/^https:\/\/(www\.)?qshiftlabs\.com(\/|$)/.test(env.APP_URL);
