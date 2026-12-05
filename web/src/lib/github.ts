import type { Env } from "../env";

/** GitHub's tokens for Actions jobs; the website checks them to mark a result verified */
export const githubIssuer = "https://token.actions.githubusercontent.com";
const jwksUrl = `${githubIssuer}/.well-known/jwks`;
/** the reusable workflow whose runs count as verified, called by a release tag */
export const verifiedWorkflow = "qshiftlabs/qshift/.github/workflows/verified-scan.yml";
/** release tag shown in the dashboard snippet */
export const verifiedWorkflowTag = "v0.2.10";
const verifiedEvents = ["push", "workflow_dispatch", "schedule"];
const skewSec = 60;

export class GitHubTokenError extends Error {
  constructor(
    message: string,
    readonly status: 400 | 503 = 400,
  ) {
    super(message);
  }
}

export interface GitHubRun {
  repository: string;
  sha: string;
  branch: string;
  runUrl: string;
  sourceUrl: string;
  jti: string;
  exp: number;
}

interface Jwk extends JsonWebKey {
  kid?: string;
}

let jwksCache: { at: number; keys: Jwk[] } | null = null;

async function githubKeys(now: number, refresh = false): Promise<Jwk[]> {
  if (!refresh && jwksCache && now - jwksCache.at < 3600000) return jwksCache.keys;
  let res: Response;
  try {
    res = await fetch(jwksUrl, { signal: AbortSignal.timeout(10000) });
  } catch {
    throw new GitHubTokenError("GitHub's token keys could not be fetched; try again", 503);
  }
  if (!res.ok) throw new GitHubTokenError("GitHub's token keys could not be fetched; try again", 503);
  const body = (await res.json()) as { keys?: Jwk[] };
  jwksCache = { at: now, keys: body.keys ?? [] };
  return jwksCache.keys;
}

const unb64url = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));

/** checks the signature, issuer, audience and times of a GitHub Actions token and returns its claims */
async function readGitHubToken(env: Env, token: string, now: number): Promise<(k: string) => string> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new GitHubTokenError("the GitHub token is not a JWT");
  let header: { alg?: string; kid?: string };
  let claims: Record<string, unknown>;
  try {
    header = JSON.parse(new TextDecoder().decode(unb64url(parts[0]!)));
    claims = JSON.parse(new TextDecoder().decode(unb64url(parts[1]!)));
  } catch {
    throw new GitHubTokenError("the GitHub token cannot be read");
  }
  if (header.alg !== "RS256" || !header.kid) throw new GitHubTokenError("the GitHub token is not signed with RS256");

  //GitHub adds keys now and then, so an unknown kid fetches the list once more
  let jwk = (await githubKeys(now)).find((k) => k.kid === header.kid);
  if (!jwk) jwk = (await githubKeys(now, true)).find((k) => k.kid === header.kid);
  if (!jwk) throw new GitHubTokenError("the GitHub token is signed with an unknown key");
  // qshift:ignore js-webcrypto-classic GitHub signs its job tokens with RS256; only GitHub can change that
  const key = await crypto.subtle.importKey("jwk", { kty: jwk.kty, n: jwk.n, e: jwk.e }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  let sig: Uint8Array;
  try {
    sig = unb64url(parts[2]!);
  } catch {
    throw new GitHubTokenError("the GitHub token is not a valid JWT");
  }
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  if (!ok) throw new GitHubTokenError("the GitHub token signature does not check out");

  const s = (k: string) => (typeof claims[k] === "string" ? (claims[k] as string) : "");
  const n = (k: string) => (typeof claims[k] === "number" ? (claims[k] as number) : 0);
  const sec = Math.floor(now / 1000);
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (s("iss") !== githubIssuer) throw new GitHubTokenError("the token is not from GitHub Actions");
  if (!aud.includes(env.APP_URL.replace(/\/$/, ""))) throw new GitHubTokenError("the GitHub token is meant for another site");
  if (n("exp") < sec - skewSec || n("nbf") > sec + skewSec || n("iat") > sec + skewSec) throw new GitHubTokenError("the GitHub token has expired");
  return (k: string) => (typeof claims[k] === "string" ? (claims[k] as string) : typeof claims[k] === "number" ? String(claims[k]) : "");
}

/** checks GitHub's signed token of the job that scanned and sent the result */
export async function verifyGitHubToken(env: Env, token: string, now = Date.now()): Promise<GitHubRun> {
  const s = await readGitHubToken(env, token, now);
  const workflow = env.VERIFIED_WORKFLOW || verifiedWorkflow;
  const wf = s("job_workflow_ref");
  if (!wf.startsWith(`${workflow}@refs/tags/`) || !/^v\d+\.\d+\.\d+$/.test(wf.slice(`${workflow}@refs/tags/`.length))) throw new GitHubTokenError(`the result was not made by ${workflow} called by a release tag`);
  if (s("runner_environment") !== "github-hosted") throw new GitHubTokenError("the scan did not run on a GitHub-hosted machine");
  if (!verifiedEvents.includes(s("event_name"))) throw new GitHubTokenError("only push, manual and scheduled runs count as verified, not pull requests");
  const ref = s("ref");
  if (!ref.startsWith("refs/heads/")) throw new GitHubTokenError("only runs on a branch count as verified");
  const repository = s("repository");
  const sha = s("sha");
  if (!/^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,100}$/.test(repository) || !/^[0-9a-f]{40,64}$/.test(sha) || !s("jti")) {
    throw new GitHubTokenError("the GitHub token lacks the repository or commit");
  }
  return {
    repository,
    sha,
    branch: ref.slice("refs/heads/".length).slice(0, 120),
    runUrl: `https://github.com/${repository}/actions/runs/${s("run_id")}`,
    sourceUrl: `https://github.com/${repository}`,
    jti: s("jti"),
    exp: Number(s("exp")),
  };
}

/** the scheduled workflow of this repo that scans public projects for the open-source page */
export const trackerWorkflow = "qshiftlabs/qshift/.github/workflows/tracker.yml@refs/heads/main";

/** checks that a tracker result comes from trackerWorkflow on a GitHub-hosted machine; returns the token's jti and exp */
export async function verifyTrackerToken(env: Env, token: string, now = Date.now()): Promise<Pick<GitHubRun, "jti" | "exp">> {
  const s = await readGitHubToken(env, token, now);
  if (s("job_workflow_ref") !== trackerWorkflow) throw new GitHubTokenError("the result was not made by the tracker workflow");
  if (s("runner_environment") !== "github-hosted") throw new GitHubTokenError("the scan did not run on a GitHub-hosted machine");
  if (!["schedule", "workflow_dispatch"].includes(s("event_name"))) throw new GitHubTokenError("only scheduled and manual tracker runs are taken");
  if (!s("jti")) throw new GitHubTokenError("the GitHub token has no jti");
  return { jti: s("jti"), exp: Number(s("exp")) };
}

/** a token counts once: a second upload with it is refused */
export async function useTokenOnce(env: Env, run: Pick<GitHubRun, "jti" | "exp">, now = Date.now()): Promise<boolean> {
  await env.DB.prepare("DELETE FROM github_tokens WHERE exp < ?").bind(Math.floor(now / 1000) - 3600).run();
  const r = await env.DB.prepare("INSERT OR IGNORE INTO github_tokens (jti, exp) VALUES (?, ?)").bind(run.jti, run.exp).run();
  return (r.meta.changes ?? 0) === 1;
}
