// Fills a test server with demo data through the real sign-in and upload flow.
// usage: node scripts/demo.mjs http://localhost:8787 <dir with <repo>.json files>
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const [base, dir] = process.argv.slice(2);
if (!base || !dir) {
  console.error("usage: node scripts/demo.mjs BASE_URL RESULTS_DIR");
  process.exit(2);
}

async function post(path, body, cookie) {
  return fetch(base + path, {
    method: "POST",
    redirect: "manual",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: base, ...(cookie ? { Cookie: cookie } : {}) },
    body: new URLSearchParams(body),
  });
}

async function login(email) {
  const page = await (await post("/auth/email", { email })).text();
  const token = /token=([A-Za-z0-9_-]+)/.exec(page)?.[1];
  if (!token) throw new Error("no dev sign-in link, is ENVIRONMENT=dev?");
  const r = await post("/auth/email/verify", { token });
  return r.headers.get("set-cookie").split(";")[0];
}

async function key(cookie) {
  const page = await (await post("/app/keys", { label: "Demo" }, cookie)).text();
  return /qsk_[A-Za-z0-9_-]{20,}/.exec(page)[0];
}

async function upload(k, repo, body) {
  const r = await fetch(`${base}/api/v1/scans?repo=${encodeURIComponent(repo)}&branch=main&commit=${Math.random().toString(16).slice(2, 10)}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${k}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(`${repo}: ${r.status} ${await r.text()}`);
  return (await r.json()).grade;
}

const customer = await login("demo-owner@example.com");
await post("/app/settings", { name: "Halvard Systems" }, customer);
const k = await key(customer);
const readyFindings = [];
for (const f of readdirSync(dir).filter((n) => n.endsWith(".json"))) {
  const repo = f.replace(/\.json$/, "");
  const result = JSON.parse(readFileSync(join(dir, f), "utf8"));
  //a few older scans with extra weak findings, so the history line shows progress
  const extra = result.findings.filter((x) => x.level === "critical").slice(0, 1).map((x) => ({ ...x, level: "high", ruleId: x.ruleId + "-old" }));
  for (let i = 3; i > 0; i--) await upload(k, repo, { ...result, findings: [...result.findings, ...Array(i).fill(extra).flat()] });
  console.log(repo, await upload(k, repo, result));
  readyFindings.push(...result.findings.filter((x) => x.level === "ok" || x.level === "medium"));
}
//one repo that already moved to CNSA 2.0, built from the ready findings of the others
console.log("signing-service", await upload(k, "signing-service", { tool: "qshift", version: "dev", filesScanned: 40, rulesLoaded: 56, findings: readyFindings }));
for (const email of ["demo-it@example.com", "demo-dev@example.com", "demo-maintainer@example.com"]) await login(email);
await login("admin@qshift.test");
console.log("demo data ready");
