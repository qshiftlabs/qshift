//writes ../testdata/attest/web-signed.json and web-revoked.json: a statement and a cancellation list signed by src/lib/attest.ts with the public test seed (bytes 0..31),
//which the Go tests in internal/attest must accept. Run: npx tsx scripts/attest-fixture.ts
import { writeFileSync } from "node:fs";
import type { Env } from "../src/env";
import { revocationsType, signRevocations, signStatement, statementType } from "../src/lib/attest";

const seed = Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString("base64");
const env = { SIGNING_KEY: seed, APP_URL: "https://qshiftlabs.com" } as Env;
const at = "2026-12-03T10:00:00.000Z";
const envelope = await signStatement(env, {
  _type: statementType,
  issuer: "QShift Labs",
  subject: { workspace: "acme", repo: "acme/telemetry", commit: "abc123", branch: "main" },
  scan: { id: "scan-1", scannedAt: at, toolVersion: "0.1.0", files: 120, profile: "cnsa2" },
  result: { grade: "C", critical: 2, high: 0, medium: 1, info: 0, ok: 4, suppressed: 0 },
  issuedAt: at,
  expiresAt: "2027-03-03T10:00:00.000Z",
  verifyUrl: "https://qshiftlabs.com/v/acme/acme/telemetry",
  scope: "test",
});
writeFileSync(new URL("../../testdata/attest/web-signed.json", import.meta.url), envelope + "\n");
const list = await signRevocations(env, {
  _type: revocationsType,
  issuer: "QShift Labs",
  issuedAt: at,
  revoked: [{ scan: "scan-1", revokedAt: at }],
});
writeFileSync(new URL("../../testdata/attest/web-revoked.json", import.meta.url), list + "\n");
console.log("written");
