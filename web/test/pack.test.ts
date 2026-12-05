import { exports } from "cloudflare:workers";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { cdxPrimitive, nistLevel, planCsv, priorityOf } from "../src/lib/pack";
import { crc32, zip } from "../src/lib/zip";

const base = "http://localhost:8787";
const e = env as unknown as { DB: D1Database };

async function req(path: string, init: RequestInit & { cookie?: string } = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.cookie) headers.set("Cookie", init.cookie);
  if (init.method && init.method !== "GET" && !headers.has("Origin") && !path.startsWith("/api/")) headers.set("Origin", base);
  return (exports as unknown as { default: { fetch: (r: Request) => Promise<Response> } }).default.fetch(new Request(base + path, { ...init, headers, redirect: "manual" }));
}

const form = (o: Record<string, string>) => ({
  method: "POST",
  headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(o).toString(),
});

async function login(email: string): Promise<string> {
  const r = await req("/auth/email", form({ email }));
  const token = /token=([A-Za-z0-9_-]+)/.exec(await r.text())![1]!;
  const v = await req("/auth/email/verify", form({ token }));
  return (v.headers.get("Set-Cookie") ?? "").split(";")[0]!;
}

async function key(cookie: string): Promise<string> {
  const r = await req("/app/keys", { ...form({ label: "pack" }), cookie });
  return /qsk_[A-Za-z0-9_-]{20,}/.exec(await r.text())![0];
}

const upload = (k: string, repo: string, findings: unknown[]) =>
  req(`/api/v1/scans?repo=${encodeURIComponent(repo)}&commit=abc123def456&branch=main`, {
    method: "POST",
    headers: { Authorization: `Bearer ${k}`, "Content-Type": "application/json" },
    body: JSON.stringify({ tool: "qshift", version: "0.2.0", root: ".", filesScanned: 40, rulesLoaded: 200, findings }),
  });

const src = (ruleId: string, level: string, algorithm: string, primitive: string, path: string, line = 1, extra: Record<string, unknown> = {}) => ({
  ruleId,
  kind: "source",
  level,
  algorithm,
  primitive,
  location: { path, line, column: 1 },
  description: `${algorithm} found`,
  fix: `Replace ${algorithm}`,
  ...extra,
});

/** files of a zip made of stored entries */
function unzip(buf: Uint8Array): Map<string, string> {
  const v = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const out = new Map<string, string>();
  let p = 0;
  while (v.getUint32(p, true) === 0x04034b50) {
    const size = v.getUint32(p + 18, true);
    const nameLen = v.getUint16(p + 26, true);
    const name = new TextDecoder().decode(buf.subarray(p + 30, p + 30 + nameLen));
    const data = buf.subarray(p + 30 + nameLen, p + 30 + nameLen + size);
    expect(crc32(data)).toBe(v.getUint32(p + 14, true));
    out.set(name, new TextDecoder("utf-8", { fatal: false, ignoreBOM: true }).decode(data));
    p += 30 + nameLen + size;
  }
  return out;
}

describe("customer pack helpers", () => {
  it("ranks weak today first, then key exchange, then signatures", () => {
    expect(priorityOf({ level: "high", rule_id: "py-hashlib-md5" })).toBe("now");
    expect(priorityOf({ level: "critical", rule_id: "go-ecdh", primitive: "key-agreement" })).toBe("transit");
    expect(priorityOf({ level: "critical", rule_id: "go-rsa", primitive: "signature-or-key-agreement" })).toBe("transit");
    expect(priorityOf({ level: "critical", rule_id: "go-ecdsa-sign", primitive: "signature" })).toBe("signatures");
    expect(priorityOf({ level: "critical", rule_id: "tls-no-pq-kex" })).toBe("transit");
    expect(priorityOf({ level: "critical", rule_id: "cert-key-rsa", waiting_on: "public certificate authorities" })).toBe("waiting");
    expect(priorityOf({ level: "medium", rule_id: "go-aes-128" })).toBe("tidy");
    expect(priorityOf({ level: "ok", rule_id: "go-mlkem" })).toBeNull();
    expect(priorityOf({ level: "info", rule_id: "x" })).toBeNull();
  });

  it("maps primitives and NIST levels like the scanner's CBOM", () => {
    expect(cdxPrimitive("key-agreement", "ECDH")).toBe("key-agree");
    expect(cdxPrimitive("cipher", "RC4")).toBe("stream-cipher");
    expect(cdxPrimitive("cipher", "3DES")).toBe("block-cipher");
    expect(cdxPrimitive("signature-or-kem", "RSA")).toBe("other");
    expect(nistLevel("ML-KEM-1024")).toBe(5);
    expect(nistLevel("RSA-2048")).toBe(0);
    expect(nistLevel("SHA-256")).toBeUndefined();
  });

  it("defuses formulas in the plan CSV", () => {
    const csv = planCsv([{ priority: "now", where: "=HYPERLINK(1)", rule_id: "r", level: "high", algorithm: "MD5", title: "MD5", count: 2, first: "a.py:3", fix: 'say "hi", then go', waiting_on: "" }]);
    expect(csv.split("\r\n")[1]).toBe(`"1. Fix now: weak today","'=HYPERLINK(1)","MD5","r","2","a.py:3","say ""hi"", then go",""`);
  });

  it("writes a zip with correct sizes and checksums", () => {
    expect(crc32(new TextEncoder().encode("hello"))).toBe(0x3610a686);
    const files = unzip(zip([{ name: "a.txt", data: "one" }, { name: "dir/b.json", data: "{}" }]));
    expect([...files.entries()]).toEqual([["a.txt", "one"], ["dir/b.json", "{}"]]);
    expect(() => zip([{ name: "café.txt", data: "" }])).toThrow();
  });
});

describe("customer pack", () => {
  it("is shown to Free workspaces as part of Team, without a download", async () => {
    const cookie = await login("pack-free@example.com");
    const page = await req("/app/pack", { cookie });
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain("Part of Team");
    expect(text).not.toContain("/app/pack.zip");
    const dl = await req("/app/pack.zip", { cookie });
    expect(dl.status).toBe(302);
    expect(dl.headers.get("Location")).toBe("/app/pack");
  });

  it("gives Team a zip with the report, plan, inventory, answers and signed statements", async () => {
    const cookie = await login("pack-team@example.com");
    const ws = (await e.DB.prepare("SELECT w.id, w.slug FROM workspaces w JOIN members m ON m.workspace_id = w.id JOIN users u ON u.id = m.user_id WHERE u.email = ?")
      .bind("pack-team@example.com")
      .first<{ id: string; slug: string }>())!;
    await e.DB.prepare("UPDATE workspaces SET plan = 'team', name = 'Acme <Ltd>' WHERE id = ?").bind(ws.id).run();

    expect((await req("/app/pack", { cookie })).status).toBe(200);
    expect((await req("/app/pack.zip", { cookie })).status).toBe(302);

    const k = await key(cookie);
    expect(
      (
        await upload(k, "acme/shop-api", [
          src("py-hashlib-md5", "high", "MD5", "hash", "app/hash.py", 3),
          src("py-hashlib-md5", "high", "MD5", "hash", "app/other.py", 9),
          src("go-ecdh", "critical", "ECDH", "key-agreement", "net/kex.go", 12),
          src("go-ecdsa-sign", "critical", "ECDSA", "signature", "sign/sign.go", 40),
          src("go-aes-128", "medium", "AES-128", "block-cipher", "store/aes.go", 7),
          src("go-mlkem", "ok", "ML-KEM-1024", "kem", "net/pq.go", 5),
          src("py-hashlib-sha1", "high", "=cmd|' /C calc'!A0", "hash", "=evil.py", 1),
          {
            ruleId: "cert-key-rsa",
            kind: "endpoint",
            level: "critical",
            algorithm: "RSA",
            primitive: "signature",
            location: { endpoint: "shop.example.com:443" },
            description: "certificate key is RSA",
            fix: "wait for the CA",
            waitingOn: "public certificate authorities",
          },
        ])
      ).status,
    ).toBe(201);
    expect((await upload(k, "acme/web", [src("js-rsa", "critical", "RSA", "signature-or-key-agreement", "src/rsa.js", 2, { keySize: 2048 })])).status).toBe(201);

    const page = await (await req("/app/pack", { cookie })).text();
    expect(page).toContain('href="/app/pack.zip"');
    expect(page).toContain("2 repositories");

    const r = await req("/app/pack.zip", { cookie });
    expect(r.status).toBe(200);
    expect(r.headers.get("Content-Type")).toBe("application/zip");
    expect(r.headers.get("Content-Disposition")).toMatch(new RegExp(`qshift-pack-${ws.slug}-\\d{4}-\\d{2}-\\d{2}\\.zip`));
    const files = unzip(new Uint8Array(await r.arrayBuffer()));
    expect([...files.keys()]).toEqual([
      "README.txt",
      "readiness-report.html",
      "migration-plan.csv",
      "crypto-inventory.cdx.json",
      "questionnaire.md",
      "statements/acme_shop-api.json",
      "statements/acme_web.json",
    ]);

    const report = files.get("readiness-report.html")!;
    expect(report).toContain("Acme &lt;Ltd&gt;");
    expect(report).not.toContain("Acme <Ltd>");
    //weak today, then transit, then signatures, then tidy, then waiting
    const order = ["1. Fix now", "2. Protect data in transit", "3. Move signatures", "4. Tidy up", "Waiting on others"].map((t) => report.indexOf(t));
    expect(order.every((n) => n > 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(report).toContain("shop.example.com:443");
    expect(report).not.toMatch(/certified|compliant|quantum.safe|NSA approved/i);

    const csv = files.get("migration-plan.csv")!;
    expect(csv.charCodeAt(0)).toBe(0xfeff);
    const lines = csv.slice(1).trim().split("\r\n");
    expect(lines[0]).toBe('"Priority","Where","Finding","Rule","Places","First place","What to do","Waiting on"');
    expect(lines.find((l) => l.includes("MD5"))).toContain('"2","app/hash.py:3"');
    expect(csv).toContain(`"'=cmd|' /C calc'!A0"`);
    expect(csv).not.toContain("ML-KEM-1024");
    expect(lines.findIndex((l) => l.includes("ECDH"))).toBeLessThan(lines.findIndex((l) => l.includes("ECDSA")));

    const bom = JSON.parse(files.get("crypto-inventory.cdx.json")!) as {
      bomFormat: string;
      specVersion: string;
      metadata: { component: { name: string } };
      components: { name: string; "bom-ref": string; cryptoProperties: { algorithmProperties?: { primitive: string; nistQuantumSecurityLevel?: number } }; evidence: { occurrences: { location: string; line?: number }[] }; properties: { name: string; value: string }[] }[];
    };
    expect(bom.bomFormat).toBe("CycloneDX");
    expect(bom.specVersion).toBe("1.6");
    expect(bom.metadata.component.name).toBe("Acme <Ltd>");
    const md5 = bom.components.find((c) => c.name === "MD5")!;
    expect(md5.evidence.occurrences.map((o) => `${o.location}:${o.line}`)).toEqual(["acme/shop-api/app/hash.py:3", "acme/shop-api/app/other.py:9"]);
    expect(md5.properties).toContainEqual({ name: "qshift:level", value: "high" });
    expect(bom.components.find((c) => c.name === "ML-KEM-1024")!.cryptoProperties.algorithmProperties!.nistQuantumSecurityLevel).toBe(5);
    expect(bom.components.find((c) => c.name === "RSA-2048")!.cryptoProperties.algorithmProperties!.primitive).toBe("other");
    expect(new Set(bom.components.map((c) => c["bom-ref"])).size).toBe(bom.components.length);

    const q = files.get("questionnaire.md")!;
    expect(q).toContain("We scan 2 repositories");
    expect(q).toContain("ECDH");
    expect(q).toContain("public certificate authorities");
    expect(q).toContain("[No servers are watched in this workspace.");
    expect(q).toMatch(/signed by QShift Labs with ML-DSA-87/);
    expect(q).not.toMatch(/certified|compliant|quantum.safe|NSA approved/i);

    const st = JSON.parse(files.get("statements/acme_web.json")!) as { payloadType: string };
    expect(st.payloadType).toBe("application/vnd.qshift.statement+json");

    const audit = await e.DB.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'pack.download' AND target = ?").bind(ws.id).first<{ n: number }>();
    expect(audit?.n).toBe(1);
  });

  it("leaves out cancelled statements", async () => {
    const cookie = await login("pack-cancel@example.com");
    const ws = (await e.DB.prepare("SELECT w.id FROM workspaces w JOIN members m ON m.workspace_id = w.id JOIN users u ON u.id = m.user_id WHERE u.email = ?")
      .bind("pack-cancel@example.com")
      .first<{ id: string }>())!;
    await e.DB.prepare("UPDATE workspaces SET plan = 'team' WHERE id = ?").bind(ws.id).run();
    await upload(await key(cookie), "solo", [src("py-hashlib-md5", "high", "MD5", "hash", "a.py")]);
    await e.DB.prepare("UPDATE scans SET revoked_at = ? WHERE workspace_id = ?").bind(Date.now(), ws.id).run();
    const files = unzip(new Uint8Array(await (await req("/app/pack.zip", { cookie })).arrayBuffer()));
    expect([...files.keys()].some((n) => n.startsWith("statements/"))).toBe(false);
    expect(files.get("questionnaire.md")).toContain("[None of the latest scans has a valid signed statement.");
  });
});
