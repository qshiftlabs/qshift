import { describe, expect, it } from "vitest";
import { bucketOf, opensshVersion, plainFor, setupFor } from "../src/lib/guide";

const base = { host: "example.org", ssh: false, platform: "", platformName: "", server: "", resultUrl: "https://qshiftlabs.com/check/x" };

describe("check page guide", () => {
  it("sorts findings into buckets", () => {
    expect(bucketOf({ level: "critical", waitingOn: "" })).toBe("fix");
    expect(bucketOf({ level: "high", waitingOn: "" })).toBe("fix");
    expect(bucketOf({ level: "critical", waitingOn: "public certificate authorities and browsers" })).toBe("wait");
    //only critical findings can wait
    expect(bucketOf({ level: "high", waitingOn: "anyone" })).toBe("fix");
    expect(bucketOf({ level: "medium", waitingOn: "" })).toBe("look");
    expect(bucketOf({ level: "info", waitingOn: "" })).toBe("look");
    expect(bucketOf({ level: "ok", waitingOn: "" })).toBe("good");
  });

  it("falls back to the finding text for rules without a plain text", () => {
    expect(plainFor("tls-no-pq-kex", "x").title).toContain("future quantum computers");
    expect(plainFor("some-new-rule", "What the scanner said")).toEqual({ title: "What the scanner said", why: "" });
  });

  it("asks to update an OpenSSL without security fixes", () => {
    expect(plainFor("tls-server-end-of-support", "x").title).toContain("no longer gets security fixes");
    const g = setupFor({ ...base, platform: "apache", server: "Apache/2.4.6 OpenSSL/1.0.2k", rules: ["tls-server-end-of-support"] })!;
    expect(g.ownSteps[0]!.text).toContain("OpenSSL to a supported version");
    expect(g.hostMessage).toContain("update OpenSSL on the server");
  });

  it("gives nothing to do when nothing can be fixed", () => {
    expect(setupFor({ ...base, rules: ["tls-pq-kex-below-cnsa2"] })).toBeNull();
    expect(setupFor({ ...base, ssh: true, rules: ["ssh-pq-kex-below-cnsa2"] })).toBeNull();
  });

  it("writes one host message for all fixable settings", () => {
    const s = setupFor({ ...base, rules: ["tls-old-version", "tls-no-pq-kex"] })!;
    expect(s.cloudflare).toBe(true);
    expect(s.hostMessage).toContain("X25519MLKEM768");
    expect(s.hostMessage).toContain("turn off TLS 1.0 and TLS 1.1");
    expect(s.hostMessage).toContain(base.resultUrl);
    //post-quantum first: nothing else matters while the connection is classic
    expect(s.hostMessage!.indexOf("X25519MLKEM768")).toBeLessThan(s.hostMessage!.indexOf("TLS 1.0"));
    expect(s.ownTitle).toBe("your server");
  });

  it("tells a server that accepts post-quantum but picks classic to reorder its groups", () => {
    expect(plainFor("tls-pq-not-preferred", "x").title).toContain("browsers do not get it");
    const n = setupFor({ ...base, rules: ["tls-pq-not-preferred", "tls-pq-kex-below-cnsa2"], platform: "nginx", platformName: "nginx", server: "nginx" })!;
    expect(n.ownSteps.map((x) => x.code ?? "").join("\n")).toContain("ssl_ecdh_curve X25519MLKEM768:X25519");
    expect(n.ownSteps.map((x) => x.text).join(" ")).not.toContain("Check which OpenSSL");
    expect(setupFor({ ...base, rules: ["tls-pq-not-preferred"] })!.hostMessage).toContain("put X25519MLKEM768 first");
  });

  it("gives commands for the software the server runs", () => {
    const n = setupFor({ ...base, rules: ["tls-no-pq-kex", "tls-old-version"], platform: "nginx", platformName: "nginx", server: "nginx" })!;
    const codes = n.ownSteps.map((x) => x.code).filter(Boolean);
    expect(codes).toContain("ssl_protocols TLSv1.2 TLSv1.3;");
    expect(codes).toContain("nginx -t && systemctl reload nginx");
    const a = setupFor({ ...base, rules: ["tls-rsa-kex"], platform: "apache", platformName: "Apache", server: "Apache/2.4" })!;
    expect(a.ownSteps.map((x) => x.code)).toContain("SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20");
    const w = setupFor({ ...base, rules: ["tls-weak-cipher"], platform: "nginx", platformName: "nginx", server: "nginx" })!;
    expect(w.ownSteps.map((x) => x.code)).toContain("ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;");
    expect(setupFor({ ...base, rules: ["tls-weak-cipher"] })!.hostMessage).toContain("RC4, 3DES");
    expect(plainFor("tls-weak-cipher", "x").title).toContain("RC4");
  });

  it("sends CDN sites to the CDN, not to their own server", () => {
    const c = setupFor({ ...base, rules: ["tls-old-version"], platform: "cloudflare", platformName: "Cloudflare", server: "cloudflare" })!;
    expect(c.hostMessage).toBeNull();
    expect(c.cloudflare).toBe(false);
    expect(c.platformSteps[0]!.text).toContain("Minimum TLS Version");
    expect(c.platformSteps.map((x) => x.text).join(" ")).not.toContain("documentation");
    const f = setupFor({ ...base, rules: ["tls-no-pq-kex"], platform: "fastly", platformName: "Fastly", server: "" })!;
    //the only step then has nothing before it to be "the rest" of
    expect(f.platformSteps[0]!.text).toMatch(/^Look in the documentation of Fastly .* ask the support of Fastly/);
  });

  it("reads the OpenSSH version for SSH advice", () => {
    expect(opensshVersion("OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")).toBe(809);
    expect(opensshVersion("OpenSSH_10.2")).toBe(1002);
    expect(opensshVersion("dropbear_2022.83")).toBeNull();
    const s = setupFor({ ...base, ssh: true, rules: ["ssh-no-pq-kex", "ssh-weak-mac"], server: "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10" })!;
    expect(s.ownSteps[0]!.text).toContain("runs OpenSSH 8.9p1");
    expect(s.ownSteps.map((x) => x.text).join(" ")).toContain("hmac-md5");
  });
});
