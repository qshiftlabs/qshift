// Plain-language texts for the free server check: what each finding means for a site owner, and
// how to fix it on the software the server runs. The scanner's own fix texts stay for engineers.
import type { Level } from "./grade";

export interface Plain {
  /** what is wrong, in everyday words */
  title: string;
  /** what it means for the owner and who should care */
  why: string;
}

const certWhy =
  "The certificate proves to visitors that they reached the real site. With current browsers it does not protect the content of the connection (that is the key exchange), so nothing recorded today becomes readable through it. A future quantum computer could forge it, which is why it has to change one day.";

const plain: Record<string, Plain> = {
  "tls-no-pq-kex": {
    title: "Connections are not protected against future quantum computers",
    why: "Someone who records traffic to this server today could decrypt it once a large quantum computer exists. That matters for data that must stay secret for years: logins, personal, health, legal, financial or government data. Current Chrome, Edge, Firefox and Safari already support the protection. The server only has to offer it.",
  },
  "tls-pq-not-preferred": {
    title: "Post-quantum protection is switched on, but browsers do not get it",
    why: "The server accepts post-quantum key exchange, but when a browser offers it together with the classic one, as every current browser does, the server picks the classic one. So visitors' traffic can still be decrypted later by a quantum computer. Usually one setting fixes it: the order of the key exchange groups.",
  },
  "tls-pq-kex-below-cnsa2": {
    title: "Post-quantum protection is on, but not the strength CNSA 2.0 asks for",
    why: "Visitors are protected. CNSA 2.0, the NSA's rule for US national security systems, asks for the stronger ML-KEM-1024. This only matters if you supply those systems or your customers ask for CNSA 2.0.",
  },
  "tls-pq-kex-cnsa2": {
    title: "Post-quantum key exchange at CNSA 2.0 strength",
    why: "The server offers ML-KEM-1024, the key exchange CNSA 2.0 asks for.",
  },
  "tls-rsa-kex": {
    title: "An old kind of key exchange is still allowed",
    why: "Current browsers never use it. Only very old clients do, and their connections could be decrypted later by a quantum computer, or by anyone who gets the certificate's key. Turning it off costs nothing for normal visitors.",
  },
  "tls-weak-cipher": {
    title: "Broken encryption (RC4, 3DES or similar) is still allowed",
    why: "These ciphers can be attacked today, without any quantum computer. Current browsers never pick them, so turning them off breaks almost nobody, while leaving them on fails security questionnaires and checks like this one.",
  },
  "tls-old-version": {
    title: "Old, broken TLS versions are still accepted",
    why: "TLS 1.0 and 1.1 have known weaknesses. Browsers stopped using them in 2020, so turning them off breaks almost nobody. While they are on, security questionnaires and checks like this one fail.",
  },
  "tls-no-tls13": {
    title: "The server does not speak TLS 1.3",
    why: "TLS 1.3 is the current version, used by every modern browser. Post-quantum protection exists only in TLS 1.3, so nothing else can be fixed before it is on.",
  },
  "cert-key-rsa": { title: "The certificate uses RSA", why: certWhy },
  "cert-key-ecc": { title: "The certificate uses an elliptic-curve key", why: certWhy },
  "cert-key-mldsa-cnsa2": { title: "The certificate uses ML-DSA-87", why: "A post-quantum certificate at CNSA 2.0 strength." },
  "cert-key-mldsa-below-cnsa2": { title: "Post-quantum certificate, below CNSA 2.0 strength", why: "The certificate is post-quantum. CNSA 2.0 asks for ML-DSA-87." },
  "cert-ca-p256-chrome": {
    title: "The certificate comes from a CA whose key Chrome stops trusting on 2027-03-15",
    why: "Chrome stops trusting certificate authorities with an ECDSA P-256 key on 2027-03-15 and then shows visitors a full-page warning. A certificate from a CA with a P-384 or RSA key fixes it.",
  },
  "cert-sig-weak-hash": {
    title: "The certificate is signed with an old hash that can be forged today",
    why: "An attacker could make a fake certificate that looks the same. Browsers already distrust these.",
  },
  "cert-expired": { title: "The certificate has expired", why: "Browsers show visitors a warning page instead of the site." },
  "tls-server-end-of-support": {
    title: "The server says it runs an OpenSSL version that no longer gets security fixes",
    why: "OpenSSL does the encryption for the web server. Flaws found in an unsupported version stay open. The supported versions are also the ones that bring post-quantum protection. Some Linux distributions patch their own older builds for longer, so check with whoever runs the server.",
  },
  "cert-expires-soon": { title: "The certificate expires soon", why: "If it is not renewed in time, browsers will show visitors a warning page." },
  "ssh-no-pq-kex": {
    title: "SSH sessions are not protected against future quantum computers",
    why: "Someone who records SSH sessions to this server today (admin logins, file transfers) could decrypt them once a large quantum computer exists.",
  },
  "ssh-pq-kex-below-cnsa2": {
    title: "Post-quantum SSH is on, but not the strength CNSA 2.0 asks for",
    why: "Sessions are protected. CNSA 2.0 asks for ML-KEM-1024, which OpenSSH does not offer yet. This only matters if you supply US national security systems.",
  },
  "ssh-pq-kex-cnsa2": { title: "Post-quantum SSH at CNSA 2.0 strength", why: "The server offers ML-KEM-1024 key exchange." },
  "ssh-hostkey-classic": {
    title: "The SSH host keys are not post-quantum",
    why: "The host key proves to users that they reached the right server. It does not protect the content of sessions, so nothing recorded today becomes readable through it.",
  },
  "ssh-weak-kex": { title: "SSH still allows weak key exchange", why: "SHA-1 and 1024-bit Diffie-Hellman are weak today, without any quantum computer." },
  "ssh-weak-hostkey-alg": { title: "SSH still allows SHA-1 or DSA host key signatures", why: "These signatures are weak today. Current SSH clients do not need them." },
  "ssh-weak-cipher": { title: "SSH still allows weak ciphers", why: "These ciphers are broken or deprecated today." },
  "ssh-weak-mac": { title: "SSH still allows MD5 integrity checks", why: "MD5 is broken today." },
  "ssh-legacy-mac": {
    title: "SSH still allows older integrity checks",
    why: "Not broken today, but below what CNSA 2.0 asks for. Current SSH clients do not need them.",
  },
};

export function plainFor(ruleId: string, description: string): Plain {
  return plain[ruleId] ?? { title: description, why: "" };
}

export type Bucket = "fix" | "look" | "wait" | "good";

/** where a finding goes on the check page; levels are already set for the profile */
export function bucketOf(f: { level: Level; waitingOn: string }): Bucket {
  if (f.waitingOn && f.level === "critical") return "wait";
  if (f.level === "critical" || f.level === "high") return "fix";
  if (f.level === "ok") return "good";
  return "look";
}

export const bucketText: Record<Bucket, { title: string; intro: string; tile: string }> = {
  fix: { title: "Fix now", intro: "These lower the grade, and you can fix them today.", tile: "fix now" },
  look: { title: "Worth a look", intro: "Fine for most sites, and they do not lower the grade below A unless there are many. Worth doing when you change the settings anyway.", tile: "worth a look" },
  wait: {
    title: "Nothing to do yet",
    intro: "Quantum-vulnerable, but nobody can fix them yet: the rest of the internet has to move first. They do not lower the grade.",
    tile: "nothing to do yet",
  },
  good: { title: "Already good", intro: "", tile: "already good" },
};

export interface Step {
  text: string;
  code?: string;
}

export interface Setup {
  /** the software or service answering, as read from the server, or "" when it did not say */
  detected: string;
  /** set when a CDN or hosting platform answers: the settings are on its side */
  platform: string;
  platformSteps: Step[];
  /** message to send a hosting company, or null when the site is behind a CDN */
  hostMessage: string | null;
  ownTitle: string;
  ownSteps: Step[];
  /** Cloudflare as an easy way for small sites; false when already behind a CDN */
  cloudflare: boolean;
}

const cdns = new Set(["cloudflare", "cloudfront", "akamai", "fastly", "azure", "google", "vercel", "netlify", "github"]);

/** what to ask a hosting company for each fixable finding */
const askHost: Record<string, string> = {
  "tls-no-pq-kex":
    "turn on post-quantum key exchange (X25519MLKEM768) for HTTPS. It comes with OpenSSL 3.5 or newer and is on by default there, unless the server configuration sets its own list of groups (curves).",
  "tls-pq-not-preferred": "put X25519MLKEM768 first in the server's list of key exchange groups (curves), so browsers that offer it get it.",
  "tls-no-tls13": "turn on TLS 1.3.",
  "tls-old-version": "turn off TLS 1.0 and TLS 1.1 and keep TLS 1.2 and TLS 1.3.",
  "tls-rsa-kex": "turn off the cipher suites with RSA key exchange (TLS_RSA_*) and keep the ECDHE ones.",
  "tls-weak-cipher": "turn off the RC4, 3DES, DES, export and NULL cipher suites and keep only AES-GCM and ChaCha20.",
  "cert-sig-weak-hash": "replace the certificate with one signed with SHA-256.",
  "cert-expired": "renew the certificate.",
  "cert-ca-p256-chrome": "get a certificate from a CA with a P-384 or RSA key before 2027-03-15.",
  "tls-server-end-of-support": "update OpenSSL on the server to a supported version (3.5 LTS or newer) and hide version numbers from the Server header.",
};

/** rules the guide has steps for, in the order to do them */
const tlsOrder = ["tls-no-tls13", "tls-no-pq-kex", "tls-pq-not-preferred", "tls-old-version", "tls-weak-cipher", "tls-rsa-kex", "cert-sig-weak-hash", "cert-expired", "cert-ca-p256-chrome", "tls-server-end-of-support"];

function tlsSteps(platform: string, rules: Set<string>): { title: string; steps: Step[] } {
  const has = (r: string) => rules.has(r);
  const pq = has("tls-no-pq-kex") || has("tls-no-tls13");
  const first = !pq && has("tls-pq-not-preferred");
  const ciphers = has("tls-rsa-kex") || has("tls-weak-cipher");
  const cert = has("cert-sig-weak-hash") || has("cert-expired") || has("cert-ca-p256-chrome");
  const certStep: Step = { text: "Get a new certificate from your certificate provider. With Let's Encrypt (certbot or your control panel) renewal is automatic and free." };
  const s: Step[] = [];
  if (has("tls-server-end-of-support") && !pq) {
    s.push({ text: "Update the server's OpenSSL to a supported version, 3.5 LTS or newer: usually by updating the operating system (Ubuntu 26.04 and Debian 13 come with OpenSSL 3.5). Then hide version numbers from the Server header (Apache: ServerTokens Prod; nginx: server_tokens off)." });
  }
  switch (platform) {
    case "nginx":
      if (pq) {
        s.push({ text: "Check which OpenSSL nginx uses. Post-quantum key exchange needs OpenSSL 3.5 or newer.", code: "nginx -V 2>&1 | grep -i openssl" });
        s.push({ text: "If it is older, upgrade the system or the nginx package. Ubuntu 26.04 and Debian 13 come with OpenSSL 3.5." });
        s.push({ text: "Look for an ssl_ecdh_curve line in your nginx config. Without one, OpenSSL 3.5 already offers X25519MLKEM768. If there is one, put X25519MLKEM768 first:", code: "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;" });
      }
      if (first) s.push({ text: "Find the ssl_ecdh_curve line in your nginx config and put X25519MLKEM768 first, or remove the line so OpenSSL's own order applies:", code: "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;" });
      if (has("tls-old-version") || has("tls-no-tls13")) s.push({ text: "Allow only TLS 1.2 and 1.3:", code: "ssl_protocols TLSv1.2 TLSv1.3;" });
      if (ciphers) s.push({ text: "Keep only cipher suites with ECDHE key exchange and AES-GCM or ChaCha20:", code: "ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;" });
      if (cert) s.push(certStep);
      s.push({ text: "Test the config, reload nginx, then check again on this page:", code: "nginx -t && systemctl reload nginx" });
      return { title: "nginx", steps: s };
    case "apache":
      if (pq) {
        s.push({ text: "Check the OpenSSL version on the server. Post-quantum key exchange needs OpenSSL 3.5 or newer.", code: "openssl version" });
        s.push({ text: "If it is older, upgrade the system. Ubuntu 26.04 and Debian 13 come with OpenSSL 3.5." });
        s.push({ text: "Look for SSLOpenSSLConfCmd Curves or Groups lines in your Apache config. Without one, OpenSSL 3.5 already offers X25519MLKEM768. If there is one, put X25519MLKEM768 first:", code: "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1" });
      }
      if (first) s.push({ text: "Find the SSLOpenSSLConfCmd Curves or Groups line in your Apache config and put X25519MLKEM768 first, or remove it so OpenSSL's own order applies:", code: "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1" });
      if (has("tls-old-version") || has("tls-no-tls13")) s.push({ text: "Allow only TLS 1.2 and 1.3:", code: "SSLProtocol -all +TLSv1.2 +TLSv1.3" });
      if (ciphers) s.push({ text: "Keep only cipher suites with ECDHE key exchange and AES-GCM or ChaCha20:", code: "SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20" });
      if (cert) s.push(certStep);
      s.push({ text: "Test the config, reload Apache (httpd on Red Hat systems), then check again on this page:", code: "apachectl configtest && systemctl reload apache2" });
      return { title: "Apache", steps: s };
    case "caddy":
      if (pq) s.push({ text: "Update Caddy to 2.10 or newer: it offers X25519MLKEM768 by default. Install it from Caddy's official package repository, since some Linux distributions ship much older versions." });
      s.push({ text: "Remove any protocols, ciphers and curves lines from the tls blocks of your Caddyfile. Caddy's defaults already do the right thing." });
      if (cert) s.push(certStep);
      s.push({ text: "Reload Caddy, then check again on this page:", code: "systemctl reload caddy" });
      return { title: "Caddy", steps: s };
    case "haproxy":
      if (pq) {
        s.push({ text: "Check which OpenSSL HAProxy uses. Post-quantum key exchange needs OpenSSL 3.5 or newer.", code: "haproxy -vv | grep -i openssl" });
        s.push({ text: "In the global section, offer X25519MLKEM768 first:", code: "ssl-default-bind-curves X25519MLKEM768:X25519:P-256" });
      }
      if (first) s.push({ text: "In the global section, put X25519MLKEM768 first in the curves list:", code: "ssl-default-bind-curves X25519MLKEM768:X25519:P-256" });
      if (has("tls-old-version") || has("tls-no-tls13")) s.push({ text: "Allow only TLS 1.2 and newer:", code: "ssl-default-bind-options ssl-min-ver TLSv1.2" });
      if (ciphers) s.push({ text: "Keep only cipher suites with ECDHE key exchange and AES-GCM or ChaCha20:", code: "ssl-default-bind-ciphers ECDHE+AESGCM:ECDHE+CHACHA20" });
      if (cert) s.push(certStep);
      s.push({ text: "Check the config, reload HAProxy, then check again on this page:", code: "haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy" });
      return { title: "HAProxy", steps: s };
    case "iis":
      if (pq) s.push({ text: "Windows itself decides which key exchange IIS offers. Check Microsoft's documentation for post-quantum (ML-KEM) TLS on your Windows Server version. Until Windows offers it, a reverse proxy or CDN in front of IIS can offer it to visitors." });
      if (has("tls-old-version") || ciphers) s.push({ text: "Turn off TLS 1.0, TLS 1.1, the cipher suites without ECDHE (names starting with TLS_RSA_) and the ones with RC4, 3DES or DES. The free tool IIS Crypto does it with a few clicks. Restart Windows afterwards." });
      if (cert) s.push(certStep);
      s.push({ text: "Then check again on this page." });
      return { title: "Windows and IIS", steps: s };
  }
  if (first) s.push({ text: "The server's configuration lists the key exchange groups (curves) with a classic one first. Put X25519MLKEM768 first, or remove the list so the TLS library's own order applies." });
  if (pq) s.push({ text: "The TLS library of the server software decides this. OpenSSL 3.5 or newer, BoringSSL and Go 1.24 or newer offer X25519MLKEM768, usually by default, unless your configuration sets its own list of groups (curves). Update the software, and if your configuration lists groups, put X25519MLKEM768 first." });
  if (has("tls-old-version") || has("tls-no-tls13")) s.push({ text: "Set the lowest allowed TLS version to 1.2 in the server's TLS settings." });
  if (ciphers) s.push({ text: "Remove the cipher suites without ECDHE (names starting with TLS_RSA_, or AES128-GCM-SHA256 and similar in OpenSSL names) and the ones with RC4, 3DES or DES from the cipher list." });
  if (cert) s.push(certStep);
  s.push({ text: "Then check again on this page." });
  return { title: "your server", steps: s };
}

function cdnSteps(platform: string, name: string, rules: Set<string>): Step[] {
  const s: Step[] = [];
  //rules a step below already covers; the rest go to the provider's support
  const covered = new Set<string>();
  if (platform === "cloudflare") {
    if (rules.has("tls-old-version")) s.push({ text: "In the Cloudflare dashboard, open SSL/TLS, then Edge Certificates, and set Minimum TLS Version to TLS 1.2." });
    if (rules.has("tls-no-tls13")) s.push({ text: "In the same place, switch TLS 1.3 on." });
    if (rules.has("tls-no-pq-kex")) s.push({ text: "Cloudflare normally offers post-quantum key exchange to every visitor. If it is missing here, ask Cloudflare support and link this result." });
    ["tls-old-version", "tls-no-tls13", "tls-no-pq-kex"].forEach((r) => covered.add(r));
  } else if (platform === "cloudfront" && (rules.has("tls-old-version") || rules.has("tls-no-tls13"))) {
    s.push({ text: "In the CloudFront distribution settings, choose a security policy of TLSv1.2_2021 or newer." });
    ["tls-old-version", "tls-no-tls13"].forEach((r) => covered.add(r));
  }
  if (tlsOrder.some((r) => rules.has(r) && !covered.has(r))) {
    s.push({ text: `${s.length ? "For the rest, look" : "Look"} in the documentation of ${name} for its TLS settings (minimum version, cipher suites, post-quantum or ML-KEM key exchange), or ask the support of ${name} and link this result.` });
  }
  s.push({ text: "Then check again on this page." });
  return s;
}

/** the "How to fix it" panel for fixable server findings, or null when there is nothing to fix */
export function setupFor(o: { host: string; ssh: boolean; rules: string[]; platform: string; platformName: string; server: string; resultUrl: string }): Setup | null {
  const rules = new Set(o.rules);
  if (o.ssh) {
    if (!sshOrder.some((r) => rules.has(r))) return null;
    return {
      detected: o.server,
      platform: "",
      platformSteps: [],
      hostMessage: null,
      ownTitle: "OpenSSH",
      ownSteps: sshSteps(o.server, rules),
      cloudflare: false,
    };
  }
  const known = tlsOrder.filter((r) => rules.has(r));
  if (!known.length) return null;
  const isCdn = cdns.has(o.platform);
  const own = tlsSteps(o.platform, rules);
  return {
    detected: o.platformName || o.server,
    platform: isCdn ? o.platformName : "",
    platformSteps: isCdn ? cdnSteps(o.platform, o.platformName, rules) : [],
    hostMessage: isCdn ? null : hostMessage(o.host, known, o.resultUrl),
    ownTitle: own.title,
    ownSteps: own.steps,
    cloudflare: !isCdn,
  };
}

function hostMessage(host: string, rules: string[], url: string): string {
  const asks = rules.map((r) => `- ${askHost[r]}`).join("\n");
  return `Hello,

a check of ${host} shows some HTTPS settings we would like changed. Could you please:

${asks}

The full result is here: ${url}

Thank you.`;
}

const sshOrder = ["ssh-no-pq-kex", "ssh-weak-kex", "ssh-weak-hostkey-alg", "ssh-weak-cipher", "ssh-weak-mac", "ssh-legacy-mac"];

/** OpenSSH version from a banner such as SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13, as major * 100 + minor */
export function opensshVersion(banner: string): number | null {
  const m = /OpenSSH_(\d+)\.(\d+)/.exec(banner);
  return m ? Number(m[1]) * 100 + Number(m[2]) : null;
}

function sshSteps(banner: string, rules: Set<string>): Step[] {
  const s: Step[] = [];
  const v = opensshVersion(banner);
  if (rules.has("ssh-no-pq-kex")) {
    if (v !== null && v < 909) s.push({ text: `This server runs OpenSSH ${banner.replace(/^(SSH-2\.0-)?OpenSSH_/, "").split(" ")[0]}. Upgrade to OpenSSH 10 or newer (Ubuntu 26.04 and Debian 13 ship it): post-quantum key exchange is then on by default.` });
    else s.push({ text: "Upgrade the SSH server to OpenSSH 10 or newer (Ubuntu 26.04 and Debian 13 ship it): post-quantum key exchange is then on by default." });
    s.push({ text: "If sshd_config has a KexAlgorithms line, put mlkem768x25519-sha256 first in it, or remove the line so the defaults apply. This shows what the server uses:", code: "sshd -T | grep -i kexalgorithms" });
  }
  const remove: string[] = [];
  if (rules.has("ssh-weak-kex")) remove.push("SHA-1 key exchange (names with sha1) from KexAlgorithms");
  if (rules.has("ssh-weak-hostkey-alg")) remove.push("ssh-rsa and ssh-dss from HostKeyAlgorithms");
  if (rules.has("ssh-weak-cipher")) remove.push("3des, arcfour, blowfish and cbc ciphers from Ciphers");
  if (rules.has("ssh-weak-mac")) remove.push("hmac-md5 MACs from MACs");
  if (remove.length) s.push({ text: `In sshd_config, remove ${remove.join("; ")}. Current OpenSSH defaults do not include them, so removing the custom lines also works.` });
  if (rules.has("ssh-legacy-mac")) s.push({ text: "Allow only SHA-2 integrity checks in sshd_config:", code: "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com" });
  s.push({ text: "Check the config and restart SSH (the service is sshd on Red Hat systems). Keep your current session open until a new login works:", code: "sshd -t && systemctl restart ssh" });
  s.push({ text: "Then check again on this page." });
  return s;
}
