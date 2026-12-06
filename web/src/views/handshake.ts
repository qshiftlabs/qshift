import { html, raw } from "hono/html";
import { defaults, flights, iw10, iw20, kems, presets, quicFactor, quicMinDatagram, resultHtml, sigs } from "../../public/js/handshake-calc.js";
import { footer, publicBar } from "./public";
import { page, type H } from "./layout";

const n = (v: number) => v.toLocaleString("en-US");

const options = (list: { id: string; name: string }[], sel: string): H => html`${list.map((x) => html`<option value="${x.id}"${x.id === sel ? html` selected` : ""}>${x.name}</option>`)}`;

export function handshakePage(): H {
  const d = flights(defaults);
  return page(
    "TLS handshake size calculator for post-quantum keys (ML-KEM, ML-DSA, SLH-DSA) - QShift Labs",
    html`${publicBar()}
<main class="wrap os handshake">
  <h1>TLS handshake size with post-quantum keys</h1>
  <p class="lead">Post-quantum keys and signatures are much bigger than the classic ones. Pick a key exchange and certificate algorithms to see how big the first flight of a TLS 1.3 handshake gets, and whether it still fits in one round trip.</p>

  <form class="panel hs-form" data-hs-form>
    <label class="stack">Key exchange<select name="kem">${options(kems, defaults.kem)}</select></label>
    <label class="stack">Server certificate signature<select name="leaf">${options(sigs, defaults.leaf)}</select></label>
    <label class="stack">Certificate authority signature<select name="ca">${options(sigs, defaults.ca)}</select></label>
    <label class="stack">Certificates sent<select name="depth"><option value="1">1, self-signed</option><option value="2" selected>2, server and one intermediate</option><option value="3">3, two intermediates</option><option value="4">4, three intermediates</option></select></label>
    <label class="stack">Certificate Transparency stamps<select name="scts">${[0, 1, 2, 3].map((k) => html`<option value="${k}"${k === defaults.scts ? html` selected` : ""}>${k}</option>`)}</select></label>
    <label class="stack">Rest of the ClientHello (B)<input type="number" name="clientBase" min="100" max="4000" step="1" value="${defaults.clientBase}"></label>
    <label class="hs-check"><input type="checkbox" name="fallbackShare"> Client also sends an X25519 key share</label>
    <label class="hs-check"><input type="checkbox" name="ocsp"> Server staples an OCSP answer</label>
  </form>
  <div class="hs-out" data-hs-out aria-live="polite">${raw(resultHtml(d))}</div>

  <section class="panel">
    <h2>Common setups</h2>
    <p class="small muted">Two certificates sent, two Certificate Transparency stamps, no OCSP.</p>
    <table class="compact hs-table"><thead><tr><th>Setup</th><th class="num">Client</th><th class="num">Server</th><th>One round trip on TCP (IW10)</th></tr></thead><tbody>${presets.map((p) => {
      const f = flights({ ...defaults, kem: p.kem, leaf: p.leaf, ca: p.ca });
      return html`<tr><td><b>${p.name}</b><br><span class="small muted">${f.kem.name}, ${f.leaf.name} server, ${f.ca.name} authority</span></td><td class="num">${n(f.client.bytes)} B</td><td class="num">${n(f.server.bytes)} B</td><td>${f.server.iw10 >= 0 ? html`<span class="tag good">yes</span>` : html`<span class="tag bad">no, ${f.server.segments} segments</span>`}</td></tr>`;
    })}</tbody></table>
  </section>

  <div class="cols even">
    <section class="panel">
      <h2>Key share sizes</h2>
      <table class="compact"><thead><tr><th>Key exchange</th><th class="num">Client</th><th class="num">Server</th></tr></thead><tbody>${kems.map((k) => html`<tr><td>${k.name}${k.pq ? html` <span class="tag good">post-quantum</span>` : ""}</td><td class="num">${n(k.client)}</td><td class="num">${n(k.server)}</td></tr>`)}</tbody></table>
    </section>
    <section class="panel">
      <h2>Signature sizes</h2>
      <table class="compact"><thead><tr><th>Algorithm</th><th class="num">Public key in a certificate</th><th class="num">Signature</th></tr></thead><tbody>${sigs.map((s) => html`<tr><td>${s.name}</td><td class="num">${n(s.spki)}</td><td class="num">${n(s.sig)}</td></tr>`)}</tbody></table>
    </section>
  </div>

  <section class="panel">
    <h2>How it is counted</h2>
    <ul>
      <li>Key and signature sizes come from FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), the hybrid groups of draft-ietf-tls-ecdhe-mlkem and the Falcon submission. RSA and ECDSA signatures are their usual DER sizes.</li>
      <li>The server flight is ServerHello, EncryptedExtensions, Certificate, CertificateVerify and Finished, with typical certificate fields (names, dates, extensions) and record overhead. A real server can be a few hundred bytes off either way; the size of the keys and signatures is what moves the total.</li>
      <li>Each certificate carries its own public key and the signature of the authority above it, so a post-quantum authority adds its signature size once per certificate. The root certificate is not sent.</li>
      <li>IW10 is the initial congestion window of RFC 6928, ${n(iw10)} B: a server flight that fits arrives in one round trip. IW20 (${n(iw20)} B) is a larger window many CDNs use.</li>
      <li>QUIC: before the client's address is validated, a server may send ${quicFactor} times what it received (RFC 9000, section 8.1). Client Initial packets are padded to ${quicMinDatagram} B, so a bigger ClientHello also raises that limit.</li>
      <li>Certificate Transparency stamps and the OCSP answer are counted at today's classic sizes.</li>
    </ul>
    <p>What a real server sends today: <a href="/check">check a server</a>. What your code uses: the free <a href="https://github.com/qshiftlabs/qshift">qshift scanner</a>.</p>
  </section>
</main>
<script type="module" src="/js/handshake.js"></script>
${footer()}`,
    { bodyClass: "site", meta: { path: "/tools/handshake-size", description: "Free calculator: how big a TLS 1.3 handshake gets with ML-KEM key exchange and ML-DSA, SLH-DSA or Falcon certificates, and whether it still fits in one round trip on TCP and QUIC." } },
  );
}
