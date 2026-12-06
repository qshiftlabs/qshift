//TLS 1.3 first-flight sizes for classic and post-quantum key exchange and certificates.
//Shared by the server (static tables on /tools/handshake-size) and the browser (the live form).
//Sizes from FIPS 203, 204, 205, draft-ietf-tls-ecdhe-mlkem and the Falcon submission; the
//message framing is a typical one, so totals are close estimates, not exact for every server.

/** key share bytes the client sends and the server answers with */
export const kems = [
  { id: "x25519", name: "X25519", client: 32, server: 32, pq: false },
  { id: "p256", name: "secp256r1 (P-256)", client: 65, server: 65, pq: false },
  { id: "p384", name: "secp384r1 (P-384)", client: 97, server: 97, pq: false },
  { id: "x25519mlkem768", name: "X25519MLKEM768", client: 1216, server: 1120, pq: true },
  { id: "p256mlkem768", name: "SecP256r1MLKEM768", client: 1249, server: 1153, pq: true },
  { id: "p384mlkem1024", name: "SecP384r1MLKEM1024", client: 1665, server: 1665, pq: true },
  { id: "mlkem512", name: "ML-KEM-512", client: 800, server: 768, pq: true },
  { id: "mlkem768", name: "ML-KEM-768", client: 1184, server: 1088, pq: true },
  { id: "mlkem1024", name: "ML-KEM-1024", client: 1568, server: 1568, pq: true },
];

/** spki = public key as it sits in a certificate (DER SubjectPublicKeyInfo), sig = one signature */
export const sigs = [
  { id: "rsa2048", name: "RSA-2048", spki: 294, sig: 256, pq: false },
  { id: "rsa3072", name: "RSA-3072", spki: 422, sig: 384, pq: false },
  { id: "rsa4096", name: "RSA-4096", spki: 550, sig: 512, pq: false },
  { id: "p256", name: "ECDSA P-256", spki: 91, sig: 72, pq: false },
  { id: "p384", name: "ECDSA P-384", spki: 120, sig: 104, pq: false },
  { id: "ed25519", name: "Ed25519", spki: 44, sig: 64, pq: false },
  { id: "mldsa44", name: "ML-DSA-44", spki: 1334, sig: 2420, pq: true },
  { id: "mldsa65", name: "ML-DSA-65", spki: 1974, sig: 3309, pq: true },
  { id: "mldsa87", name: "ML-DSA-87", spki: 2614, sig: 4627, pq: true },
  { id: "slh128s", name: "SLH-DSA-SHA2-128s", spki: 50, sig: 7856, pq: true },
  { id: "slh128f", name: "SLH-DSA-SHA2-128f", spki: 50, sig: 17088, pq: true },
  { id: "slh192s", name: "SLH-DSA-SHA2-192s", spki: 66, sig: 16224, pq: true },
  { id: "slh256s", name: "SLH-DSA-SHA2-256s", spki: 82, sig: 29792, pq: true },
  { id: "falcon512", name: "Falcon-512 (FN-DSA, not final yet)", spki: 919, sig: 666, pq: true },
  { id: "falcon1024", name: "Falcon-1024 (FN-DSA, not final yet)", spki: 1815, sig: 1280, pq: true },
];

/** one TCP segment payload, the usual initial window (RFC 6928) and the larger one many CDNs use */
export const mss = 1460;
export const iw10 = 10 * mss;
export const iw20 = 20 * mss;
/** QUIC: a server may send 3x what it got from an unvalidated client (RFC 9000 8.1); Initial packets are padded to 1200 */
export const quicMinDatagram = 1200;
export const quicFactor = 3;
const quicPayload = 1150;

const certFields = { leaf: 420, ca: 340 };
const sctBytes = 119;
const ocspBase = 310;
const recordMax = 16384;
const recordOverhead = 22;

export const defaults = { kem: "x25519mlkem768", fallbackShare: false, clientBase: 512, leaf: "p256", ca: "rsa2048", depth: 2, scts: 2, ocsp: false };

/** presets for the comparison table */
export const presets = [
  { name: "Classic today", kem: "x25519", leaf: "p256", ca: "rsa2048" },
  { name: "Hybrid key exchange, classic certificates", kem: "x25519mlkem768", leaf: "p256", ca: "rsa2048" },
  { name: "Hybrid key exchange, ML-DSA-44 chain", kem: "x25519mlkem768", leaf: "mldsa44", ca: "mldsa44" },
  { name: "Hybrid key exchange, ML-DSA-65 chain", kem: "x25519mlkem768", leaf: "mldsa65", ca: "mldsa65" },
  { name: "CNSA 2.0: ML-KEM-1024 and ML-DSA-87", kem: "mlkem1024", leaf: "mldsa87", ca: "mldsa87" },
  { name: "SLH-DSA-128s certificate authorities", kem: "x25519mlkem768", leaf: "mldsa44", ca: "slh128s" },
];

const byId = (list, id) => list.find((x) => x.id === id) ?? list[0];

/** bytes of both first flights and how they fit; o takes the fields of defaults */
export function flights(o) {
  const opt = { ...defaults, ...o };
  const kem = byId(kems, opt.kem);
  const leaf = byId(sigs, opt.leaf);
  const ca = byId(sigs, opt.ca);
  const depth = Math.max(1, Math.min(4, Math.round(Number(opt.depth) || 2)));
  const scts = Math.max(0, Math.min(5, Math.round(Number(opt.scts) || 0)));

  const share = kem.client + 4 + (opt.fallbackShare && kem.id !== "x25519" ? 36 : 0);
  const client = Math.max(0, Math.round(Number(opt.clientBase) || 0)) + share;

  const leafCert = certFields.leaf + leaf.spki + ca.sig + scts * sctBytes;
  const caCert = certFields.ca + ca.spki + ca.sig;
  const chain = leafCert + (depth - 1) * caCert;
  const certMsg = 8 + depth * 5 + chain + (opt.ocsp ? ocspBase + ca.sig : 0);
  const serverHello = 94 + kem.server + 4;
  const encrypted = 20 + certMsg + (8 + leaf.sig) + 36;
  const server = serverHello + encrypted + Math.ceil(encrypted / recordMax) * recordOverhead;

  const clientDatagrams = Math.max(1, Math.ceil(client / quicPayload));
  const quicLimit = quicFactor * clientDatagrams * quicMinDatagram;
  const quicServer = server + Math.ceil(server / quicPayload) * 50;

  return {
    kem, leaf, ca, depth,
    client: { bytes: client, keyShare: kem.client, segments: Math.ceil(client / mss) },
    server: {
      bytes: server,
      parts: { serverHello, certificates: certMsg, certificateVerify: 8 + leaf.sig, other: server - serverHello - certMsg - 8 - leaf.sig },
      segments: Math.ceil(server / mss),
      iw10: iw10 - server,
      iw20: iw20 - server,
      quic: quicLimit - quicServer,
      quicLimit,
    },
  };
}

const num = (v) => v.toLocaleString("en-US");
const fitTag = (room, label) => (room >= 0 ? `<span class="tag good">${label}: fits, ${num(room)} B to spare</span>` : `<span class="tag bad">${label}: over by ${num(-room)} B</span>`);
const pct = (v, max) => `${Math.min(100, (v / max) * 100).toFixed(2)}%`;

/** the result block as HTML; only numbers and fixed labels go in, so nothing needs escaping */
export function resultHtml(f) {
  const s = f.server;
  const fits = s.iw10 >= 0;
  const parts = [
    ["ServerHello", s.parts.serverHello, "p1"],
    ["Certificates", s.parts.certificates, "p2"],
    ["CertificateVerify", s.parts.certificateVerify, "p3"],
    ["Rest", s.parts.other, "p4"],
  ];
  //QUIC mark in TLS bytes: the limit less the packet overhead, so the bar and the QUIC tag agree
  const quicMark = s.bytes + s.quic;
  const max = Math.max(s.bytes, iw20, quicMark) * 1.06;
  const marks = [
    ["IW10", iw10],
    ["IW20", iw20],
    ["QUIC 3x", quicMark],
  ];
  return `<dl class="figs c2"><div><dt>client first flight</dt><dd>${num(f.client.bytes)}<small>B, ${f.client.segments} TCP ${f.client.segments === 1 ? "segment" : "segments"}</small></dd></div><div><dt>server first flight</dt><dd class="${fits ? "good" : "bad"}">${num(s.bytes)}<small>B, ${s.segments} ${s.segments === 1 ? "segment" : "segments"}</small></dd></div></dl>
<p class="hs-verdict ${fits ? "good" : "bad"}">${fits ? "Fits in the first round trip on TCP." : `Needs an extra round trip on TCP: ${num(-s.iw10)} B over the usual first window.`}</p>
<div class="hs-ruler" role="img" aria-label="Server first flight ${num(s.bytes)} bytes against the TCP windows of ${num(iw10)} and ${num(iw20)} bytes and the QUIC limit of ${num(quicMark)} TLS bytes">
  <div class="hs-track">${parts.map(([, v, c]) => `<i class="${c}" style="width:${pct(v, max)}"></i>`).join("")}</div>
  ${marks.map(([l, v]) => `<span class="hs-mark${v / max > 0.8 ? " end" : ""}" style="left:${pct(v, max)}"><b>${l}</b>${num(v)}</span>`).join("")}
</div>
<ul class="hs-legend">${parts.map(([l, v, c]) => `<li><i class="${c}"></i>${l} <span>${num(v)} B</span></li>`).join("")}</ul>
<p class="hs-tags">${fitTag(s.iw10, "TCP IW10")} ${fitTag(s.iw20, "TCP IW20")} ${fitTag(s.quic, "QUIC")}</p>`;
}
