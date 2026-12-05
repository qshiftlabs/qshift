import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { pae, revocationsPayloadType, revocationsType, type Envelope, type Revocations } from "../src/lib/attest";

//checks a list with the public test key (seed bytes 0..31), the way qshift verify does
export async function verifyRevocations(text: string): Promise<Revocations> {
  const { publicKey } = ml_dsa87.keygen(Uint8Array.from({ length: 32 }, (_, i) => i));
  const e = JSON.parse(text) as Envelope;
  const payload = Uint8Array.from(atob(e.payload), (ch) => ch.charCodeAt(0));
  const sig = Uint8Array.from(atob(e.signatures[0]!.sig), (ch) => ch.charCodeAt(0));
  const ok = ml_dsa87.verify(sig, pae(revocationsPayloadType, payload), publicKey, { context: new TextEncoder().encode("qshift-revocations-v1") });
  if (!ok || e.payloadType !== revocationsPayloadType) throw new Error("bad list signature");
  const list = JSON.parse(new TextDecoder().decode(payload)) as Revocations;
  if (list._type !== revocationsType) throw new Error("bad list type");
  return list;
}
