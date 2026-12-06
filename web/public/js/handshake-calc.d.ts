export interface Kem { id: string; name: string; client: number; server: number; pq: boolean }
export interface Sig { id: string; name: string; spki: number; sig: number; pq: boolean }
export interface Options { kem: string; fallbackShare: boolean; clientBase: number; leaf: string; ca: string; depth: number; scts: number; ocsp: boolean }
export interface Flights {
  kem: Kem;
  leaf: Sig;
  ca: Sig;
  depth: number;
  client: { bytes: number; keyShare: number; segments: number };
  server: {
    bytes: number;
    parts: { serverHello: number; certificates: number; certificateVerify: number; other: number };
    segments: number;
    iw10: number;
    iw20: number;
    quic: number;
    quicLimit: number;
  };
}
export const kems: Kem[];
export const sigs: Sig[];
export const mss: number;
export const iw10: number;
export const iw20: number;
export const quicMinDatagram: number;
export const quicFactor: number;
export const defaults: Options;
export const presets: { name: string; kem: string; leaf: string; ca: string }[];
export function flights(o?: Partial<Options>): Flights;
export function resultHtml(f: Flights): string;
