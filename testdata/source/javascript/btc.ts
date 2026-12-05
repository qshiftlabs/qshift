import { getEccLib } from './ecc_lib.js';
import ECPairFactory from 'ecpair';

const ECPair = ECPairFactory(ecc);
export function tweak(pubkey: Uint8Array, t: Uint8Array) {
  const ecc = getEccLib();
  if (!ecc.isXOnlyPoint(pubkey)) throw new Error('bad key');
  return ecc.xOnlyPointAddTweak(pubkey, t);
}
