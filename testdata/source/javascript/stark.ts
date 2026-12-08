import { ec } from "starknet";

const priv = ec.starkCurve.utils.randomPrivateKey();
const pub = ec.starkCurve.getStarkKey(priv);
const sig = ec.starkCurve.sign(hash, priv);
