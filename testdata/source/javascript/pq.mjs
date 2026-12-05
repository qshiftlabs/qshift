import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const a = ml_kem768.keygen();
const b = ml_kem1024.keygen();
const c = ml_dsa87.keygen();
