use redjubjub::SpendAuth;
use secp256k1::{PublicKey, SecretKey};

fn keys(bytes: &[u8; 32], pk: &[u8], raw: [u8; 64], vk: [u8; 32]) {
    let sk = SecretKey::from_bytes(bytes);
    let pubkey = PublicKey::from_slice(pk);
    let sig = redjubjub::Signature::<SpendAuth>::from(raw);
    let rk = redjubjub::VerificationKey::<SpendAuth>::try_from(vk);
    let _ = (sk, pubkey, sig, rk);
}
