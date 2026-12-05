use bitcoin::secp256k1::{Secp256k1, SecretKey};

fn sign(msg: &Message) {
    let secp = Secp256k1::signing_only();
    let key = SecretKey::from_slice(&[1u8; 32]).unwrap();
    let sig = secp.sign_ecdsa(msg, &key);
}
