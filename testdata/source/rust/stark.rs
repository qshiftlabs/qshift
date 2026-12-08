use pathfinder_crypto::signature::ecdsa_sign;
use starknet_crypto::Felt;

fn sign_tx(sk: Felt, hash: Felt) {
    let (r, s) = ecdsa_sign(sk, hash).unwrap();
    let sig = starknet_crypto::sign(&sk, &hash, &k).unwrap();
    let key = SigningKey::from_random();
}
