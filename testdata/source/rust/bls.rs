use blst::min_pk::{AggregateSignature, SecretKey};

fn sign(ikm: &[u8], msg: &[u8]) {
    let sk = blst::min_pk::SecretKey::key_gen(ikm, &[]).unwrap();
    let sig = sk.sign(msg, b"DST", &[]);
    let agg = AggregateSignature::aggregate(&[&sig], true).unwrap();
    let _ = agg;
}
