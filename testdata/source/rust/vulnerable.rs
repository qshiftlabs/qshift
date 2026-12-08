use rsa::{RsaPrivateKey, Pkcs1v15Sign};
use p256::ecdsa::SigningKey;
use ed25519_dalek::SigningKey as EdKey;
use md5::{Md5, Digest};
use sha1::Sha1;
use openssl::ssl::{SslContext, SslMethod, SslVersion};
use openssl::rsa::Rsa;
use ring::{agreement, signature};
use rustls::crypto::ring as provider;
use jsonwebtoken::{Algorithm, Header};

// RsaPrivateKey::new(&mut rng, 1024) in a comment is not a finding
fn demo() {
    let key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let h = Md5::new();
    let s = Sha1::digest(b"x");
    let r = Rsa::generate(3072).unwrap();
    let mut b = SslContext::builder(SslMethod::tls()).unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1)).unwrap();
    b.set_groups_list("X25519:P-256").unwrap();
    b.set_groups_list("SecP384r1MLKEM1024:X25519MLKEM768").unwrap();
    let k = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).unwrap();
    let header = Header::new(Algorithm::RS256);
    let p = CryptoProvider { kx_groups: vec![kx_group::X25519, kx_group::SECP256R1], ..provider::default_provider() };
    b.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();
}
