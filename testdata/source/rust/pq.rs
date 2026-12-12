use ml_kem::{KemCore, MlKem768, MlKem1024};
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};
use aws_lc_rs::unstable::signature::ML_DSA_65_SIGNING;
use oqs::kem::{Algorithm, Kem};
use pqcrypto_mlkem::mlkem768;
use rustls::crypto::aws_lc_rs::kx_group;

fn demo() {
    let (dk, ek) = MlKem768::generate(&mut rng);
    let (dk2, ek2) = MlKem1024::generate(&mut rng);
    let k = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
    let kem = Kem::new(Algorithm::MlKem1024).unwrap();
    let (pk, sk) = mlkem768::keypair();
    let groups = vec![kx_group::MLKEM1024, kx_group::X25519MLKEM768];
    let hybrid = vec![kx_group::SECP384R1MLKEM1024];
}
