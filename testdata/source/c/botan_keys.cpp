#include <botan/rsa.h>
#include <botan/ecdsa.h>
#include <botan/dh.h>
#include <botan/ml_kem.h>
class DH_PrivateKey;

void keys(Botan::RandomNumberGenerator& rng) {
    Botan::RSA_PrivateKey rsa(rng, 2048);
    auto ec = std::make_unique<Botan::ECDSA_PrivateKey>(rng, Botan::EC_Group::from_name("secp256r1"));
    Botan::DH_PrivateKey dh(rng, Botan::DL_Group("modp/ietf/1024"));
    auto h = Botan::HashFunction::create_or_throw("SHA-1");
    auto good = Botan::HashFunction::create("SHA-384");
    Botan::ML_KEM_PrivateKey kem(rng, Botan::ML_KEM_Mode::ML_KEM_768);
    Botan::ML_KEM_PrivateKey kem2(rng, Botan::ML_KEM_Mode::ML_KEM_1024);
}
