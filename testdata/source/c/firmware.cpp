#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/mlkem.h>
#include <mbedtls/ecdsa.h>
#include <sodium.h>

void sign_update(RsaKey *key, WC_RNG *rng, MlKemKey *kem, dilithium_key *dk)
{
    wc_MakeRsaKey(key, 2048, WC_RSA_EXPONENT, rng);
    wc_InitSha(&sha);
    wc_MlKemKey_Init(kem, WC_ML_KEM_768, NULL, INVALID_DEVID);
    wc_dilithium_set_level(dk, 5);
    mbedtls_ecdsa_genkey(&ctx, MBEDTLS_ECP_DP_SECP256R1, rng_fn, rng);
    crypto_sign_keypair(pk, sk);
    crypto_secretbox_easy(c, m, mlen, n, k);
}
