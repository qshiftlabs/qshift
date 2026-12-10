#include <sodium.h>

void kex(unsigned char *pk, unsigned char *sk, unsigned char *ct, unsigned char *ss)
{
    crypto_kem_keypair(pk, sk);
    crypto_kem_mlkem768_enc(ct, ss, pk);
    crypto_pqsign_mldsa44_keypair(pk, sk);
    crypto_scalarmult_curve25519(ss, sk, pk);
    crypto_aead_aes256gcm_encrypt(ct, NULL, ss, 32, NULL, 0, NULL, sk, pk);
}
