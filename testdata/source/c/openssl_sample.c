#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/rsa.h>

// RSA_generate_key(NULL, 512, 3, NULL, NULL) in a comment is not a finding
static void demo(SSL_CTX *ctx)
{
    EVP_PKEY *rsa = EVP_RSA_gen(3072);
    EVP_PKEY *ec = EVP_EC_gen("P-256");
    EVP_PKEY *x = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    DH *dh = DH_new();
    const EVP_MD *md = EVP_sha1();
    const EVP_CIPHER *c = EVP_des_ede3_cbc();
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
    SSL_CTX_set1_groups_list(ctx, "X25519:P-256");
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
    EVP_PKEY *kem = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-1024");
    EVP_PKEY *sig = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
    const EVP_MD *ok = EVP_sha384();
}
