#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

void open_algs(void)
{
    BCryptOpenAlgorithmProvider(&rsa, BCRYPT_RSA_ALGORITHM, NULL, 0);
    BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA1_ALGORITHM, NULL, 0);
    BCryptSetProperty(kem, BCRYPT_PARAMETER_SET_NAME, (PUCHAR)BCRYPT_MLKEM_PARAMETER_SET_1024, 0, 0);
    CryptCreateHash(prov, CALG_MD5, 0, 0, &hash);
    BCryptOpenAlgorithmProvider(&legacy, BCRYPT_MD5_ALGORITHM, NULL, 0); /* qshift:ignore c-cng-weak checksum of a public file */
}

/* provider types and preprocessor checks are not uses */
void rng(void)
{
    CryptAcquireContext(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
#ifdef CALG_3DES_112
#endif
}
