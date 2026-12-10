#include "mbedtls/lms.h"

int check(const mbedtls_lms_public_t *pub, const unsigned char *msg, size_t len, const unsigned char *sig, size_t sig_len)
{
    return mbedtls_lms_verify(pub, msg, len, sig, sig_len);
}
