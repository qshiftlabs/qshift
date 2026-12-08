#include <openssl/evp.h>

void f(void) { EVP_MD_fetch(NULL, "MD5", NULL); EVP_md5(); }
