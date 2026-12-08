#ifndef NO_CRYPTO_H
#define NO_CRYPTO_H

/* MD5 and RSA named here without any crypto library include: not a finding */
int MD5(const char *s);
void RSA_new(void);

#endif
