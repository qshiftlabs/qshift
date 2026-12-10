from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

kem = mlkem.MLKEM768PrivateKey.generate()
kem_cnsa = mlkem.MLKEM1024PrivateKey.generate()
sig = mldsa.MLDSA65PrivateKey.generate()
sig_cnsa = mldsa.MLDSA87PrivateKey.generate()
