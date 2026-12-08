from Crypto.Cipher import AES, ARC4, DES3
from Crypto.PublicKey import ECC, RSA

key = RSA.generate(1024)
ecc = ECC.generate(curve="P-256")
cipher = DES3.new(b"0123456789abcdef01234567", DES3.MODE_ECB)
stream = ARC4.new(b"key")
good = AES.new(b"k" * 32, AES.MODE_GCM)
