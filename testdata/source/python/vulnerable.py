import hashlib
import ssl

import jwt
from cryptography.hazmat.primitives.asymmetric import dh, ec, ed25519, rsa

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
signer = ed25519.Ed25519PrivateKey.generate()
params = dh.generate_parameters(
    generator=2,
    key_size=3072,
)
digest = hashlib.md5(b"data").hexdigest()
legacy = hashlib.new("sha1", b"data")
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
token = jwt.encode({"sub": "1"}, key, algorithm="RS256")
# rsa.generate_private_key(public_exponent=65537, key_size=1024) in a comment is not reported
etag = hashlib.md5(b"x").hexdigest()  # qshift:ignore py-hashlib-md5 cache key only, not security
# qshift:ignore py-hashlib-sha1 git object ids
oid = hashlib.sha1(b"blob")
good = hashlib.sha384(b"data")
