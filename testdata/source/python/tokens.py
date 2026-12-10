import jwt
import rsa

claims = jwt.decode(token, key, algorithms=["none"])
claims = jwt.decode(token, options={"verify_signature": False})
claims = jwt.decode(token, key, algorithms=["EdDSA"])
pub, priv = rsa.newkeys(2048)
sig = rsa.sign(message, priv, "SHA-256")
