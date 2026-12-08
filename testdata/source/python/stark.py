from starkware.crypto.signature.signature import sign, verify, private_to_stark_key

def sign_it(msg_hash, priv_key):
    r, s = sign(msg_hash, priv_key)
    return verify(msg_hash, r, s, private_to_stark_key(priv_key))
