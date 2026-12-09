import electrum_ecc as ecc
from eth_account import Account
from ecdsa import SigningKey, SECP256k1

def sign_all(secret, tx, msg):
    key = ecc.ECPrivkey(secret)
    sig = key.ecdsa_sign(msg)
    acct = Account.from_key(secret)
    raw = acct.sign_transaction(tx)
    sk = SigningKey.generate(curve=SECP256k1)
    return sig, raw, sk
