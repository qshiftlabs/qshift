#same call names as the rules, but from unrelated local helpers, so the import gate keeps them out
from helpers import rsa, md5_like


def run():
    key = rsa.generate_private_key(key_size=2048)
    print(md5_like(key))
