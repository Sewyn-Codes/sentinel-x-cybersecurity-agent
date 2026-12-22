import hashlib
from Crypto.Cipher import AES
import random

SECRET_KEY = "hardcoded-lab-key-do-not-use-prod"

def encrypt_blob(data: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)

def token_gen() -> int:
    return random.randint(100000, 999999)

def legacy_digest(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
