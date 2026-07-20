import uuid
from Kairos.crypto.symmetric_crypto import SymmetricCrypto
from Kairos.crypto.polynomial import polynomials_over
from hashlib import sha256

def test_encrypt_decrypt():
    key = uuid.uuid4().hex.encode("utf-8")
    plaintext = uuid.uuid4().hex.encode("utf-8")
    ciphertext = SymmetricCrypto.encrypt(key, plaintext)
    plaintext_ = SymmetricCrypto.decrypt(key, ciphertext)
    assert plaintext_ == plaintext

def test_encrypt_decrypt_chosen_key(galois_field):
    t = 10
    poly = polynomials_over(galois_field)
    polynomial = poly.random(t)
    key = sha256(int(polynomial(0)).to_bytes(32, byteorder="big")).digest()
    plaintext = polynomial(1).to_bytes()
    ciphertext = SymmetricCrypto.encrypt(key, plaintext)
    plaintext_ = SymmetricCrypto.decrypt(key, ciphertext)
    assert plaintext_ == plaintext