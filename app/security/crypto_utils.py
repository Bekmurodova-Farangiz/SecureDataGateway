import base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# AES-GCM

def decrypt_aes_gcm(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    decryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(iv, tag),
        backend=default_backend(),
    ).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


def encrypt_aes_gcm(key: bytes, iv: bytes, plaintext: bytes):
    encryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(iv),
        backend=default_backend(),
    ).encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return ciphertext, encryptor.tag

# RSA key wrap (OAEP)

def load_rsa_public_key_pem(pem_str: str):
    return serialization.load_pem_public_key(pem_str.encode("utf-8"))


def load_rsa_private_key_pem(pem_str: str):
    return serialization.load_pem_private_key(pem_str.encode("utf-8"), password=None)


def rsa_encrypt_key_oaep(public_key_pem: str, secret_key: bytes) -> str:
    pub = load_rsa_public_key_pem(public_key_pem)
    wrapped = pub.encrypt(
        secret_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(wrapped).decode("utf-8")


def rsa_decrypt_key_oaep(private_key_pem: str, wrapped_b64: str) -> bytes:
    priv = load_rsa_private_key_pem(private_key_pem)
    wrapped = base64.b64decode(wrapped_b64)
    return priv.decrypt(
        wrapped,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
