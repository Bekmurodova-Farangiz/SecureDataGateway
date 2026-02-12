import json
import base64
import os
import uuid
from datetime import datetime, timezone, timedelta
import requests
import jwt

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

from app.security.crypto_utils import rsa_encrypt_key_oaep

SERVER_URL = "http://127.0.0.1:8000/ingest"

JWT_SECRET = "SUPER_SECRET_KEY_CHANGE_ME"
JWT_ALGORITHM = "HS256"

ROLE = "doctor"  # "nurse" -> 403


def load_private_key():
    with open("keys/client_private.pem", "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_certificate():
    with open("keys/client_cert.pem", "r") as f:
        return f.read()


def load_server_public_key_pem():
    with open("keys/server_public.pem", "r") as f:
        return f.read()


def sign_message(private_key, message_bytes: bytes) -> str:
    signature = private_key.sign(
        message_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode("utf-8")


def encrypt_aes_gcm(key: bytes, plaintext: bytes):
    iv = os.urandom(12)
    encryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(iv),
        backend=default_backend(),
    ).encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return iv, ciphertext, encryptor.tag


def generate_jwt():
    payload = {
        "sub": "TrustedClient",
        "role": ROLE,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def main():
    payload = {
        "patient_pseudo_id": "PSEUDO-001",
        "triage_level": 2,
        "ai_risk_score": 0.82,
    }

    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

    aes_key = os.urandom(32)  # AES-256
    iv, ciphertext, tag = encrypt_aes_gcm(aes_key, payload_json)

    encrypted_payload_b64 = base64.b64encode(ciphertext).decode("utf-8")
    iv_b64 = base64.b64encode(iv).decode("utf-8")
    tag_b64 = base64.b64encode(tag).decode("utf-8")

    # Wrapping AES key using server public key
    server_public_pem = load_server_public_key_pem()
    wrapped_aes_key_b64 = rsa_encrypt_key_oaep(server_public_pem, aes_key)

    private_key = load_private_key()
    certificate_pem = load_certificate()

    # Sign encrypted payload
    signature_b64 = sign_message(private_key, encrypted_payload_b64.encode("utf-8"))

    envelope = {
        "encrypted_payload_b64": encrypted_payload_b64,
        "iv_b64": iv_b64,
        "tag_b64": tag_b64,
        "wrapped_aes_key_b64": wrapped_aes_key_b64,
        "signature_b64": signature_b64,
        "certificate_pem": certificate_pem,
        "nonce": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "jwt_token": generate_jwt(),
    }

    r = requests.post(SERVER_URL, json=envelope, timeout=10)
    print("Status:", r.status_code)
    print(r.text)


if __name__ == "__main__":
    main()
