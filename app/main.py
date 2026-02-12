from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import json
import base64
from datetime import datetime, timezone, timedelta

from app.security.signatures import verify_signature, verify_certificate
from app.security.jwt_utils import verify_jwt
from app.security.crypto_utils import decrypt_aes_gcm, rsa_decrypt_key_oaep
from app.database import init_db, SessionLocal, SecurityLog, UsedNonce

app = FastAPI(title="Secure Gateway BEST VERSION", version="10.0")

init_db()

NONCE_TTL_SECONDS = 60  # replay window


class SecureEnvelope(BaseModel):
    encrypted_payload_b64: str
    iv_b64: str
    tag_b64: str
    wrapped_aes_key_b64: str  # AES key wrapped with RSA
    signature_b64: str
    certificate_pem: str
    nonce: str
    timestamp: str
    jwt_token: str


def log_event(subject, role, nonce, status, reason):
    db = SessionLocal()
    db.add(SecurityLog(
        client_subject=subject,
        role=role,
        nonce=nonce,
        status=status,
        reason=reason,
    ))
    db.commit()
    db.close()


def db_nonce_check_and_store(subject: str, nonce: str):
    """
    Returns True if nonce is new and stored successfully.
    Returns False if nonce already exists (replay).
    """
    db = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        db.query(UsedNonce).filter(UsedNonce.expires_at < now).delete()
        db.commit()

        existing = db.query(UsedNonce).filter(UsedNonce.nonce == nonce).first()
        if existing is not None:
            return False

        expires_at = now + timedelta(seconds=NONCE_TTL_SECONDS)
        db.add(UsedNonce(nonce=nonce, subject=subject, expires_at=expires_at))
        db.commit()
        return True
    finally:
        db.close()


@app.get("/")
def home():
    return {"message": "Secure Gateway BEST VERSION running ✅"}


@app.post("/ingest")
def ingest(envelope: SecureEnvelope):

    # 1. JWT Authorization

    try:
        jwt_payload = verify_jwt(envelope.jwt_token)
        role = jwt_payload.get("role")
        subject = jwt_payload.get("sub")
    except Exception:
        log_event("UNKNOWN", "UNKNOWN", envelope.nonce, "FAILURE", "Invalid JWT")
        raise HTTPException(status_code=401, detail="Invalid JWT")

    if role != "doctor":
        log_event(subject, role, envelope.nonce, "FAILURE", "Insufficient role")
        raise HTTPException(status_code=403, detail="Insufficient permissions")

    # 2. Timestamp freshness

    try:
        req_time = datetime.fromisoformat(envelope.timestamp)
    except Exception:
        log_event(subject, role, envelope.nonce, "FAILURE", "Bad timestamp format")
        raise HTTPException(status_code=400, detail="Invalid timestamp format")

    now = datetime.now(timezone.utc)
    if abs((now - req_time).total_seconds()) > NONCE_TTL_SECONDS:
        log_event(subject, role, envelope.nonce, "FAILURE", "Request expired")
        raise HTTPException(status_code=401, detail="Request expired")

    # 3. Replay protection (DB)

    ok_nonce = db_nonce_check_and_store(subject, envelope.nonce)
    if not ok_nonce:
        log_event(subject, role, envelope.nonce, "FAILURE", "Replay detected (nonce reused)")
        raise HTTPException(status_code=401, detail="Replay attack detected")

    # 4. Certificate Verification (PKI)

    with open("keys/ca_cert.pem", "r") as f:
        ca_cert_pem = f.read()

    try:
        client_public_key = verify_certificate(envelope.certificate_pem, ca_cert_pem)
    except Exception:
        log_event(subject, role, envelope.nonce, "FAILURE", "Invalid certificate")
        raise HTTPException(status_code=401, detail="Invalid certificate")

    # 5. Signature Verification (sign encrypted payload)

    message_bytes = envelope.encrypted_payload_b64.encode("utf-8")
    if not verify_signature(client_public_key, message_bytes, envelope.signature_b64):
        log_event(subject, role, envelope.nonce, "FAILURE", "Invalid signature")
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 6. Decrypt AES key (RSA OAEP) + Decrypt payload (AES-GCM)
    try:
        with open("keys/server_private.pem", "r") as f:
            server_private_pem = f.read()

        aes_key = rsa_decrypt_key_oaep(server_private_pem, envelope.wrapped_aes_key_b64)

        iv = base64.b64decode(envelope.iv_b64)
        ciphertext = base64.b64decode(envelope.encrypted_payload_b64)
        tag = base64.b64decode(envelope.tag_b64)

        plaintext = decrypt_aes_gcm(aes_key, iv, ciphertext, tag)
        payload = json.loads(plaintext.decode("utf-8"))
    except Exception:
        log_event(subject, role, envelope.nonce, "FAILURE", "Decryption failed")
        raise HTTPException(status_code=400, detail="Decryption failed")

    log_event(subject, role, envelope.nonce, "SUCCESS", "Accepted")
    return {"accepted": True, "role": role, "payload": payload}
