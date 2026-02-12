# SecureDataGateway — Secure Clinical Data Ingestion Gateway

## Overview
A secure gateway that prevents fake/tampered clinical data using layered security:
- PKI Certificates (Authentication)
- Digital Signatures (Integrity + Authenticity)
- AES-GCM (Confidentiality)
- RSA OAEP Key Wrapping (Hybrid Encryption)
- Replay Protection (Nonce + Timestamp, stored in DB)
- JWT Authorization (Roles)
- Audit Logging (MySQL + phpMyAdmin)

## Threat Model
| Threat | Example | Defense |
|---|---|---|
| Tampering | change risk score | signature over encrypted payload |
| Impersonation | attacker sends own key | certificate validated by CA |
| Replay | resend captured request | nonce stored in DB with TTL |
| Eavesdropping | sniff traffic | AES encrypt + RSA-wrapped key |
| Unauthorized access | nurse tries doctor action | JWT role check |

## Architecture Diagram (Mermaid)
```mermaid
flowchart LR
  C[Client] -->|JWT + Cert + Signature + AES payload + wrapped AES key| API[FastAPI Secure Gateway]
  API --> DB[(MySQL Audit Logs + Nonces)]
  DB --> PMA[phpMyAdmin]
