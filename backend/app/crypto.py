"""Encryption at rest for secrets kept in MongoDB (recorded login flows contain test-account credentials)."""

import base64
import hashlib
import json

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException

from .config import FLOW_KEY, JWT_SECRET

_fernet = Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"penrep-login-flows:" + (FLOW_KEY or JWT_SECRET).encode()).digest()))


def encrypt_json(value) -> bytes:
    return _fernet.encrypt(json.dumps(value).encode())


def decrypt_json(blob: bytes):
    try:
        return json.loads(_fernet.decrypt(bytes(blob)))
    except InvalidToken:
        raise HTTPException(409, "This login flow was encrypted with another server key (FLOW_KEY/JWT_SECRET changed). Record it again.")
