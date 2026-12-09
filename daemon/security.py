"""
daemon.security
~~~~~~~~~~~~~~~

Payload-level symmetric security layer for StreapRous using Fernet
(AES-128-CBC with random 128-bit IV and HMAC-SHA256 authentication)
from the standard ``cryptography`` library.
"""

import base64
import hashlib
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

ENCRYPTED_HEADER = "X-Encrypted"
DEFAULT_SECRET = "CC06-Group2-StreapRous-Secret-Key-2026"
KEY_FILE_PATH = Path(__file__).resolve().parent.parent / "cert" / "secret.key"


def load_key(key_path: Path = KEY_FILE_PATH) -> bytes:
    """Load the Pre-Shared Key and derive a valid 32-byte Fernet key.

    Lookup priority:
        1. Environment variable ``STREAPROUS_SECRET_KEY``.
        2. Shared key file ``cert/secret.key``.
        3. Built-in fallback ``DEFAULT_SECRET``.

    :param key_path: Path to the shared secret key file.
    :returns: URL-safe base64-encoded 32-byte Fernet key.
    """
    secret = os.environ.get("STREAPROUS_SECRET_KEY", "").strip()
    if not secret and key_path.is_file():
        secret = key_path.read_text(encoding="utf-8").strip()
    if not secret:
        secret = DEFAULT_SECRET
    digest = hashlib.sha256(secret.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt_payload(plaintext, key: bytes = None) -> bytes:
    """Encrypt a payload using Fernet (AES-128-CBC + random IV + HMAC-SHA256).

    :param plaintext: Plaintext data as ``str`` or ``bytes``.
    :param key: Optional Fernet key bytes. Defaults to :func:`load_key`.
    :returns: URL-safe base64-encoded Fernet token as ``bytes``.
    """
    if isinstance(plaintext, str):
        data = plaintext.encode("utf-8")
    else:
        data = plaintext
    fernet_key = key if key is not None else load_key()
    return Fernet(fernet_key).encrypt(data)


def decrypt_payload(token, key: bytes = None) -> bytes:
    """Verify HMAC-SHA256 integrity and decrypt a Fernet token.

    :param token: Encrypted Fernet token as ``str`` or ``bytes``.
    :param key: Optional Fernet key bytes. Defaults to :func:`load_key`.
    :returns: Original plaintext payload as ``bytes``.
    :raises cryptography.fernet.InvalidToken: If the key is wrong or the
        payload has been modified in transit.
    """
    if isinstance(token, str):
        token_bytes = token.strip().encode("utf-8")
    else:
        token_bytes = token.strip()
    fernet_key = key if key is not None else load_key()
    return Fernet(fernet_key).decrypt(token_bytes)
