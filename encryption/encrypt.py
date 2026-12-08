"""AES-256-GCM file and byte-stream encryption for SecureVault."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption.file_format import (
    NONCE_SIZE,
    SALT_SIZE,
    derive_key,
    pack_header,
    validate_iterations,
    validate_password,
)


def encrypt_bytes(data: bytes, password: str, iterations: int = 600_000) -> bytes:
    """Encrypt raw bytes using AES-256-GCM with a fresh random salt and nonce."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Plaintext data must be bytes.")
    validate_password(password)
    validate_iterations(iterations)

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password=password, salt=salt, iterations=iterations)

    header = pack_header(salt=salt, nonce=nonce, iterations=iterations)
    # Bind the header as AAD so tampering with version, salt, nonce, or iterations fails tag verification.
    ciphertext_with_tag = AESGCM(key).encrypt(nonce, bytes(data), header)
    return header + ciphertext_with_tag


def atomic_write_bytes(target_path: Path, payload: bytes) -> None:
    """Write bytes atomically using a temporary file and os.replace."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sv_tmp_", dir=str(target_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as tmp_file:
            tmp_file.write(payload)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def encrypt_file(
    input_path: Path | str,
    output_path: Path | str,
    password: str,
    iterations: int = 600_000,
) -> int:
    """Read a file in binary mode, encrypt it with AES-256-GCM, and atomically write output."""
    src = Path(input_path)
    dst = Path(output_path)

    with src.open("rb") as infile:
        plaintext = infile.read()

    encrypted_payload = encrypt_bytes(plaintext, password=password, iterations=iterations)
    atomic_write_bytes(dst, encrypted_payload)
    return len(plaintext)
