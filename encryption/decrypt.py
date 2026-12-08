"""AES-256-GCM file and byte-stream decryption for SecureVault."""

from __future__ import annotations

from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption.encrypt import atomic_write_bytes
from encryption.file_format import (
    DecryptionAuthenticationError,
    derive_key,
    unpack_header,
    validate_password,
)


def decrypt_bytes(encrypted_data: bytes, password: str) -> bytes:
    """Verify SecureVault format, derive key, and decrypt AES-256-GCM payload."""
    validate_password(password)
    header, ciphertext_with_tag = unpack_header(encrypted_data)
    key = derive_key(password=password, salt=header.salt, iterations=header.iterations)

    try:
        return AESGCM(key).decrypt(header.nonce, ciphertext_with_tag, header.raw_header)
    except InvalidTag as exc:
        raise DecryptionAuthenticationError(
            "Authentication failed: incorrect password or the encrypted file was modified."
        ) from exc


def decrypt_file(
    input_path: Path | str,
    output_path: Path | str,
    password: str,
) -> int:
    """Decrypt a SecureVault file only after GCM tag verification; never writes partial output."""
    src = Path(input_path)
    dst = Path(output_path)

    with src.open("rb") as infile:
        encrypted_payload = infile.read()

    # Authenticate and decrypt completely in memory before touching the destination path.
    plaintext = decrypt_bytes(encrypted_payload, password=password)
    atomic_write_bytes(dst, plaintext)
    return len(plaintext)
