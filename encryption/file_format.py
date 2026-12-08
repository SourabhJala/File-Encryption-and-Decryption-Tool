"""Binary file format specification and key derivation for SecureVault (.enc) files."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"SVLT"
FORMAT_VERSION = 1
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
TAG_SIZE = 16

MIN_ITERATIONS = 10_000
MAX_ITERATIONS = 10_000_000

ALGORITHM_NAME = "AES-256-GCM"
KDF_NAME = "PBKDF2-HMAC-SHA256"

# Header layout (37 bytes total, big-endian):
# - 4s : Magic bytes ("SVLT")
# - B  : Format version (uint8)
# - I  : PBKDF2 iteration count (uint32)
# - 16s: Cryptographic random salt
# - 12s: Unique AES-GCM nonce
HEADER_STRUCT = struct.Struct(">4sBI16s12s")


class SecureVaultCryptoError(Exception):
    """Base exception for SecureVault cryptographic operations."""


class ValidationError(SecureVaultCryptoError):
    """Raised when input parameters (e.g., password, iteration count) are invalid."""


class InvalidFileFormatError(SecureVaultCryptoError):
    """Raised when an encrypted file does not match the SecureVault format."""


class UnsupportedVersionError(InvalidFileFormatError):
    """Raised when an encrypted file uses an unsupported format version."""


class DecryptionAuthenticationError(SecureVaultCryptoError):
    """Raised when AES-GCM authentication fails (wrong password or modified data)."""


@dataclass(frozen=True)
class EncryptedHeader:
    """Parsed metadata header of a SecureVault encrypted file."""

    version: int
    iterations: int
    salt: bytes
    nonce: bytes
    raw_header: bytes


def validate_password(password: str) -> None:
    """Ensure the encryption/decryption password is a non-empty string."""
    if not isinstance(password, str) or not password.strip():
        raise ValidationError("Password must not be empty.")


def validate_iterations(iterations: int) -> None:
    """Validate that PBKDF2 iteration count is within safe bounds."""
    if not isinstance(iterations, int) or isinstance(iterations, bool):
        raise ValidationError("PBKDF2 iteration count must be an integer.")
    if iterations < MIN_ITERATIONS or iterations > MAX_ITERATIONS:
        raise ValidationError(
            f"PBKDF2 iterations must be between {MIN_ITERATIONS:,} and {MAX_ITERATIONS:,}."
        )


def derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    """Derive a 256-bit AES key from a password and salt using PBKDF2-HMAC-SHA256."""
    validate_password(password)
    validate_iterations(iterations)
    if len(salt) != SALT_SIZE:
        raise InvalidFileFormatError("Invalid cryptographic salt length.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def pack_header(
    salt: bytes,
    nonce: bytes,
    iterations: int,
    version: int = FORMAT_VERSION,
) -> bytes:
    """Serialize the SecureVault binary header."""
    if len(salt) != SALT_SIZE:
        raise ValueError(f"Salt must be {SALT_SIZE} bytes.")
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"Nonce must be {NONCE_SIZE} bytes.")
    validate_iterations(iterations)
    return HEADER_STRUCT.pack(MAGIC, version, iterations, salt, nonce)


def unpack_header(data: bytes) -> tuple[EncryptedHeader, bytes]:
    """Validate and split a SecureVault encrypted payload into header and ciphertext."""
    min_size = HEADER_STRUCT.size + TAG_SIZE
    if not isinstance(data, (bytes, bytearray)) or len(data) < min_size:
        raise InvalidFileFormatError(
            "File is too short or corrupted to be a valid SecureVault encrypted file."
        )

    raw_header = bytes(data[: HEADER_STRUCT.size])
    ciphertext = bytes(data[HEADER_STRUCT.size :])

    magic, version, iterations, salt, nonce = HEADER_STRUCT.unpack(raw_header)
    if magic != MAGIC:
        raise InvalidFileFormatError(
            "Invalid file signature: not a SecureVault encrypted file."
        )
    if version != FORMAT_VERSION:
        raise UnsupportedVersionError(
            f"Unsupported SecureVault format version: {version}."
        )
    if iterations < MIN_ITERATIONS or iterations > MAX_ITERATIONS:
        raise InvalidFileFormatError(
            "Corrupted header: PBKDF2 iteration count is out of valid range."
        )

    header = EncryptedHeader(
        version=version,
        iterations=iterations,
        salt=salt,
        nonce=nonce,
        raw_header=raw_header,
    )
    return header, ciphertext
