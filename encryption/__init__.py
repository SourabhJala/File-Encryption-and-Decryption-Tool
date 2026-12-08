"""SecureVault cryptography package implementing AES-256-GCM with PBKDF2-HMAC-SHA256."""

from encryption.decrypt import decrypt_bytes, decrypt_file
from encryption.encrypt import encrypt_bytes, encrypt_file
from encryption.file_format import (
    ALGORITHM_NAME,
    FORMAT_VERSION,
    KDF_NAME,
    MAGIC,
    NONCE_SIZE,
    SALT_SIZE,
    DecryptionAuthenticationError,
    EncryptedHeader,
    InvalidFileFormatError,
    SecureVaultCryptoError,
    UnsupportedVersionError,
    ValidationError,
)

__all__ = [
    "ALGORITHM_NAME",
    "DecryptionAuthenticationError",
    "EncryptedHeader",
    "FORMAT_VERSION",
    "InvalidFileFormatError",
    "KDF_NAME",
    "MAGIC",
    "NONCE_SIZE",
    "SALT_SIZE",
    "SecureVaultCryptoError",
    "UnsupportedVersionError",
    "ValidationError",
    "decrypt_bytes",
    "decrypt_file",
    "encrypt_bytes",
    "encrypt_file",
]
