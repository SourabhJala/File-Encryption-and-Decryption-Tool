"""Automated tests for SecureVault AES-256-GCM decryption and integrity checks."""

from __future__ import annotations

from pathlib import Path

import pytest

from encryption import (
    DecryptionAuthenticationError,
    InvalidFileFormatError,
    UnsupportedVersionError,
    ValidationError,
    decrypt_bytes,
    decrypt_file,
    encrypt_bytes,
    encrypt_file,
)
from encryption.file_format import HEADER_STRUCT

TEST_ITERATIONS = 50_000


def test_successful_decryption_roundtrip(tmp_path: Path) -> None:
    """4. Successful decryption restores exact original binary content."""
    original_data = b"AES-256-GCM verified payload \x00\x01\xfe\xff end."
    src = tmp_path / "archive.txt"
    enc = tmp_path / "archive.txt.enc"
    restored = tmp_path / "archive_restored.txt"
    src.write_bytes(original_data)

    encrypt_file(src, enc, password="CorrectHorseBatteryStaple!", iterations=TEST_ITERATIONS)
    restored_size = decrypt_file(enc, restored, password="CorrectHorseBatteryStaple!")

    assert restored_size == len(original_data)
    assert restored.read_bytes() == original_data


def test_incorrect_password_rejection(tmp_path: Path) -> None:
    """5. Incorrect password raises DecryptionAuthenticationError."""
    src = tmp_path / "secret.txt"
    enc = tmp_path / "secret.txt.enc"
    restored = tmp_path / "secret_out.txt"
    src.write_text("Private key material", encoding="utf-8")

    encrypt_file(src, enc, password="RightPassword!123", iterations=TEST_ITERATIONS)

    with pytest.raises(DecryptionAuthenticationError):
        decrypt_file(enc, restored, password="WrongPassword!123")


def test_modified_ciphertext_detection(tmp_path: Path) -> None:
    """6. Any single-bit modification in ciphertext or header AAD fails authentication."""
    enc_data = bytearray(
        encrypt_bytes(b"Integrity protected data block", "TagVerify!99", iterations=TEST_ITERATIONS)
    )
    # Flip a bit inside ciphertext
    tampered_ct = bytearray(enc_data)
    tampered_ct[-5] ^= 0x01
    with pytest.raises(DecryptionAuthenticationError):
        decrypt_bytes(bytes(tampered_ct), "TagVerify!99")

    # Flip a bit inside the salt portion of the AAD-authenticated header
    tampered_header = bytearray(enc_data)
    tampered_header[12] ^= 0x80
    with pytest.raises(DecryptionAuthenticationError):
        decrypt_bytes(bytes(tampered_header), "TagVerify!99")


def test_invalid_encrypted_file_rejection(tmp_path: Path) -> None:
    """7. Non-SecureVault, truncated, or unsupported version files are rejected safely."""
    with pytest.raises(InvalidFileFormatError):
        decrypt_bytes(b"NOT_A_VALID_FILE" * 5, "AnyPassword1!")

    with pytest.raises(InvalidFileFormatError):
        decrypt_bytes(b"SVLTshort", "AnyPassword1!")

    # Unsupported version byte
    valid = bytearray(encrypt_bytes(b"hello", "Pass123!", iterations=TEST_ITERATIONS))
    valid[4] = 99
    with pytest.raises(UnsupportedVersionError):
        decrypt_bytes(bytes(valid), "Pass123!")


def test_empty_password_on_decryption() -> None:
    """9b. Empty password on decryption raises ValidationError."""
    enc_data = encrypt_bytes(b"hello", "ValidPass!1", iterations=TEST_ITERATIONS)
    with pytest.raises(ValidationError):
        decrypt_bytes(enc_data, "")


def test_failed_decryption_without_partial_output(tmp_path: Path) -> None:
    """12. Failed decryption never creates partial or zero-byte output files."""
    src = tmp_path / "financials.csv"
    enc = tmp_path / "financials.csv.enc"
    restored = tmp_path / "financials_restored.csv"
    src.write_text("account,balance\n001,99999\n", encoding="utf-8")

    encrypt_file(src, enc, password="VaultMaster#2026", iterations=TEST_ITERATIONS)

    # Wrong password attempt
    with pytest.raises(DecryptionAuthenticationError):
        decrypt_file(enc, restored, password="BadGuessPassword")
    assert not restored.exists()

    # Tampered ciphertext attempt
    tampered_enc = tmp_path / "tampered.csv.enc"
    data = bytearray(enc.read_bytes())
    data[HEADER_STRUCT.size] ^= 0xFF
    tampered_enc.write_bytes(bytes(data))

    with pytest.raises(DecryptionAuthenticationError):
        decrypt_file(tampered_enc, restored, password="VaultMaster#2026")
    assert not restored.exists()
