"""Automated tests for SecureVault AES-256-GCM encryption workflows."""

from __future__ import annotations

from pathlib import Path

import pytest

from encryption import (
    FORMAT_VERSION,
    MAGIC,
    ValidationError,
    decrypt_file,
    encrypt_bytes,
    encrypt_file,
)
from encryption.file_format import HEADER_STRUCT, unpack_header

TEST_ITERATIONS = 50_000


def test_txt_file_encryption(tmp_path: Path) -> None:
    """1. TXT file encryption creates a valid .enc file with SVLT header."""
    src = tmp_path / "notes.txt"
    dst = tmp_path / "notes.txt.enc"
    src.write_text("Top secret cybersecurity incident report.\nLine 2.", encoding="utf-8")

    size = encrypt_file(src, dst, password="StrongVaultPassword!1", iterations=TEST_ITERATIONS)

    assert size == src.stat().st_size
    assert dst.exists()
    encrypted_bytes = dst.read_bytes()
    assert encrypted_bytes.startswith(MAGIC)
    header, ciphertext = unpack_header(encrypted_bytes)
    assert header.version == FORMAT_VERSION
    assert header.iterations == TEST_ITERATIONS
    assert len(ciphertext) > size
    assert b"Top secret" not in encrypted_bytes


def test_pdf_file_encryption(tmp_path: Path) -> None:
    """2. PDF file encryption handles binary PDF payloads properly."""
    pdf_payload = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    src = tmp_path / "confidential.pdf"
    dst = tmp_path / "confidential.pdf.enc"
    src.write_bytes(pdf_payload)

    size = encrypt_file(src, dst, password="PdfProtect#2026", iterations=TEST_ITERATIONS)

    assert size == len(pdf_payload)
    assert dst.exists()
    encrypted_bytes = dst.read_bytes()
    assert b"%PDF-1.7" not in encrypted_bytes
    header, _ = unpack_header(encrypted_bytes)
    assert len(header.salt) == 16
    assert len(header.nonce) == 12


def test_image_file_encryption(tmp_path: Path) -> None:
    """3. Image encryption protects binary PNG/image headers and pixel data."""
    # Minimal valid PNG signature + IHDR/IEND-like binary bytes
    png_bytes = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        + bytes(range(256))
        + b"\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    src = tmp_path / "badge.png"
    dst = tmp_path / "badge.png.enc"
    src.write_bytes(png_bytes)

    size = encrypt_file(src, dst, password="ImageKey!9988", iterations=TEST_ITERATIONS)

    assert size == len(png_bytes)
    encrypted_bytes = dst.read_bytes()
    assert not encrypted_bytes.startswith(b"\x89PNG")
    assert len(encrypted_bytes) == HEADER_STRUCT.size + len(png_bytes) + 16


def test_empty_file_handling(tmp_path: Path) -> None:
    """8. Empty (0-byte) files encrypt cleanly with valid GCM tag and restore to 0 bytes."""
    src = tmp_path / "empty.txt"
    enc = tmp_path / "empty.txt.enc"
    restored = tmp_path / "restored_empty.txt"
    src.write_bytes(b"")

    size = encrypt_file(src, enc, password="EmptyFilePass#1", iterations=TEST_ITERATIONS)

    assert size == 0
    assert enc.exists()
    # 37-byte header + 16-byte GCM authentication tag
    assert enc.stat().st_size == HEADER_STRUCT.size + 16

    restored_size = decrypt_file(enc, restored, password="EmptyFilePass#1")
    assert restored_size == 0
    assert restored.read_bytes() == b""


def test_empty_password_rejection(tmp_path: Path) -> None:
    """9. Empty or whitespace-only passwords are rejected before encryption."""
    src = tmp_path / "doc.txt"
    dst = tmp_path / "doc.txt.enc"
    src.write_text("Sensitive data", encoding="utf-8")

    with pytest.raises(ValidationError):
        encrypt_file(src, dst, password="", iterations=TEST_ITERATIONS)
    assert not dst.exists()

    with pytest.raises(ValidationError):
        encrypt_bytes(b"abc", password="   ", iterations=TEST_ITERATIONS)


def test_different_ciphertext_for_repeated_encryption() -> None:
    """10. Repeated encryption of identical plaintext+password produces unique salt, nonce, and ciphertext."""
    plaintext = b"Identical plaintext payload for uniqueness verification."
    password = "SamePassword!2026"

    enc_one = encrypt_bytes(plaintext, password, iterations=TEST_ITERATIONS)
    enc_two = encrypt_bytes(plaintext, password, iterations=TEST_ITERATIONS)

    assert enc_one != enc_two
    header_one, ct_one = unpack_header(enc_one)
    header_two, ct_two = unpack_header(enc_two)

    assert header_one.salt != header_two.salt
    assert header_one.nonce != header_two.nonce
    assert ct_one != ct_two
