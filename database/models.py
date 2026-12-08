"""SQLAlchemy ORM models for SecureVault."""

from __future__ import annotations

from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(db.Model):
    """Optional local user account table (never stores encryption file passwords)."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utc_now)

    operations = db.relationship("FileOperation", back_populates="user", lazy="dynamic")
    settings = db.relationship("ApplicationSetting", back_populates="user", lazy="dynamic")

    def __repr__(self) -> str:
        return f"<User {self.username}>"


class FileOperation(db.Model):
    """Audit log of file encryption and decryption metadata (no keys or passwords stored)."""

    __tablename__ = "file_operations"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    original_filename = db.Column(db.String(255), nullable=False)
    encrypted_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=True)
    operation_type = db.Column(db.String(20), nullable=False)
    algorithm = db.Column(db.String(50), nullable=False, default="AES-256-GCM")
    file_size = db.Column(db.Integer, nullable=False, default=0)
    operation_status = db.Column(db.String(20), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utc_now)

    user = db.relationship("User", back_populates="operations")

    def __repr__(self) -> str:
        return f"<FileOperation {self.id} {self.operation_type} {self.operation_status}>"


class ApplicationSetting(db.Model):
    """Application preferences stored locally."""

    __tablename__ = "application_settings"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    default_output_path = db.Column(db.String(500), nullable=True)
    theme = db.Column(db.String(30), nullable=False, default="dark-cyber")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )

    user = db.relationship("User", back_populates="settings")

    def __repr__(self) -> str:
        return f"<ApplicationSetting {self.id} theme={self.theme}>"
