"""Core vault logic for SecureVault CLI and web UI."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import pbkdf2_hmac, sha256
from typing import Any, Dict, Iterable, Tuple

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError as exc:  # pragma: no cover - dependency hint
    raise ImportError(
        "The 'cryptography' package is required for AES-GCM support. "
        "Install it with 'pip install cryptography'."
    ) from exc


CURRENT_VERSION = 3
PBKDF2_ITERATIONS = 200_000
MASTER_KEY_LEN = 32


class VaultError(Exception):
    """Raised for vault-related issues."""


def derive_master_key(password: str, salt: bytes) -> bytes:
    return pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=MASTER_KEY_LEN)


def _constant_time_compare(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    return result == 0


def _write_store(path: str, payload: Dict[str, Any]) -> None:
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
    os.replace(tmp_path, path)


def ensure_new_vault(path: str) -> None:
    if os.path.exists(path):
        raise VaultError(f"Vault already exists at {path!r}. Use the existing vault or choose another path.")


@dataclass
class VaultStore:
    path: str
    salt: bytes
    password_hash: bytes
    records: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    version: int = CURRENT_VERSION

    @classmethod
    def init_new(cls, path: str, password: str) -> "VaultStore":
        ensure_new_vault(path)
        salt = os.urandom(16)
        master_key = derive_master_key(password, salt)
        password_hash = sha256(master_key).digest()
        store = cls(path=path, salt=salt, password_hash=password_hash, records={}, version=CURRENT_VERSION)
        store.save()
        return store

    @classmethod
    def load(cls, path: str) -> "VaultStore":
        if not os.path.exists(path):
            raise VaultError(f"Vault does not exist at {path!r}. Run init first.")

        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)

        try:
            salt = base64.urlsafe_b64decode(data["salt"].encode("ascii"))
            password_hash = bytes.fromhex(data["password_hash"])
        except (KeyError, ValueError, binascii.Error) as exc:
            raise VaultError("Vault file is corrupted or missing required fields.") from exc

        records = data.get("records", {})
        version = int(data.get("version", 1))
        return cls(path=path, salt=salt, password_hash=password_hash, records=records, version=version)

    @property
    def metadata(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "salt": base64.urlsafe_b64encode(self.salt).decode("ascii"),
            "password_hash": self.password_hash.hex(),
            "records": self.records,
        }

    def save(self) -> None:
        _write_store(self.path, self.metadata)

    def verify_password(self, password: str) -> bytes:
        master_key = derive_master_key(password, self.salt)
        candidate_hash = sha256(master_key).digest()
        if not _constant_time_compare(candidate_hash, self.password_hash):
            raise VaultError("Invalid password.")
        self._migrate_if_needed(master_key)
        return master_key

    def validate_master_key(self, master_key: bytes) -> None:
        candidate_hash = sha256(master_key).digest()
        if not _constant_time_compare(candidate_hash, self.password_hash):
            raise VaultError("Master key is no longer valid. Please log in again.")
        self._migrate_if_needed(master_key)

    def list_aliases(self) -> Iterable[Tuple[str, Dict[str, Any]]]:
        for alias in sorted(self.records):
            yield alias, self.records[alias]

    def create_record(self, alias: str, plaintext: str, master_key: bytes) -> None:
        if alias in self.records:
            raise VaultError(f"Alias {alias!r} already exists. Use update to modify it.")
        record_uuid = uuid.uuid4()
        timestamp = datetime.now(timezone.utc).isoformat()
        record = self._encrypt_for_store(
            plaintext,
            master_key,
            record_uuid,
            created_at=timestamp,
            updated_at=None,
        )
        self.records[alias] = record
        self.save()

    def update_record(self, alias: str, plaintext: str, master_key: bytes) -> None:
        if alias not in self.records:
            raise VaultError(f"Alias {alias!r} does not exist. Use add to create it first.")
        existing = self.records[alias]
        record_uuid = uuid.UUID(hex=existing["uuid_hex"])
        created_at = existing.get("created_at")
        timestamp = datetime.now(timezone.utc).isoformat()
        record = self._encrypt_for_store(
            plaintext,
            master_key,
            record_uuid,
            created_at=created_at,
            updated_at=timestamp,
        )
        self.records[alias] = record
        self.save()

    def delete_record(self, alias: str) -> None:
        if alias not in self.records:
            raise VaultError(f"Alias {alias!r} does not exist.")
        del self.records[alias]
        self.save()

    def read_record(self, alias: str, master_key: bytes) -> str:
        if alias not in self.records:
            raise VaultError(f"No record named {alias!r}")
        record = self.records[alias]
        return self._decrypt_record(record, master_key)

    def change_password(self, current_password: str, new_password: str) -> None:
        if not new_password:
            raise VaultError("New password cannot be empty.")
        current_key = self.verify_password(current_password)
        # collect plaintexts to avoid partial updates on failure
        decrypted: Dict[str, Tuple[str, Dict[str, Any]]] = {}
        for alias, record in self.records.items():
            plaintext = self._decrypt_record(record, current_key)
            decrypted[alias] = (plaintext, record)

        new_salt = os.urandom(16)
        new_master_key = derive_master_key(new_password, new_salt)
        new_password_hash = sha256(new_master_key).digest()

        new_records: Dict[str, Dict[str, Any]] = {}
        for alias, (plaintext, old_record) in decrypted.items():
            record_uuid = uuid.UUID(hex=old_record["uuid_hex"])
            created_at = old_record.get("created_at")
            updated_at = old_record.get("updated_at")
            new_records[alias] = self._encrypt_for_store(
                plaintext,
                new_master_key,
                record_uuid,
                created_at=created_at,
                updated_at=updated_at,
            )

        self.salt = new_salt
        self.password_hash = new_password_hash
        self.records = new_records
        self.version = CURRENT_VERSION
        self.save()

    def _encrypt_for_store(
        self,
        plaintext: str,
        master_key: bytes,
        record_uuid: uuid.UUID,
        *,
        created_at: str | None,
        updated_at: str | None,
    ) -> Dict[str, Any]:
        nonce = os.urandom(12)
        ciphertext_bytes = _encrypt_bytes(plaintext.encode("utf-8"), master_key, record_uuid, nonce)
        record = {
            "uuid_hex": record_uuid.hex,
            "nonce": base64.urlsafe_b64encode(nonce).decode("ascii"),
            "ciphertext": base64.urlsafe_b64encode(ciphertext_bytes).decode("ascii"),
            "created_at": created_at,
            "updated_at": updated_at,
        }
        return record

    def _decrypt_record(self, record: Dict[str, Any], master_key: bytes) -> str:
        try:
            record_uuid = uuid.UUID(hex=record["uuid_hex"])
            nonce = base64.urlsafe_b64decode(record["nonce"].encode("ascii"))
            ciphertext = base64.urlsafe_b64decode(record["ciphertext"].encode("ascii"))
        except (KeyError, ValueError, binascii.Error) as exc:
            raise VaultError("Stored record metadata is invalid.") from exc

        plaintext_bytes = _decrypt_bytes(ciphertext, master_key, record_uuid, nonce)
        return plaintext_bytes.decode("utf-8")

    def _migrate_from_v1(self, master_key: bytes) -> None:
        legacy_records = self.records.copy()
        new_records: Dict[str, Dict[str, Any]] = {}
        for alias, record in legacy_records.items():
            try:
                record_uuid = uuid.UUID(hex=record["uuid_hex"])
            except (KeyError, ValueError) as exc:
                raise VaultError("Legacy record metadata is invalid.") from exc
            plaintext_bytes = _legacy_decrypt(record, master_key, record_uuid)
            stored_at = record.get("stored_at")
            created_at = stored_at if stored_at else datetime.now(timezone.utc).isoformat()
            new_records[alias] = self._encrypt_for_store(
                plaintext_bytes.decode("utf-8"),
                master_key,
                record_uuid,
                created_at=created_at,
                updated_at=None,
            )
        self.records = new_records
        self.version = CURRENT_VERSION
        self.save()

    def _migrate_from_v2(self, master_key: bytes) -> None:
        legacy_records = self.records.copy()
        new_records: Dict[str, Dict[str, Any]] = {}
        for alias, record in legacy_records.items():
            try:
                record_uuid = uuid.UUID(hex=record["uuid_hex"])
            except (KeyError, ValueError) as exc:
                raise VaultError("Legacy record metadata is invalid.") from exc
            plaintext_bytes = _decrypt_bytes_v2(record, master_key, record_uuid)
            created_at = record.get("created_at")
            updated_at = record.get("updated_at")
            new_records[alias] = self._encrypt_for_store(
                plaintext_bytes.decode("utf-8"),
                master_key,
                record_uuid,
                created_at=created_at,
                updated_at=updated_at,
            )
        self.records = new_records
        self.version = CURRENT_VERSION
        self.save()

    def _migrate_if_needed(self, master_key: bytes) -> None:
        if self.version >= CURRENT_VERSION:
            return
        if self.version == 1:
            self._migrate_from_v1(master_key)
        elif self.version == 2:
            self._migrate_from_v2(master_key)
        else:
            raise VaultError(f"Unsupported vault version {self.version}")


def _encrypt_bytes(plaintext: bytes, master_key: bytes, record_uuid: uuid.UUID, nonce: bytes) -> bytes:
    key = _derive_record_key(master_key, record_uuid)
    aesgcm = AESGCM(key)
    return aesgcm.encrypt(nonce, plaintext, None)


def _decrypt_bytes(ciphertext: bytes, master_key: bytes, record_uuid: uuid.UUID, nonce: bytes) -> bytes:
    try:
        aesgcm = AESGCM(_derive_record_key(master_key, record_uuid))
        return aesgcm.decrypt(nonce, ciphertext, None)
    except Exception as exc:
        raise VaultError("Ciphertext integrity check failed.") from exc


def _xor_stream(data: bytes, enc_key: bytes, context: bytes) -> bytes:
    block_size = 32
    output = bytearray(len(data))
    counter = 0
    offset = 0

    while offset < len(data):
        counter_bytes = counter.to_bytes(16, "big")
        digest = sha256(enc_key + context + counter_bytes).digest()
        block = digest[: min(block_size, len(data) - offset)]
        for idx in range(len(block)):
            output[offset + idx] = data[offset + idx] ^ block[idx]
        offset += len(block)
        counter += 1
    return bytes(output)


def _legacy_decrypt(record: Dict[str, Any], master_key: bytes, record_uuid: uuid.UUID) -> bytes:
    try:
        ciphertext = base64.urlsafe_b64decode(record["ciphertext"].encode("ascii"))
    except (KeyError, ValueError, binascii.Error) as exc:
        raise VaultError("Legacy ciphertext is malformed.") from exc
    return _legacy_xor_stream(ciphertext, master_key, record_uuid.bytes)


def _decrypt_bytes_v2(record: Dict[str, Any], master_key: bytes, record_uuid: uuid.UUID) -> bytes:
    try:
        nonce = base64.urlsafe_b64decode(record["nonce"].encode("ascii"))
        ciphertext = base64.urlsafe_b64decode(record["ciphertext"].encode("ascii"))
        mac = bytes.fromhex(record["mac"])
    except (KeyError, ValueError, binascii.Error) as exc:
        raise VaultError("Legacy record metadata is invalid.") from exc

    context = record_uuid.bytes + nonce
    enc_key = sha256(master_key + b"enc" + context).digest()
    mac_key = sha256(master_key + b"mac" + context).digest()
    expected_mac = hmac.new(mac_key, nonce + ciphertext, sha256).digest()
    if not _constant_time_compare(expected_mac, mac):
        raise VaultError("Legacy ciphertext integrity check failed.")
    plaintext_bytes = _xor_stream(ciphertext, enc_key, context)
    return plaintext_bytes


def _derive_record_key(master_key: bytes, record_uuid: uuid.UUID) -> bytes:
    return sha256(master_key + record_uuid.bytes).digest()


def _legacy_xor_stream(data: bytes, master_key: bytes, record_id: bytes) -> bytes:
    block_size = 32
    output = bytearray(len(data))
    counter = 0
    offset = 0

    while offset < len(data):
        counter_bytes = counter.to_bytes(16, "big")
        digest = sha256(master_key + record_id + counter_bytes).digest()
        block = digest[: min(block_size, len(data) - offset)]
        for idx in range(len(block)):
            output[offset + idx] = data[offset + idx] ^ block[idx]
        offset += len(block)
        counter += 1
    return bytes(output)
