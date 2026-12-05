"""Local ES256 passkey reference for an in-process trusted platform adapter.

This module supplies neither a platform identity nor holder verification. The
adapter must establish both and verify the browser's context before invoking it.
"""
import base64
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import secrets
import sqlite3
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import rfc8785


class PasskeyError(ValueError):
    """A bounded, non-secret refusal from the wallet reference."""


@dataclass(frozen=True)
class Ceremony:
    tenant: str
    account: str
    rp_id: str
    origin: str
    challenge: bytes
    user_handle: bytes
    client_data_json: bytes


@dataclass(frozen=True)
class Registration:
    credential_id: bytes
    client_data_json: bytes
    attestation_object: bytes


@dataclass(frozen=True)
class Assertion:
    credential_id: bytes
    client_data_json: bytes
    authenticator_data: bytes
    signature: bytes
    user_handle: bytes


_DOMAIN_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_RP_ID = re.compile(rf"(?:{_DOMAIN_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?")
_TYPES = {"register": "webauthn.create", "assert": "webauthn.get"}
_DEVICE_FLAGS = 0x05  # UP and UV are required. BE and BS are clear.
_ATTESTED_CREDENTIAL = 0x40
_KEY_PURPOSE = "openwallet/passkey/es256/v1"


def _base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _usable_identifier(value: object) -> bool:
    return type(value) is str and 1 <= len(value) <= 128 and value.isascii() and value.isprintable()


def _origin_matches(origin: object, rp_id: object) -> bool:
    if (type(origin) is not str or len(origin) > 300 or type(rp_id) is not str
            or len(rp_id) > 253 or not _RP_ID.fullmatch(rp_id)):
        return False
    try:
        port = urlsplit(origin).port
    except ValueError:
        return False
    authority = rp_id if port in (None, 443) else f"{rp_id}:{port}"
    return port != 0 and origin == f"https://{authority}"


def _unique_fields(pairs: list) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate client data field")
    return fields


def _validate(operation: str, ceremony: Ceremony) -> None:
    if type(ceremony) is not Ceremony:
        raise PasskeyError("invalid-ceremony")
    if (not _usable_identifier(ceremony.tenant) or not _usable_identifier(ceremony.account)
            or not _origin_matches(ceremony.origin, ceremony.rp_id)
            or type(ceremony.user_handle) is not bytes or not 1 <= len(ceremony.user_handle) <= 64
            or type(ceremony.challenge) is not bytes or len(ceremony.challenge) != 32
            or type(ceremony.client_data_json) is not bytes or not 1 <= len(ceremony.client_data_json) <= 4096):
        raise PasskeyError("invalid-ceremony")
    try:
        client_data = json.loads(ceremony.client_data_json.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError):
        raise PasskeyError("invalid-client-data") from None
    if (type(client_data) is not dict or set(client_data) - {"type", "origin", "challenge", "crossOrigin"}
            or client_data.get("type") != _TYPES[operation] or client_data.get("origin") != ceremony.origin
            or client_data.get("challenge") != _base64url(ceremony.challenge)
            or client_data.get("crossOrigin", False) is not False):
        raise PasskeyError("invalid-client-data")


def _authenticator_data(rp_id: str, *, registration: bool = False) -> bytes:
    flags = _DEVICE_FLAGS | (_ATTESTED_CREDENTIAL if registration else 0)
    # This reference uses the WebAuthn no-counter profile.
    return hashlib.sha256(rp_id.encode("ascii")).digest() + bytes([flags]) + bytes(4)


def _attestation(key: ec.EllipticCurvePrivateKey, credential_id: bytes, rp_id: str) -> bytes:
    public = key.public_key().public_numbers()
    # Fixed CBOR map for the public COSE EC2 / ES256 / P-256 key.
    cose = bytes.fromhex("a5010203262001215820") + public.x.to_bytes(32, "big")
    cose += bytes.fromhex("225820") + public.y.to_bytes(32, "big")
    auth_data = _authenticator_data(rp_id, registration=True) + bytes(16)
    auth_data += len(credential_id).to_bytes(2, "big") + credential_id + cose
    # Fixed CBOR map for fmt="none", attStmt={}, authData=bstr.
    return bytes.fromhex("a363666d74646e6f6e656761747453746d74a068617574684461746158") + bytes([len(auth_data)]) + auth_data


def _binding(ceremony: Ceremony, credential_id: bytes) -> bytes:
    return rfc8785.dumps([_KEY_PURPOSE, ceremony.tenant, ceremony.account, ceremony.rp_id,
                          ceremony.origin, _base64url(ceremony.user_handle), _base64url(credential_id)])


class PasskeyWallet:
    """Store keys in a wallet-owned database using a device-supplied local key.

    confirm_user must verify presence and the local user for the exact immutable
    operation and return literal True only upon approval. The wallet database,
    storage key, and callback are trusted local inputs.
    """

    def __init__(self, database: Path, *, storage_key: bytes,
                 confirm_user: Callable[[str, Ceremony, bytes | None], bool]):
        if type(storage_key) is not bytes or len(storage_key) != 32 or not callable(confirm_user):
            raise PasskeyError("invalid-wallet-configuration")
        self._database = database
        self._cipher = AESGCM(storage_key)
        self._confirm_user = confirm_user
        with closing(sqlite3.connect(self._database)) as connection, connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS passkeys (id BLOB PRIMARY KEY NOT NULL, wrapped_key BLOB NOT NULL) STRICT"
            )

    def _approve(self, operation: str, ceremony: Ceremony, credential_id: bytes | None) -> None:
        try:
            approved = self._confirm_user(operation, ceremony, credential_id)
        except Exception:
            raise PasskeyError("user-verification-required") from None
        if approved is not True:
            raise PasskeyError("user-verification-required")

    def register(self, ceremony: Ceremony) -> Registration:
        _validate("register", ceremony)
        self._approve("register", ceremony, None)
        key = ec.generate_private_key(ec.SECP256R1())
        credential_id = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        private_key = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption())
        wrapped = nonce + self._cipher.encrypt(nonce, private_key, _binding(ceremony, credential_id))
        attestation = _attestation(key, credential_id, ceremony.rp_id)
        with closing(sqlite3.connect(self._database)) as connection, connection:
            connection.execute("INSERT INTO passkeys (id, wrapped_key) VALUES (?, ?)", (credential_id, wrapped))
        return Registration(credential_id, ceremony.client_data_json, attestation)

    def get_assertion(self, ceremony: Ceremony, credential_id: bytes) -> Assertion:
        _validate("assert", ceremony)
        if type(credential_id) is not bytes or len(credential_id) != 32:
            raise PasskeyError("credential-unavailable")
        self._approve("assert", ceremony, credential_id)
        with closing(sqlite3.connect(self._database)) as connection:
            row = connection.execute("SELECT wrapped_key FROM passkeys WHERE id = ?", (credential_id,)).fetchone()
        if row is None:
            raise PasskeyError("credential-unavailable")
        key = self._unwrap(ceremony, credential_id, row[0])
        auth_data = _authenticator_data(ceremony.rp_id)
        signature = key.sign(auth_data + hashlib.sha256(ceremony.client_data_json).digest(), ec.ECDSA(hashes.SHA256()))
        return Assertion(credential_id, ceremony.client_data_json, auth_data, signature, ceremony.user_handle)

    def _unwrap(self, ceremony: Ceremony, credential_id: bytes, wrapped: bytes) -> ec.EllipticCurvePrivateKey:
        try:
            private_key = self._cipher.decrypt(wrapped[:12], wrapped[12:], _binding(ceremony, credential_id))
            key = serialization.load_der_private_key(private_key, password=None)
        except (ValueError, InvalidTag, UnsupportedAlgorithm):
            raise PasskeyError("credential-unavailable") from None
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
            raise PasskeyError("credential-unavailable")
        return key
