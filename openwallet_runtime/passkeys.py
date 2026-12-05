"""Local ES256 passkey reference for an in-process trusted platform adapter.

This module supplies neither a platform identity nor holder verification. The
adapter must establish both and verify the browser's context before invoking it.
"""
import base64
from collections.abc import Callable
from contextlib import closing, contextmanager
from dataclasses import dataclass, field, replace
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
class PasskeyScope:
    tenant: str
    account: str
    rp_id: str
    origin: str
    user_handle: bytes


@dataclass(frozen=True)
class SyncChannel:
    """One directed pairing supplied by the trusted local device adapter."""

    tenant: str
    account: str
    source_device: str
    target_device: str
    key: bytes = field(repr=False)


@dataclass(frozen=True)
class WalletEndpoint:
    provider: str
    device: str


@dataclass(frozen=True)
class PasskeyExchange:
    identifier: str
    operation: str
    source: WalletEndpoint
    recipient: WalletEndpoint
    scope: PasskeyScope
    recipient_account: str
    credential_id: bytes
    public_key_sha256: bytes


@dataclass(frozen=True)
class ExchangeGrant:
    exchange: PasskeyExchange
    key: bytes = field(repr=False)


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


@dataclass(frozen=True)
class PasskeyRetirement:
    credential_id: bytes
    replacement_id: bytes | None
    rp_id: str
    origin: str
    relying_party_status: str = field(default="deregistration-required", init=False)


_DOMAIN_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_RP_ID = re.compile(rf"(?:{_DOMAIN_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?")
_TYPES = {"register": "webauthn.create", "assert": "webauthn.get"}
_VERIFICATION_FLAGS = 0x05  # UP and UV are required.
_BACKUP_ELIGIBLE = 0x08
_BACKED_UP = 0x10
_ATTESTED_CREDENTIAL = 0x40
_KEY_PURPOSE = "openwallet/passkey/es256/v1"
_SYNC_PURPOSE = "openwallet/passkey/sync/es256/v1"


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


def _valid_scope(scope: PasskeyScope) -> bool:
    return (_usable_identifier(scope.tenant) and _usable_identifier(scope.account)
            and _origin_matches(scope.origin, scope.rp_id)
            and type(scope.user_handle) is bytes and 1 <= len(scope.user_handle) <= 64)


def _require_id(credential_id: bytes) -> None:
    if type(credential_id) is not bytes or len(credential_id) != 32:
        raise PasskeyError("credential-unavailable")


def _validate(operation: str, ceremony: Ceremony) -> PasskeyScope:
    if type(ceremony) is not Ceremony:
        raise PasskeyError("invalid-ceremony")
    scope = PasskeyScope(ceremony.tenant, ceremony.account, ceremony.rp_id, ceremony.origin, ceremony.user_handle)
    if (not _valid_scope(scope)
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
    return scope


def _authenticator_data(rp_id: str, backed_up: bool | None, *, registration: bool = False) -> bytes:
    flags = _VERIFICATION_FLAGS | (_ATTESTED_CREDENTIAL if registration else 0)
    if backed_up is not None:
        flags |= _BACKUP_ELIGIBLE
    if backed_up:
        flags |= _BACKED_UP
    # This reference uses the WebAuthn no-counter profile.
    return hashlib.sha256(rp_id.encode("ascii")).digest() + bytes([flags]) + bytes(4)


def _attestation(key: ec.EllipticCurvePrivateKey, credential_id: bytes, rp_id: str, backed_up: bool | None) -> bytes:
    public = key.public_key().public_numbers()
    # Fixed CBOR map for the public COSE EC2 / ES256 / P-256 key.
    cose = bytes.fromhex("a5010203262001215820") + public.x.to_bytes(32, "big")
    cose += bytes.fromhex("225820") + public.y.to_bytes(32, "big")
    auth_data = _authenticator_data(rp_id, backed_up, registration=True) + bytes(16)
    auth_data += len(credential_id).to_bytes(2, "big") + credential_id + cose
    # Fixed CBOR map for fmt="none", attStmt={}, authData=bstr.
    return bytes.fromhex("a363666d74646e6f6e656761747453746d74a068617574684461746158") + bytes([len(auth_data)]) + auth_data


def _scope_fields(scope: PasskeyScope, credential_id: bytes) -> list[str]:
    return [scope.tenant, scope.account, scope.rp_id, scope.origin,
            _base64url(scope.user_handle), _base64url(credential_id)]


def _binding(scope: PasskeyScope, credential_id: bytes, backed_up: bool | None, device: str | None) -> bytes:
    fields = [_KEY_PURPOSE, *_scope_fields(scope, credential_id)]
    if backed_up is not None:
        fields.extend(["sync-eligible", device, backed_up])
    return rfc8785.dumps(fields)


def _sync_binding(scope: PasskeyScope, credential_id: bytes, source: str, target: str) -> bytes:
    return rfc8785.dumps([_SYNC_PURPOSE, source, target, *_scope_fields(scope, credential_id)])


def _seal(cipher: AESGCM, data: bytes, binding: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + cipher.encrypt(nonce, data, binding)


def _open_key(cipher: AESGCM, sealed: bytes, binding: bytes) -> ec.EllipticCurvePrivateKey:
    if type(sealed) is not bytes or not 28 < len(sealed) <= 512:
        raise PasskeyError("credential-unavailable")
    try:
        private_key = cipher.decrypt(sealed[:12], sealed[12:], binding)
        key = serialization.load_der_private_key(private_key, password=None)
    except (ValueError, InvalidTag, UnsupportedAlgorithm):
        raise PasskeyError("credential-unavailable") from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise PasskeyError("credential-unavailable")
    return key


def _private_bytes(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _require_approval(confirm: Callable, *request) -> None:
    try:
        approved = confirm(*request)
    except Exception:
        raise PasskeyError("user-verification-required") from None
    if approved is not True:
        raise PasskeyError("user-verification-required")


def _channels(device: str | None, channels: tuple[SyncChannel, ...],
              storage_key: bytes) -> dict[tuple[str, str, str, str], AESGCM]:
    if type(channels) is not tuple or len(channels) > 16 or (device is not None and not _usable_identifier(device)):
        raise PasskeyError("invalid-sync-configuration")
    result = {}
    keys = {storage_key}
    for channel in channels:
        if type(channel) is not SyncChannel:
            raise PasskeyError("invalid-sync-configuration")
        name = (channel.tenant, channel.account, channel.source_device, channel.target_device)
        if (not all(_usable_identifier(part) for part in name) or channel.source_device == channel.target_device
                or device not in name[2:] or name in result
                or type(channel.key) is not bytes or len(channel.key) != 32 or channel.key in keys):
            raise PasskeyError("invalid-sync-configuration")
        keys.add(channel.key)
        result[name] = AESGCM(channel.key)
    return result


def _valid_endpoint(endpoint: WalletEndpoint) -> bool:
    return type(endpoint) is WalletEndpoint and _usable_identifier(endpoint.provider) and _usable_identifier(endpoint.device)


def _valid_exchange(exchange: PasskeyExchange) -> bool:
    if (type(exchange) is not PasskeyExchange or not _usable_identifier(exchange.identifier)
            or not _valid_endpoint(exchange.source) or not _valid_endpoint(exchange.recipient)
            or exchange.source == exchange.recipient or type(exchange.scope) is not PasskeyScope
            or not _valid_scope(exchange.scope) or not _usable_identifier(exchange.recipient_account)
            or type(exchange.credential_id) is not bytes or len(exchange.credential_id) != 32
            or type(exchange.public_key_sha256) is not bytes or len(exchange.public_key_sha256) != 32):
        return False
    rules = {"share": (True, False), "transfer": (False, True), "recover": (True, True)}
    relationship = (exchange.source.provider == exchange.recipient.provider,
                    exchange.scope.account == exchange.recipient_account)
    return type(exchange.operation) is str and rules.get(exchange.operation) == relationship


def _exchanges(endpoint: WalletEndpoint | None, grants: tuple[ExchangeGrant, ...],
               reserved_keys: set[bytes]) -> dict[str, tuple[PasskeyExchange, AESGCM]]:
    if type(grants) is not tuple or len(grants) > 16:
        raise PasskeyError("invalid-exchange-configuration")
    result = {}
    keys = set(reserved_keys)
    for grant in grants:
        if type(grant) is not ExchangeGrant or not _valid_exchange(grant.exchange):
            raise PasskeyError("invalid-exchange-configuration")
        exchange = grant.exchange
        if (endpoint not in (exchange.source, exchange.recipient) or exchange.identifier in result
                or type(grant.key) is not bytes or len(grant.key) != 32 or grant.key in keys):
            raise PasskeyError("invalid-exchange-configuration")
        keys.add(grant.key)
        result[exchange.identifier] = (exchange, AESGCM(grant.key))
    return result


def _exchange_binding(exchange: PasskeyExchange) -> bytes:
    return rfc8785.dumps([
        "openwallet/passkey/exchange/es256/v1", exchange.identifier, exchange.operation,
        exchange.source.provider, exchange.source.device, exchange.recipient.provider, exchange.recipient.device,
        *_scope_fields(exchange.scope, exchange.credential_id), exchange.recipient_account, _base64url(exchange.public_key_sha256),
    ])


def _verify_exchange_key(exchange: PasskeyExchange, key: ec.EllipticCurvePrivateKey) -> None:
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if hashlib.sha256(public).digest() != exchange.public_key_sha256:
        raise PasskeyError("credential-unavailable")


class PasskeyWallet:
    """Wallet-local ES256 credentials with optional explicitly paired sync.

    The callbacks run inside the trusted platform adapter. Verify the local
    holder and the exact action before returning literal True. For an eligible
    registration confirm_user receives "register-sync" instead of "register".
    confirm_sync receives the direction, scope, credential ID, and peer device.
    confirm_exchange receives the direction and authenticated exchange metadata.
    confirm_lifecycle receives the action, scope, old ID, and optional new ID.
    verify_replacement attests to a successful site sign-in with the new ID for
    the same account before the old credential can be retired.
    """

    def __init__(self, database: Path, *, storage_key: bytes,
                 confirm_user: Callable[[str, Ceremony, bytes | None], bool],
                 device: str | None = None, sync_channels: tuple[SyncChannel, ...] = (),
                 confirm_sync: Callable[[str, PasskeyScope, bytes, str], bool] | None = None,
                 provider: str = "openWallet", exchange_grants: tuple[ExchangeGrant, ...] = (),
                 confirm_exchange: Callable[[str, PasskeyExchange], bool] | None = None,
                 confirm_lifecycle: Callable[[str, PasskeyScope, bytes, bytes | None], bool] | None = None,
                 verify_replacement: Callable[[PasskeyScope, bytes, bytes], bool] | None = None):
        if type(storage_key) is not bytes or len(storage_key) != 32 or not callable(confirm_user):
            raise PasskeyError("invalid-wallet-configuration")
        if sync_channels and not callable(confirm_sync):
            raise PasskeyError("invalid-sync-configuration")
        self._database = database
        self._cipher = AESGCM(storage_key)
        self._confirm_user = confirm_user
        self._device = device
        self._sync_channels = _channels(device, sync_channels, storage_key)
        self._confirm_sync = confirm_sync
        if not _usable_identifier(provider) or (exchange_grants and not callable(confirm_exchange)):
            raise PasskeyError("invalid-exchange-configuration")
        self._endpoint = WalletEndpoint(provider, device) if device is not None else None
        self._exchange_grants = _exchanges(self._endpoint, exchange_grants, {storage_key, *(c.key for c in sync_channels)})
        self._confirm_exchange = confirm_exchange
        self._confirm_lifecycle = confirm_lifecycle
        self._verify_replacement = verify_replacement
        with self._transaction() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS passkeys (id BLOB PRIMARY KEY NOT NULL, wrapped_key BLOB NOT NULL) STRICT"
            )
            connection.execute("""
                CREATE TABLE IF NOT EXISTS passkey_backup (
                    id BLOB PRIMARY KEY NOT NULL REFERENCES passkeys(id),
                    backed_up INTEGER NOT NULL CHECK (backed_up IN (0, 1))
                ) STRICT
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS passkey_exchange_receipts (
                    identifier TEXT PRIMARY KEY NOT NULL, credential BLOB NOT NULL, digest BLOB NOT NULL
                ) STRICT
            """)

            connection.execute(
                "CREATE TABLE IF NOT EXISTS passkey_retirements (digest BLOB PRIMARY KEY NOT NULL) STRICT"
            )

    @contextmanager
    def _transaction(self):
        # Keep key use ordered with retirement across wallet instances.
        with closing(sqlite3.connect(self._database)) as connection, connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE")
            yield connection

    def _store(self, scope: PasskeyScope, credential_id: bytes, key: ec.EllipticCurvePrivateKey,
               backed_up: bool | None, *, receipt: tuple[str, bytes] | None = None) -> bool:
        wrapped = _seal(self._cipher, _private_bytes(key), _binding(scope, credential_id, backed_up, self._device))
        try:
            with self._transaction() as connection:
                retired = connection.execute("SELECT 1 FROM passkey_retirements WHERE digest = ?",
                                             (hashlib.sha256(credential_id).digest(),)).fetchone()
                if retired is not None:
                    raise PasskeyError("credential-retired")
                if receipt is not None and self._recorded_exchange(connection, *receipt):
                    return False
                connection.execute("INSERT INTO passkeys (id, wrapped_key) VALUES (?, ?)", (credential_id, wrapped))
                if backed_up is not None:
                    connection.execute("INSERT INTO passkey_backup (id, backed_up) VALUES (?, ?)",
                                       (credential_id, int(backed_up)))
                if receipt is not None:
                    identifier, digest = receipt
                    connection.execute("INSERT INTO passkey_exchange_receipts VALUES (?, ?, ?)",
                                       (identifier, credential_id, digest))
        except sqlite3.IntegrityError:
            raise PasskeyError("credential-already-present") from None
        return True

    @staticmethod
    def _recorded_exchange(connection: sqlite3.Connection, identifier: str, digest: bytes) -> bool:
        row = connection.execute("""
            SELECT r.digest, p.id IS NOT NULL
            FROM passkey_exchange_receipts r LEFT JOIN passkeys p ON p.id = r.credential
            WHERE r.identifier = ?
        """, (identifier,)).fetchone()
        if row is None:
            return False
        if row[0] != digest:
            raise PasskeyError("exchange-conflict")
        if not row[1]:
            raise PasskeyError("exchange-already-consumed")
        return True

    @staticmethod
    def _load(connection: sqlite3.Connection, credential_id: bytes) -> tuple[bytes, bool | None]:
        row = connection.execute("""
            SELECT p.wrapped_key, b.backed_up FROM passkeys p
            LEFT JOIN passkey_backup b USING (id) WHERE p.id = ?
        """, (credential_id,)).fetchone()
        if row is None:
            raise PasskeyError("credential-unavailable")
        return row[0], None if row[1] is None else bool(row[1])

    def _read_key(self, connection: sqlite3.Connection, scope: PasskeyScope,
                  credential_id: bytes) -> tuple[ec.EllipticCurvePrivateKey, bool | None]:
        wrapped, backed_up = self._load(connection, credential_id)
        binding = _binding(scope, credential_id, backed_up, self._device)
        return _open_key(self._cipher, wrapped, binding), backed_up

    def _validate_retirement(self, connection: sqlite3.Connection, scope: PasskeyScope,
                             credential_id: bytes, replacement_id: bytes | None) -> None:
        self._read_key(connection, scope, credential_id)
        if replacement_id is not None:
            self._read_key(connection, scope, replacement_id)

    def _retire(self, scope: PasskeyScope, credential_id: bytes,
                replacement_id: bytes | None) -> PasskeyRetirement:
        if type(scope) is not PasskeyScope or not _valid_scope(scope):
            raise PasskeyError("invalid-lifecycle-scope")
        _require_id(credential_id)
        if replacement_id == credential_id:
            raise PasskeyError("replacement-must-differ")
        with closing(sqlite3.connect(self._database)) as connection:
            self._validate_retirement(connection, scope, credential_id, replacement_id)

        operation = "remove" if replacement_id is None else "replace"
        _require_approval(self._confirm_lifecycle, operation, scope, credential_id, replacement_id)
        if replacement_id is not None:
            try:
                _require_approval(self._verify_replacement, scope, credential_id, replacement_id)
            except PasskeyError:
                raise PasskeyError("replacement-unverified") from None

        with self._transaction() as connection:
            self._validate_retirement(connection, scope, credential_id, replacement_id)
            connection.execute("DELETE FROM passkey_backup WHERE id = ?", (credential_id,))
            connection.execute("DELETE FROM passkeys WHERE id = ?", (credential_id,))
            connection.execute("INSERT INTO passkey_retirements VALUES (?)",
                               (hashlib.sha256(credential_id).digest(),))
        return PasskeyRetirement(credential_id, replacement_id, scope.rp_id, scope.origin)

    def remove_passkey(self, scope: PasskeyScope, credential_id: bytes) -> PasskeyRetirement:
        """Retire this wallet's copy and return the site deregistration target."""
        return self._retire(scope, credential_id, None)

    def replace_passkey(self, scope: PasskeyScope, credential_id: bytes,
                        replacement_id: bytes) -> PasskeyRetirement:
        """Retire the old copy after a verified site sign-in with the new one."""
        _require_id(replacement_id)
        return self._retire(scope, credential_id, replacement_id)

    def register(self, ceremony: Ceremony, *, sync_eligible: bool = False) -> Registration:
        scope = _validate("register", ceremony)
        if type(sync_eligible) is not bool:
            raise PasskeyError("invalid-sync-configuration")
        if sync_eligible and not any(
            (tenant, account, source) == (scope.tenant, scope.account, self._device)
            for tenant, account, source, _ in self._sync_channels
        ):
            raise PasskeyError("sync-not-authorized")
        _require_approval(self._confirm_user, "register-sync" if sync_eligible else "register", ceremony, None)
        key = ec.generate_private_key(ec.SECP256R1())
        credential_id = secrets.token_bytes(32)
        backed_up = False if sync_eligible else None
        attestation = _attestation(key, credential_id, scope.rp_id, backed_up)
        self._store(scope, credential_id, key, backed_up)
        return Registration(credential_id, ceremony.client_data_json, attestation)

    def get_assertion(self, ceremony: Ceremony, credential_id: bytes) -> Assertion:
        scope = _validate("assert", ceremony)
        _require_id(credential_id)
        _require_approval(self._confirm_user, "assert", ceremony, credential_id)
        with self._transaction() as connection:
            key, backed_up = self._read_key(connection, scope, credential_id)
            auth_data = _authenticator_data(scope.rp_id, backed_up)
            signed_data = auth_data + hashlib.sha256(ceremony.client_data_json).digest()
            signature = key.sign(signed_data, ec.ECDSA(hashes.SHA256()))
        return Assertion(credential_id, ceremony.client_data_json, auth_data, signature, scope.user_handle)

    def _sync_envelope(self, scope: PasskeyScope, credential_id: bytes,
                       source: str | None, target: str | None) -> tuple[AESGCM, bytes]:
        if type(scope) is not PasskeyScope or not _valid_scope(scope):
            raise PasskeyError("invalid-sync-scope")
        _require_id(credential_id)
        if not _usable_identifier(source) or not _usable_identifier(target):
            raise PasskeyError("sync-not-authorized")
        cipher = self._sync_channels.get((scope.tenant, scope.account, source, target))
        if cipher is None:
            raise PasskeyError("sync-not-authorized")
        return cipher, _sync_binding(scope, credential_id, source, target)

    def _require_exportable(self, credential_id: bytes) -> None:
        with closing(sqlite3.connect(self._database)) as connection:
            _, backed_up = self._load(connection, credential_id)
        if backed_up is None:
            raise PasskeyError("credential-device-bound")

    def export_for_sync(self, scope: PasskeyScope, credential_id: bytes, target_device: str) -> bytes:
        cipher, binding = self._sync_envelope(scope, credential_id, self._device, target_device)
        self._require_exportable(credential_id)
        _require_approval(self._confirm_sync, "send", scope, credential_id, target_device)
        with self._transaction() as connection:
            key, backed_up = self._read_key(connection, scope, credential_id)
            if backed_up is None:
                raise PasskeyError("credential-device-bound")
            return _seal(cipher, _private_bytes(key), binding)

    def import_from_sync(self, scope: PasskeyScope, credential_id: bytes, source_device: str, sealed: bytes) -> None:
        cipher, binding = self._sync_envelope(scope, credential_id, source_device, self._device)
        _require_approval(self._confirm_sync, "receive", scope, credential_id, source_device)
        key = _open_key(cipher, sealed, binding)
        self._store(scope, credential_id, key, True)

    def _exchange(self, identifier: str, direction: str) -> tuple[PasskeyExchange, AESGCM]:
        if not _usable_identifier(identifier):
            raise PasskeyError("exchange-not-authorized")
        grant = self._exchange_grants.get(identifier)
        if grant is None:
            raise PasskeyError("exchange-not-authorized")
        exchange, cipher = grant
        endpoint = exchange.source if direction == "send" else exchange.recipient
        if endpoint != self._endpoint:
            raise PasskeyError("exchange-not-authorized")
        return exchange, cipher

    def export_exchange(self, identifier: str) -> bytes:
        exchange, cipher = self._exchange(identifier, "send")
        self._require_exportable(exchange.credential_id)
        _require_approval(self._confirm_exchange, "send", exchange)
        with self._transaction() as connection:
            key, backed_up = self._read_key(connection, exchange.scope, exchange.credential_id)
            if backed_up is None:
                raise PasskeyError("credential-device-bound")
            _verify_exchange_key(exchange, key)
            return _seal(cipher, _private_bytes(key), _exchange_binding(exchange))

    def import_exchange(self, identifier: str, sealed: bytes) -> str:
        exchange, cipher = self._exchange(identifier, "receive")
        _require_approval(self._confirm_exchange, "receive", exchange)
        key = _open_key(cipher, sealed, _exchange_binding(exchange))
        _verify_exchange_key(exchange, key)
        scope = replace(exchange.scope, account=exchange.recipient_account)
        receipt = (exchange.identifier, hashlib.sha256(sealed).digest())
        inserted = self._store(scope, exchange.credential_id, key, True, receipt=receipt)
        return "imported" if inserted else "already-imported"
