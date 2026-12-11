"""Account-scoped discovery for the trusted openWallet handoff adapter.

Only the authenticated adapter constructs this session and opens the wallet's
chooser. The wire request never supplies caller, account, tenant or holder.
"""
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
import re
import secrets
import sqlite3
import time
from collections.abc import Callable
from urllib.parse import urlsplit

from .passkeys import (
    PasskeyError, PasskeyScope, PasskeyWallet, _base64url, _origin_matches,
    _seal, _usable_identifier, _valid_scope,
)
from cryptography.exceptions import InvalidTag


LOOKUP_VERSION = "passkey-lookup.v1"
REFERENCE_VERSION = "openpass-wallet-preview-1"
_OPAQUE = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
_CORRELATION = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
# Leave headroom below the consumer ceiling for clock differences.
_RESULT_LIFETIME_MS = 55_000
_MAX_LOCAL_ENTRIES = 1024


@dataclass(frozen=True)
class LookupEnrollment:
    client: str
    enrollment: str
    tenant: str
    account: str
    holder: str


class PasskeyLookup:
    """One authenticated client enrollment, with live adapter policy callbacks."""

    capabilities = (LOOKUP_VERSION,)

    def __init__(self, wallet: PasskeyWallet, enrollment: LookupEnrollment, *,
                 authorize: Callable[[LookupEnrollment, str, str], bool],
                 unlocked: Callable[[], bool],
                 confirm_account: Callable[[str], PasskeyScope | None],
                 approve_link: Callable[[PasskeyScope, tuple[bytes, ...]], bytes | None],
                 clock: Callable[[], float] = time.time):
        if type(enrollment) is not LookupEnrollment or not all(_usable_identifier(v) for v in vars(enrollment).values()):
            raise ValueError("invalid-lookup-enrollment")
        self._wallet = wallet
        self._enrollment = enrollment
        self._authorize = authorize
        self._unlocked = unlocked
        self._confirm_account = confirm_account
        self._approve_link = approve_link
        self._clock = clock
        with wallet._transaction() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS passkey_lookup_handles (
                    digest BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL
                ) STRICT
            """)

    def _aad(self, origin: str, kind: str, digest: bytes) -> bytes:
        return json.dumps(
            ["openWallet/passkey-lookup/v1", *vars(self._enrollment).values(), origin, kind, digest.hex()],
            separators=(",", ":"),
        ).encode()

    def _issue(self, db: sqlite3.Connection, scope: PasskeyScope, kind: str, credential_id: bytes | None = None) -> str:
        handle = _base64url(secrets.token_bytes(32))
        digest = hashlib.sha256(handle.encode()).digest()
        value = json.dumps([scope.user_handle.hex(), credential_id.hex() if credential_id else None]).encode()
        sealed = _seal(self._wallet._cipher, value, self._aad(scope.origin, kind, digest))
        db.execute("INSERT INTO passkey_lookup_handles VALUES (?, ?)", (digest, sealed))
        return handle

    def _read(self, db: sqlite3.Connection, origin: str, kind: str, handle: str) -> tuple[PasskeyScope, bytes | None]:
        digest = hashlib.sha256(handle.encode()).digest()
        row = db.execute("SELECT value FROM passkey_lookup_handles WHERE digest = ?", (digest,)).fetchone()
        if row is None:
            raise ValueError("unavailable")
        sealed = row[0]
        user, credential = json.loads(self._wallet._cipher.decrypt(sealed[:12], sealed[12:], self._aad(origin, kind, digest)))
        return (PasskeyScope(self._enrollment.tenant, self._enrollment.account, urlsplit(origin).hostname,
                            origin, bytes.fromhex(user)), bytes.fromhex(credential) if credential else None)

    def _scope_allowed(self, scope: PasskeyScope, origin: str) -> bool:
        return (type(scope) is PasskeyScope and _valid_scope(scope)
                and (scope.tenant, scope.account, scope.origin)
                == (self._enrollment.tenant, self._enrollment.account, origin))

    def _active(self, db: sqlite3.Connection, scope: PasskeyScope, target: bytes | None = None) -> list[bytes]:
        rows = [(target,)] if target is not None else db.execute(
            "SELECT id FROM passkeys LIMIT ?", (_MAX_LOCAL_ENTRIES + 1,)
        ).fetchall()
        if len(rows) > _MAX_LOCAL_ENTRIES:
            raise ValueError("unavailable")
        found = []
        for (credential_id,) in rows:
            try:
                self._wallet._read_key(db, scope, credential_id)
            except PasskeyError:
                continue
            found.append(credential_id)
        return found

    def request(self, message: object) -> dict:
        """Handle the bounded wire request over an already-authenticated transport."""
        correlation = message.get("correlationId") if type(message) is dict else None
        reply = {"version": LOOKUP_VERSION, "correlationId": correlation if isinstance(correlation, str)
                 and _CORRELATION.fullmatch(correlation) else None, "status": "unavailable"}
        if (type(message) is not dict or reply["correlationId"] is None
                or set(message) - {"version", "correlationId", "operation", "origin", "binding", "reference"}
                or message.get("version") != LOOKUP_VERSION):
            return reply
        origin, action = message.get("origin"), message.get("operation")
        binding, reference = message.get("binding"), message.get("reference")
        if (not isinstance(origin, str) or action not in ("lookup", "confirm", "link")
                or any(v is not None and (not isinstance(v, str) or not _OPAQUE.fullmatch(v)) for v in (binding, reference))
                or (action == "confirm" and (binding is not None or reference is not None))
                or (action == "link" and (binding is None or reference is not None))):
            return reply
        try:
            if not _origin_matches(origin, urlsplit(origin).hostname):
                return reply
            if self._authorize(self._enrollment, action, origin) is not True:
                return reply
            if self._unlocked() is not True:
                return {**reply, "status": "locked"}
            if action == "confirm":
                scope = self._confirm_account(origin)
                if (not self._scope_allowed(scope, origin)
                        or self._authorize(self._enrollment, action, origin) is not True
                        or self._unlocked() is not True):
                    return reply
                with self._wallet._transaction() as db:
                    return {**reply, "status": "confirmed", "binding": self._issue(db, scope, "account")}
            if not (binding or reference):
                return {**reply, "status": "selection-required"}
            with closing(sqlite3.connect(self._wallet._database)) as db, db:
                db.execute("BEGIN")
                linked = self._read(db, origin, "reference", reference) if reference else None
                scope = self._read(db, origin, "account", binding)[0] if binding else linked[0]
                if linked and linked[0] != scope:
                    return reply
                active = self._active(db, scope, linked[1] if linked else None)
            if action == "link":
                if not active:
                    return reply
                selected = self._approve_link(scope, tuple(active))
                if type(selected) is not bytes or selected not in active:
                    return reply
                if self._authorize(self._enrollment, action, origin) is not True or self._unlocked() is not True:
                    return reply
                with self._wallet._transaction() as db:
                    if not self._active(db, scope, selected):
                        return reply
                    return {**reply, "status": "approved", "reference": self._issue(db, scope, "reference", selected)}
            status = "available" if active else "reference-unavailable" if linked else "no-match"
            return {**reply, "status": status, "expiresAt": int(self._clock() * 1000) + _RESULT_LIFETIME_MS}
        except (ValueError, TypeError, sqlite3.Error, InvalidTag):
            return reply

    def resolve_for_use(self, origin: str, reference: str) -> tuple[PasskeyScope, bytes]:
        """Revalidate the stored reference before the existing holder-verified ceremony."""
        if not isinstance(reference, str) or not _OPAQUE.fullmatch(reference) or self._authorize(self._enrollment, "use", origin) is not True:
            raise PasskeyError("credential-unavailable")
        if self._unlocked() is not True:
            raise PasskeyError("credential-unavailable")
        try:
            with closing(sqlite3.connect(self._wallet._database)) as db, db:
                db.execute("BEGIN")
                scope, credential = self._read(db, origin, "reference", reference)
                self._wallet._read_key(db, scope, credential)
                return scope, credential
        except (ValueError, TypeError, sqlite3.Error, InvalidTag):
            raise PasskeyError("credential-unavailable") from None
