from dataclasses import replace
import json
import secrets
from uuid import uuid4

import pytest

from openwallet_runtime.passkey_lookup import LOOKUP_VERSION, LookupEnrollment, PasskeyLookup
from openwallet_runtime.passkeys import PasskeyError, PasskeyScope, PasskeyWallet
from test_reference import ceremony


ORIGIN = "https://login.example.test"
SCOPE = PasskeyScope("tenant-a", "account-a", "login.example.test", ORIGIN, b"site-user")
ENROLLMENT = LookupEnrollment("openpass", "enrolled-client", "tenant-a", "account-a", "verified-holder")


def call(provider, operation, **fields):
    query = {"version": LOOKUP_VERSION, "correlationId": str(uuid4()), "origin": ORIGIN,
             "operation": operation, **fields}
    result = provider.request(query)
    assert result["correlationId"] == query["correlationId"]
    return result


def test_lookup_confirmation_custody_and_lifecycle(tmp_path):
    consulted = []
    approvals = []
    locked = False
    linked = False
    selected = SCOPE
    allowed = True

    def confirm(origin):
        consulted.append(origin)
        return selected

    def link(scope, credentials):
        approvals.append(scope)
        return credentials[0] if linked else None

    wallet = PasskeyWallet(tmp_path / "wallet.sqlite", storage_key=secrets.token_bytes(32),
                           confirm_user=lambda *_: True, confirm_lifecycle=lambda *_: True,
                           verify_replacement=lambda *_: True)
    options = dict(authorize=lambda enrolled, _, origin: enrolled == ENROLLMENT and origin == ORIGIN and allowed,
                   unlocked=lambda: not locked, confirm_account=confirm, approve_link=link, clock=lambda: 100)
    provider = PasskeyLookup(wallet, ENROLLMENT, **options)
    first = wallet.register(ceremony("create")).credential_id
    assert LOOKUP_VERSION in provider.capabilities
    assert call(provider, "lookup")["status"] == "selection-required"
    assert consulted == []
    reply = call(provider, "confirm")
    binding = reply["binding"]
    assert set(reply) == {"version", "correlationId", "status", "binding"}
    assert approvals == []
    matched = call(provider, "lookup", binding=binding)
    assert matched["status"] == "available"
    assert matched["expiresAt"] == 160_000
    assert set(matched) == {"version", "correlationId", "status", "expiresAt"}
    assert b"site-user" not in json.dumps(matched).encode()
    with pytest.raises(PasskeyError, match="credential-unavailable"):
        provider.resolve_for_use(ORIGIN, binding)

    locked = True
    assert call(provider, "lookup", binding=binding)["status"] == "locked"
    locked = False
    allowed = False
    assert call(provider, "lookup", binding=binding)["status"] == "unavailable"
    allowed = True
    assert call(provider, "link", binding=binding)["status"] == "unavailable"

    linked = True
    ref = call(provider, "link", binding=binding)["reference"]
    assert provider.resolve_for_use(ORIGIN, ref) == (SCOPE, first)
    assert call(provider, "lookup", reference=ref)["status"] == "available"
    replacement = wallet.register(ceremony("create")).credential_id
    wallet.replace_passkey(SCOPE, first, replacement)
    assert call(provider, "lookup", reference=ref)["status"] == "reference-unavailable"
    assert call(provider, "lookup", binding=binding)["status"] == "available"
    with pytest.raises(PasskeyError, match="credential-unavailable"):
        provider.resolve_for_use(ORIGIN, ref)
    wallet.remove_passkey(SCOPE, replacement)
    assert call(provider, "lookup", binding=binding)["status"] == "no-match"

    for scope in (replace(SCOPE, tenant="other"), replace(SCOPE, account="other"),
                  replace(SCOPE, origin=ORIGIN + ":9443")):
        selected = scope
        assert call(provider, "confirm")["status"] == "unavailable"


def test_lookup_refuses_context_substitution_without_returning_wallet_data(tmp_path):
    wallet = PasskeyWallet(tmp_path / "wallet.sqlite", storage_key=secrets.token_bytes(32),
                           confirm_user=lambda *_: True)
    options = dict(authorize=lambda *_: True, unlocked=lambda: True, confirm_account=lambda _: SCOPE,
                   approve_link=lambda _, ids: ids[0])
    provider = PasskeyLookup(wallet, ENROLLMENT, **options)
    bound = call(provider, "confirm")["binding"]
    for changes in ({"client": "other"}, {"enrollment": "other"}, {"holder": "other"},
                    {"tenant": "other"}, {"account": "other"}):
        other = PasskeyLookup(wallet, replace(ENROLLMENT, **changes), **options)
        result = call(other, "lookup", binding=bound)
        assert result["status"] == "unavailable"
        assert set(result) == {"version", "correlationId", "status"}
    for fields in ({"origin": ORIGIN + ":9443"}, {"origin": ORIGIN + "/login"}, {"version": "unknown"},
                   {"username": "other"}):
        assert call(provider, "lookup", binding=bound, **fields)["status"] == "unavailable"
