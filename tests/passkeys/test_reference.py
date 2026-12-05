import base64
from dataclasses import replace
import hashlib
import io
import json
import secrets
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from openwallet_runtime.passkeys import Ceremony, PasskeyError, PasskeyWallet


def ceremony(operation, *, tenant="tenant-a", account="account-a", origin="https://login.example.test",
             rp_id="login.example.test", user_handle=b"site-user", **client_overrides):
    challenge = secrets.token_bytes(32)
    client_data = {
        "type": "webauthn." + operation,
        "origin": origin,
        "challenge": base64.urlsafe_b64encode(challenge).decode().rstrip("="),
        "crossOrigin": False,
    }
    client_data.update(client_overrides)
    return Ceremony(tenant, account, rp_id, origin, challenge, user_handle, json.dumps(client_data).encode())


def parse_attestation(blob):
    """Decode the definite-length CBOR types used in this WebAuthn fixture."""
    source = io.BytesIO(blob)

    def read_item():
        tag = source.read(1)[0]
        major, length = tag >> 5, tag & 31
        if length == 24:
            length = source.read(1)[0]
        assert length < 25 or (tag & 31) == 24
        if major in (0, 1):
            return length if major == 0 else -1 - length
        if major in (2, 3):
            raw = source.read(length)
            assert len(raw) == length
            return raw if major == 2 else raw.decode()
        assert major == 5
        return {read_item(): read_item() for _ in range(length)}

    attestation = read_item()
    assert source.read() == b""
    assert attestation["fmt"] == "none"
    assert attestation["attStmt"] == {}
    auth_data = attestation["authData"]
    id_length = int.from_bytes(auth_data[53:55])
    assert auth_data[37:53] == bytes(16)
    source = io.BytesIO(auth_data[55 + id_length:])
    cose = read_item()
    assert source.read() == b""
    assert {key: cose[key] for key in (1, 3, -1)} == {1: 2, 3: -7, -1: 1}
    return (auth_data, auth_data[55:55 + id_length],
            ec.EllipticCurvePublicNumbers(int.from_bytes(cose[-2]), int.from_bytes(cose[-3]), ec.SECP256R1()).public_key())


def test_registration_and_assertion_across_wallet_restart(tmp_path):
    database = tmp_path / "wallet.sqlite"
    storage_key = secrets.token_bytes(32)
    requested = []

    def verify_holder(operation, request, credential_id):
        requested.append((operation, request, credential_id))
        return True

    wallet = PasskeyWallet(database, storage_key=storage_key, confirm_user=verify_holder)
    create = ceremony("create")
    registered = wallet.register(create)
    auth_data, credential_id, public_key = parse_attestation(registered.attestation_object)
    assert credential_id == registered.credential_id
    assert registered.client_data_json == create.client_data_json
    rp_hash = hashlib.sha256(create.rp_id.encode()).digest()
    assert auth_data[:37] == rp_hash + b"\x45" + bytes(4)

    restarted = PasskeyWallet(database, storage_key=storage_key, confirm_user=verify_holder)
    request = ceremony("get")
    assertion = restarted.get_assertion(request, credential_id)
    assert assertion.credential_id == credential_id
    assert assertion.user_handle == request.user_handle
    assert assertion.authenticator_data == rp_hash + b"\x05" + bytes(4)
    assert assertion.client_data_json == request.client_data_json
    signed_bytes = assertion.authenticator_data + hashlib.sha256(assertion.client_data_json).digest()
    public_key.verify(assertion.signature, signed_bytes, ec.ECDSA(hashes.SHA256()))
    changed_client_data = ceremony("get").client_data_json
    with pytest.raises(InvalidSignature):
        public_key.verify(assertion.signature, assertion.authenticator_data + hashlib.sha256(changed_client_data).digest(),
                          ec.ECDSA(hashes.SHA256()))
    assert requested == [("register", create, None), ("assert", request, credential_id)]

    other = wallet.register(ceremony("create"))
    _, other_id, other_key = parse_attestation(other.attestation_object)
    assert other_id != credential_id
    assert other_key.public_numbers() != public_key.public_numbers()
    with sqlite3.connect(database) as connection:
        records = connection.execute("SELECT id, wrapped_key FROM passkeys").fetchall()
    assert {item[0] for item in records} == {credential_id, other_id}
    for _, wrapped in records:
        with pytest.raises(ValueError):
            serialization.load_der_private_key(wrapped, password=None)
    assert not hasattr(wallet, "sign")


@pytest.mark.parametrize("invalid_request", [
    {"origin": "https://other.example.test", "rp_id": "other.example.test"},
    {"origin": "https://login.example.test:8443"},
    {"account": "account-b"},
    {"tenant": "tenant-b"},
    {"user_handle": b"other-site-user"},
])
def test_credential_is_bound_to_exact_site_and_wallet_account(tmp_path, invalid_request):
    wallet = PasskeyWallet(tmp_path / "wallet.sqlite", storage_key=secrets.token_bytes(32),
                           confirm_user=lambda *_: True)
    registered = wallet.register(ceremony("create"))
    with pytest.raises(PasskeyError, match="credential-unavailable"):
        wallet.get_assertion(ceremony("get", **invalid_request), registered.credential_id)


def test_refuse_invalid_client_context_before_approving(tmp_path):
    def unexpected(*_):
        pytest.fail("invalid context must not reach the platform callback")

    wallet = PasskeyWallet(tmp_path / "wallet.sqlite", storage_key=secrets.token_bytes(32), confirm_user=unexpected)
    create = ceremony("create")
    invalid = (
        ceremony("get"),
        ceremony("create", crossOrigin=True),
        ceremony("create", topOrigin="https://outer.example.test"),
        ceremony("create", rp_id="other.example.test"),
        ceremony("create", origin="https://login.example.test/path"),
        ceremony("create", origin="http://login.example.test"),
        replace(create, challenge=secrets.token_bytes(32)),
        replace(create, client_data_json=create.client_data_json[:-1] + b', "origin":"https://login.example.test"}'),
        replace(create, client_data_json=b" " * 4097),
    )
    for request in invalid:
        with pytest.raises(PasskeyError, match="invalid-(ceremony|client-data)"):
            wallet.register(request)
    with pytest.raises(PasskeyError, match="invalid-ceremony"):
        wallet.get_assertion({"grant": "delegation-grant", "approval": True}, secrets.token_bytes(32))
    with sqlite3.connect(tmp_path / "wallet.sqlite") as connection:
        assert connection.execute("SELECT COUNT(*) FROM passkeys").fetchone() == (0,)


@pytest.mark.parametrize("decision", [False, None, 1])
def test_holder_verification_is_required_on_every_operation(tmp_path, decision):
    database = tmp_path / "wallet.sqlite"
    storage_key = secrets.token_bytes(32)
    unlocked = PasskeyWallet(database, storage_key=storage_key, confirm_user=lambda *_: True)
    credential = unlocked.register(ceremony("create"))

    wallet = PasskeyWallet(database, storage_key=storage_key, confirm_user=lambda *_: decision)
    with pytest.raises(PasskeyError, match="user-verification-required"):
        wallet.register(ceremony("create"))
    with pytest.raises(PasskeyError, match="user-verification-required"):
        wallet.get_assertion(ceremony("get"), credential.credential_id)
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT COUNT(*) FROM passkeys").fetchone() == (1,)


def test_copying_encrypted_storage_to_another_key_or_credential_fails(tmp_path):
    database = tmp_path / "wallet.sqlite"
    wallet = PasskeyWallet(database, storage_key=secrets.token_bytes(32), confirm_user=lambda *_: True)
    first = wallet.register(ceremony("create"))
    second = wallet.register(ceremony("create"))
    other_device = PasskeyWallet(database, storage_key=secrets.token_bytes(32), confirm_user=lambda *_: True)
    with pytest.raises(PasskeyError, match="credential-unavailable"):
        other_device.get_assertion(ceremony("get"), first.credential_id)
    with sqlite3.connect(database) as connection:
        connection.execute("UPDATE passkeys SET wrapped_key = (SELECT wrapped_key FROM passkeys WHERE id = ?) WHERE id = ?",
                           (first.credential_id, second.credential_id))
    with pytest.raises(PasskeyError, match="credential-unavailable"):
        wallet.get_assertion(ceremony("get"), second.credential_id)
