import base64
from contextlib import closing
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

from openwallet_runtime.passkeys import Ceremony, PasskeyError, PasskeyScope, PasskeyWallet, SyncChannel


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
    with closing(sqlite3.connect(database)) as connection:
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
    with closing(sqlite3.connect(tmp_path / "wallet.sqlite")) as connection:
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
    with closing(sqlite3.connect(database)) as connection:
        assert connection.execute("SELECT COUNT(*) FROM passkeys").fetchone() == (1,)


def test_copying_encrypted_storage_to_another_key_or_credential_fails(tmp_path):
    database = tmp_path / "wallet.sqlite"
    wallet = PasskeyWallet(database, storage_key=secrets.token_bytes(32), confirm_user=lambda *_: True)
    first = wallet.register(ceremony("create"))
    second = wallet.register(ceremony("create"))
    other_device = PasskeyWallet(database, storage_key=secrets.token_bytes(32), confirm_user=lambda *_: True)
    with pytest.raises(PasskeyError, match="credential-unavailable"):
        other_device.get_assertion(ceremony("get"), first.credential_id)
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("UPDATE passkeys SET wrapped_key = (SELECT wrapped_key FROM passkeys WHERE id = ?) WHERE id = ?",
                           (first.credential_id, second.credential_id))
    with pytest.raises(PasskeyError, match="credential-unavailable"):
        wallet.get_assertion(ceremony("get"), second.credential_id)

@pytest.fixture
def pairing(tmp_path):
    return SyncChannel("tenant-a", "account-a", "device-a", "device-b", secrets.token_bytes(32))


def open_device(tmp_path, channel, device, *, verification=lambda *_: True, confirmation=lambda *_: True,
                storage_key=None):
    return PasskeyWallet(tmp_path / (device + ".sqlite"), storage_key=storage_key or secrets.token_bytes(32),
                         confirm_user=verification, device=device, sync_channels=(channel,), confirm_sync=confirmation)


def test_eligible_key_signs_on_both_enrolled_devices(tmp_path, pairing):
    decisions = []

    def approve(*decision):
        decisions.append(decision)
        return True

    source = open_device(tmp_path, pairing, "device-a", verification=approve, confirmation=approve)
    target_key = secrets.token_bytes(32)
    target = open_device(tmp_path, pairing, "device-b", confirmation=approve, storage_key=target_key)
    create = ceremony("create")
    registration = source.register(create, sync_eligible=True)
    auth_data, credential_id, public_key = parse_attestation(registration.attestation_object)
    assert auth_data[32] == 0x4D
    scope = PasskeyScope(create.tenant, create.account, create.rp_id, create.origin, create.user_handle)

    with pytest.raises(PasskeyError, match="credential-unavailable"):
        target.get_assertion(ceremony("get"), credential_id)
    packet = source.export_for_sync(scope, credential_id, "device-b")
    with pytest.raises(ValueError):
        serialization.load_der_private_key(packet, password=None)
    target.import_from_sync(scope, credential_id, "device-a", packet)
    assert decisions == [
        ("register-sync", create, None),
        ("send", scope, credential_id, "device-b"),
        ("receive", scope, credential_id, "device-a"),
    ]
    with pytest.raises(PasskeyError, match="credential-already-present"):
        target.import_from_sync(scope, credential_id, "device-a", packet)
    target = open_device(tmp_path, pairing, "device-b", storage_key=target_key)
    for device, expected_flags in [(source, 0x0D), (target, 0x1D)]:
        request = ceremony("get")
        assertion = device.get_assertion(request, credential_id)
        assert assertion.authenticator_data[32] == expected_flags
        public_key.verify(assertion.signature, assertion.authenticator_data + hashlib.sha256(request.client_data_json).digest(),
                          ec.ECDSA(hashes.SHA256()))
    with closing(sqlite3.connect(tmp_path / "device-b.sqlite")) as connection:
        encrypted = connection.execute("SELECT wrapped_key FROM passkeys WHERE id = ?", (credential_id,)).fetchone()[0]
        assert encrypted != packet
        with pytest.raises(ValueError):
            serialization.load_der_private_key(encrypted, password=None)


def test_existing_device_bound_key_cannot_enter_sync_after_schema_upgrade(tmp_path, pairing):
    source_db = tmp_path / "device-a.sqlite"
    source_key = secrets.token_bytes(32)
    initial = PasskeyWallet(source_db, storage_key=source_key, confirm_user=lambda *_: True)
    registration = initial.register(ceremony("create"))
    credential_id = registration.credential_id
    with closing(sqlite3.connect(source_db)) as connection, connection:
        connection.execute("DROP TABLE passkey_backup")
    source = open_device(tmp_path, pairing, "device-a", storage_key=source_key)
    target = open_device(tmp_path, pairing, "device-b")
    scope = PasskeyScope("tenant-a", "account-a", "login.example.test", "https://login.example.test", b"site-user")

    assert source.get_assertion(ceremony("get"), credential_id).authenticator_data[32] == 0x05
    with pytest.raises(PasskeyError, match="credential-device-bound"):
        source.export_for_sync(scope, credential_id, "device-b")
    with pytest.raises(PasskeyError, match="credential-unavailable"):
        target.get_assertion(ceremony("get"), credential_id)
    # Changing the storage flag cannot promote an already wrapped device-bound key.
    with closing(sqlite3.connect(source_db)) as connection, connection:
        connection.execute("INSERT INTO passkey_backup VALUES (?, 0)", (credential_id,))
    with pytest.raises(PasskeyError, match="credential-unavailable"):
        source.export_for_sync(scope, credential_id, "device-b")


def test_sync_requires_current_pair_scope_consent_and_authenticated_packet(tmp_path, pairing):
    allowed = set()

    def confirm(operation, *_):
        return operation in allowed

    source_key = secrets.token_bytes(32)
    source = open_device(tmp_path, pairing, "device-a", confirmation=confirm, storage_key=source_key)
    target = open_device(tmp_path, pairing, "device-b", confirmation=confirm)
    registration = source.register(ceremony("create"), sync_eligible=True)
    credential_id = registration.credential_id
    scope = PasskeyScope("tenant-a", "account-a", "login.example.test", "https://login.example.test", b"site-user")
    with pytest.raises(PasskeyError, match="user-verification-required"):
        source.export_for_sync(scope, credential_id, "device-b")
    allowed.add("send")
    with pytest.raises(PasskeyError, match="sync-not-authorized"):
        source.export_for_sync(scope, credential_id, "device-c")
    with pytest.raises(PasskeyError, match="sync-not-authorized"):
        source.export_for_sync(replace(scope, account="another"), credential_id, "device-b")
    packet = source.export_for_sync(scope, credential_id, "device-b")
    with pytest.raises(PasskeyError, match="user-verification-required"):
        target.import_from_sync(scope, credential_id, "device-a", packet)
    allowed.add("receive")

    for bad_id, context, blob in [
        (credential_id, replace(scope, origin="https://login.example.test:9443"), packet),
        (credential_id, replace(scope, user_handle=b"someone-else"), packet),
        (secrets.token_bytes(32), scope, packet),
        (credential_id, scope, packet[:-1] + bytes([packet[-1] ^ 1])),
    ]:
        with pytest.raises(PasskeyError, match="credential-unavailable"):
            target.import_from_sync(context, bad_id, "device-a", blob)
    with pytest.raises(PasskeyError, match="sync-not-authorized"):
        target.import_from_sync(scope, credential_id, "device-c", packet)
    with pytest.raises(PasskeyError, match="sync-not-authorized"):
        target.import_from_sync(replace(scope, tenant="another"), credential_id, "device-a", packet)
    other = open_device(tmp_path, replace(pairing, target_device="device-c"), "device-c")
    with pytest.raises(PasskeyError, match="credential-unavailable"):
        other.import_from_sync(scope, credential_id, "device-a", packet)

    current = PasskeyWallet(tmp_path / "device-a.sqlite", device="device-a", storage_key=source_key,
                            confirm_user=lambda *_: True)
    with pytest.raises(PasskeyError, match="sync-not-authorized"):
        current.export_for_sync(scope, credential_id, "device-b")
    with pytest.raises(PasskeyError, match="sync-not-authorized"):
        current.register(ceremony("create"), sync_eligible=True)


def test_pair_key_must_be_distinct_from_local_storage_and_needs_sync_consent(tmp_path, pairing):
    database = tmp_path / "wallet.sqlite"
    pg = {"device": "device-a", "sync_channels": (pairing,), "confirm_user": lambda *_: True}
    with pytest.raises(PasskeyError, match="invalid-sync-configuration"):
        PasskeyWallet(database, **pg, storage_key=secrets.token_bytes(32))
    with pytest.raises(PasskeyError, match="invalid-sync-configuration"):
        PasskeyWallet(database, **pg, storage_key=pairing.key, confirm_sync=lambda *_: True)
