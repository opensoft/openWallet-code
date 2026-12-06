"""Disposable stdio provider for consumer conformance tests.

The test harness represents the authenticated, enrolled holder and approves
its own synthetic wallet prompts. Run this fixture only in a test process.
"""
import json
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory

from openwallet_runtime.passkey_lookup import LookupEnrollment, PasskeyLookup
from openwallet_runtime.passkeys import PasskeyScope, PasskeyWallet
from test_reference import ceremony


def main():
    site = "https://login.example.test"
    scope = PasskeyScope("tenant-a", "account-a", "login.example.test", site, b"site-user")
    enrollment = LookupEnrollment("openpass", "browser-fixture", scope.tenant, scope.account, "disposable-holder")
    with TemporaryDirectory() as temp:
        wallet = PasskeyWallet(Path(temp) / "wallet.sqlite", storage_key=secrets.token_bytes(32),
                               confirm_user=lambda *_: True, confirm_lifecycle=lambda *_: True)
        credential = wallet.register(ceremony("create")).credential_id
        lookup = PasskeyLookup(wallet, enrollment, authorize=lambda _, action, origin: origin == site,
                               unlocked=lambda: True, confirm_account=lambda _: scope,
                               approve_link=lambda _, ids: ids[0])
        for line in sys.stdin:
            packet = json.loads(line)
            if packet == {"fixture": "retire"}:
                wallet.remove_passkey(scope, credential)
                result = {"status": "retired"}
            else:
                result = lookup.request(packet)
            print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
