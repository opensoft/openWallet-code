# Reference passkey ceremonies

The openWallet runtime includes a development reference for ES256 WebAuthn
registration and assertion. It is an in-process interface for a trusted platform
adapter. The test fixture plays the roles of the platform and relying party.
Browser extension, OS provider, and live relying-party qualification remain open.

The platform adapter must establish the wallet tenant and account, verify the
browser origin and relying-party scope, obtain the relying party's current
challenge, and collect holder approval with both user presence and local user
verification. The callback receives the exact operation, immutable ceremony
context, and selected credential ID for an assertion. A refusal or verification
failure gives no response or signature. There is no network listener or
delegation-signing entry point for this reference.

The first profile uses a single exact HTTPS hostname for the relying-party ID,
an exact serialized origin, a 32-byte challenge, and a relying-party user handle.
It accepts top-level client data and binds the original client data bytes into
the signature. Registration returns a public COSE key in a WebAuthn
`none` attestation. Assertions use DER-encoded ES256 signatures and report
user presence and verification from the trusted adapter. The reference uses the
WebAuthn no-counter profile and selects a previously registered credential by
ID. The relying party must independently enforce fresh single-use challenges.

Each new credential has a separate P-256 key. The wallet stores the private key
encrypted with AES-GCM and binds it to the wallet tenant, account, relying party,
exact origin, user handle, and credential ID. The adapter must provide an
independent 256-bit storage key from its protected local store and keep the
wallet database in its private directory. The reference exercises this
interface with a disposable storage key. Hardware key protection, native user
verification, discoverable selection, sync, and recovery need separate
qualification. The public ceremony responses carry no private or recovery
material.

Run the fixture from the code leg with
`python -m pytest tests/passkeys -q`. It checks registration, verifies an
assertion using the public key from the attestation, and exercises wrong-origin,
wrong-account, wrong-challenge, holder-verification, and encrypted-storage
denials.

## Enrolled-device sync reference

Registration is device-bound by default. A trusted adapter can set
`sync_eligible=True` at registration when the holder has a configured outgoing
device pairing for the wallet account. The adapter receives the distinct
`register-sync` prompt. Eligibility is fixed for that credential. Existing
device-bound credentials require a separate registration to enable sync.

The two wallet endpoints use distinct device storage keys. The adapter supplies
a directed `SyncChannel` for the exact wallet tenant and account and its pair
of enrolled devices. Its independent 256-bit channel key is provisioned
securely to both wallets. Each direction, device pair, and account needs a
different key. Keep channel keys out of the database, mailbox, relay, and logs.

After trusted local verification and approval, `export_for_sync` seals an
eligible key for the configured recipient under AES-GCM. The relay handles
only ciphertext. `import_from_sync` requires its own local approval and checks
the exact source, recipient, tenant, account, relying-party ID, origin, user
handle, and credential ID. It stores the same credential under the recipient's
local key. A second import cannot overwrite an existing credential. The
recipient can sign in only after a separate WebAuthn holder-verification step.

Backup eligibility is fixed at registration. A device-bound credential keeps
both backup flags clear. The original eligible credential sets the eligibility
flag and leaves backup state clear because this slice has no returned receipt.
The receiving wallet sets both flags after the authenticated import. Changing
the stored eligibility flag invalidates the wrapped key.

Removing a channel from the adapter configuration prevents new transfers
through it. Rotate its key when re-enrolling a device. This reference assumes
trusted endpoints and does not distribute, recover, or remotely revoke
device keys. A recipient that already imported a key has its own local copy.
Native enrollment, transport, recovery, and device removal qualification
remain open. No part of this flow depends on openPass.

## Approved exchange and recovery reference

An exchange grant authorizes one eligible passkey, one operation, and two
exact wallet endpoints in the same tenant. The trusted local adapter supplies
the grant and a fresh, independent 256-bit key to the approved endpoints.
The source and destination keep distinct local storage keys. Each endpoint
verifies its holder and separately approves the exact exchange. The approval
callback receives the exchange metadata without the exchange key. Both wallets
check the SHA-256 fingerprint of the expected public key in DER SPKI form.

- Sharing lets an approved recipient in the same provider use the same
  relying-party account. It preserves the credential ID, origin, and site
  user handle. It creates an independent copy that the recipient controls.
- Transfer installs an encrypted copy in a different reference provider
  instance for the same holder. The source retains its original. Lifecycle
  controls and FIDO Credential Exchange interoperability need separate work.
- Recovery prepares an encrypted package for a specific preauthorized
  replacement before loss. A storage relay can retain the ciphertext. The
  holder must independently retain the protected replacement enrollment and
  exchange key. A replacement can import without the source wallet or its
  storage key.

Device-bound passkeys are refused and require new relying-party enrollment on
the new device. Never send the exchange key with the packet to the relay. The
recipient authenticates the packet and rewraps it in its own protected wallet.
The receipt commits in the same transaction as import. Retry with the same
packet and grant. The wallet reports an existing import without overwriting,
refuses a different packet for a consumed grant, and declines to recreate a
copy removed after import. Each action yields only ciphertext or a bounded
result. An already accepted copy remains separately controlled by its holder.

This development reference uses in-process trusted adapters and preconfigured
grants. It needs platform enrollment, secure key delivery and recovery UX,
native verification, and interoperable exchange qualification. Standalone
openPass is independent of the reference and passkey keys remain in openWallet.

## Local passkey retirement and replacement

A trusted adapter calls `remove_passkey(scope, credential_id)` after the holder
selects a wallet credential. The wallet checks the exact account and site scope
and requires local approval of the selected credential. It deletes the wrapped
key and backup entry and records a retirement digest in the same transaction.
The retired entry cannot sign or issue a new sync or exchange packet. A
previously issued packet cannot recreate the retired credential in that wallet.

To replace a passkey, first add the new passkey using the site's account
security settings. Verify a sign-in at that site with the new credential. Then
call `replace_passkey(scope, old_id, new_id)`. The adapter must confirm holder
approval and attest to successful site sign-in with the new credential for
that exact old and new pair. Both entries must still exist in the same wallet
scope when the retirement commits. Failure to verify the new credential
leaves the old entry usable.

Both operations return the affected credential ID, the site origin and RP ID,
and the status `deregistration-required`. Open the site's security settings and
remove the **old** registration there if it is still listed. Confirm the new
registration is still present after a replacement. The relying party controls
its registration list, and other wallet instances manage their own copies.
This reference exercises the local database lifecycle with synthetic site
verification. Native controls, live site qualification, removal across copies,
and protection against restoring an old database snapshot remain open.

## Read-only passkey availability

The in-process `PasskeyLookup` adapter advertises `passkey-lookup.v1`. The
transport establishes one `LookupEnrollment` with the authenticated client,
holder, wallet account, and tenant. The adapter checks authorization for each
operation and exact HTTPS origin. It must enforce transport authentication and
rate limits at its own boundary.

Send one request per selected login. Every request carries `version`,
`correlationId` (a fresh UUID), `operation` and `origin`. A lookup may add an
opaque `binding` or previously approved `reference`. Lookup reports bounded
availability and returns no credential handle or account record. A result
based on wallet inventory expires within 60 seconds.

Use `confirm` to open the wallet's check-only account chooser. The approved
reply provides a client- and site-bound opaque `binding`. Use `link` with that
binding to ask the wallet to select and approve a passkey explicitly. The
approved reply provides a `reference` for the same relying-party scope. A
reference resolver rechecks current wallet state before handing the credential
to the existing holder-verified WebAuthn flow. Removing or replacing a key
invalidates its old reference.

The reference checks existing wallet entries using their authenticated storage
scope, including entries created before lookup support. Wallet stores with
more than 1,024 entries return unavailable on unlinked inventory checks until
a scope index is available. The test-only stdio provider is available in
`tests/passkeys/lookup_fixture.py` for consumer acceptance. Native provider
registration and production transport enrollment need separate qualification.
