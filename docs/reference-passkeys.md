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
