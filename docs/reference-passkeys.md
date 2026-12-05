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
