# hellas-attestation

Verifies who a requester is talking to before it sends a request. A provider
publishes an enrollment bundle; the requester pins the bundle's content id
out of band and checks every connection against that pin.

## Enrollment

The bundle (`ProviderEnrollmentBundle`, in `hellas-rpc`) holds a signed
`ProviderGenesisStatement` naming the provider's root, producer and transport
keys, plus an optional platform enrollment. There are two root kinds:

- `Software`: the root key signs the statement. There is no platform evidence.
- `SecureEnclave`: the root key is an Apple App Attest key. The bundle carries
  Apple's attestation object, and the root proof is an App Attest assertion
  over the statement.

The pin is `ContentId` of the canonical bundle bytes.

## Checks at open

`hellas-client`'s `confidential_open` sends a random nonce and checks the
response, in this order:

1. The returned bundle hashes to the pin.
2. The enrollment verifies. For `Software`, the root signature over the
   statement. For `SecureEnclave`, `ApplePolicy::register` runs
   `register_apple` (certificate chain to Apple's pinned root CA at the anchor
   time, macOS platform, key ACL, attestation nonce) and requires the RP ID to
   match an accepted app ID (`DEFAULT_APP_ID`, the Gate app, unless the
   requester sets others). `verify_apple_provider_genesis` then checks that the
   statement's root key is the attested key and that its assertion verifies,
   and the policy's optional CDHash pins are applied.
3. The statement's transport key equals the live QUIC peer's key.
4. The open proof covers `open_proof_binding(exporter, nonce, producer key,
   pin, ALPN)`, where the exporter comes from this QUIC connection. A software
   provider signs it with its producer key. An Apple provider returns an App
   Attest assertion, which must pass the same CDHash policy and whose counter
   must advance in the requester's `AssertionCounterStore`.

Any failure is an error and the request is not sent. Providers produce both
proofs through `RootProver`.

## Not on chain

Attestation is a requester-side admission check. The kernel and chain do not
see it; channels settle between ordinary keys either way.

## Limits

- The statement does not name the provider's settlement key, so nothing here
  ties the attested identity to the key a channel is opened with.
- A `Software` root pins an identity but says nothing about the machine.
- It does not protect against Apple, kernel or hardware flaws, or a build the
  requester wrongly accepted.
- It says nothing about whether a computation was performed correctly.
