# Paid Fetch and provider payload retention

Paid Fetch shares the existing channel authorization, execution gate, delivery,
payment certificate, and settlement flow with Compute. A Fetch channel's
`InvocationPolicy` admits Fetch; the admission commits to its route, contract and
resource limits. The payment policy binds the price. The signed payment terms
commit the block margins for each job, the response window for closing the
channel, the evidence maturity window and the minimum filing opportunity. Both profiles use
SQLite channel journals.

Paid HTTP Fetch pays for any complete response that verifies against the
signed job terms, whatever its HTTP status ([why](../../docs/paid-gateway.md#buy)).

Canonical paid-work and grant records, prepared inputs, and usage accounting live in
`hellas_channel::model` and `hellas_authority::model`. RPC owns generated messages and signed-transcript codecs.

## Provider storage

The Fetch profile requires `Retention::Ephemeral`. Every channel journal is
metadata-only; content is retained separately per job. Live requests and responses are
fully verified before their accounting records are committed.

The journal persists authorizations, signatures, request/result digests, running
and delivery markers, payment certificates, ledger state, and close state.
It omits prepared requests and output transcripts from both append records and
rotation checkpoints. Those bodies exist in memory while the job is active.
The paid executor invokes the configured Fetch route directly, without passing
through a separate transcript store or replay cache. Upstream and projection
faults are reduced to fixed error messages before they reach the paid-work
driver's logs.

Fetch channels open metadata-only journals on both endpoints: a client
restart cannot reconstruct a lost request or replay a received response,
though a delivered result's retained evidence still settles payment.
This policy covers application-managed storage; it does not establish the
upstream API's retention policy or replace host memory/swap/crash-dump
controls.

## Restart behavior

| Provider state before restart | Recovery |
| --- | --- |
| Accepted, not dispatched | Input is gone; do not dispatch automatically |
| Running | Outcome is indeterminate; do not invoke again |
| Result recorded | Signed result metadata survives; response body cannot be delivered or replayed |
| Already delivered | Client can still submit its signed payment; duplicate submissions are idempotent |
| Paid | Payment and settlement recovery continue from durable metadata |

Existing deadline and close rules still apply to jobs whose bodies were lost.
The records release reserved credit at every terminal. Credit is charged only
when the provider released a payable result in time and a timely observation
then passed its payment deadline unpaid. A disconnect can prevent the payer from
receiving the complete terminal after the worker releases it. The local credit
policy records the unpaid release without inferring receipt by the payer.

A paid journal records its stable side A or B. Each signed job selects its worker and its opposite payer. The two payer lanes keep independent nonce high-water marks, reservations, credit and durable cumulative certificates. Opening a
journal as another kind fails.

## CLI

Use a [job folder](../../docs/jobs.md) to keep the caller input reusable:

```sh
hellas transact --job ./job --provider ENROLLMENT_ID@NODE_ID -o ./result
hellas fetch https://example.com/data --provider ENROLLMENT_ID@NODE_ID --pay 20 \
  --contract http --spki-sha256 LEAF_SPKI_SHA256 --save-job ./request -o ./response
hellas transact --settle --provider ENROLLMENT_ID@NODE_ID
```

The helper runs under the Fetch contract its caller names and calls the same
transaction as a raw folder; a quote that does not admit it is refused. The provider's owner-approved
`PaidPolicy` fixes its contract, route, price and resource limits. Chain
configuration holds chain pins and journal locations. See the
[paid gateway guide](../../docs/paid-gateway.md) for provider and wallet setup.

The route must also exist in the provider's Fetch route configuration.
Route-wide capabilities and shared Fetch concurrency limits remain enforced.
The mounted Work channel authorizes its jobs.

## Generic HTTPS and App Attest

The HTTP Fetch contract interprets the caller-signed HTTPS request described
in [the HTTPS guide](../providers/HTTPS.md). The body binds the full URL,
method, headers, binary request body, TLS roots, additional SPKI pins, account
alias, and response-size ceiling. The result signs HTTP status, headers and
exact response bytes. No upstream vendor needs to be compiled into Gate.

To sell this interpreter, admit it in the `[fetch]` section of the provider's
paid-work config; its route policy can use:

```toml
[fetch.route.OpenFetch]
require_spki_pin = false
allowed_hosts = []
```

An empty list permits any public host, subject to the operator's independently
configured egress restrictions. A nonempty list matches exact host names.
The host and required-pin conditions are checked before paid acceptance.
The HTTPS driver enforces certificate validation and address restrictions at
connection time. A registered route such as `http/request` must implement the
HTTP manifest. The paid policy's byte/frame limits must cover the encoded HTTP
response as well as its envelopes (base64 expands binary bodies).

`hellas fetch --contract http` names the HTTPS descriptor built into the release;
`--contract FILE` names an exact descriptor. The contract is never taken from the
provider's quote. Paid clients take a provider address `ENROLLMENT_ID@NODE_ID`.
Apple providers must also match the [requester's Apple policy](../../docs/paid-gateway.md).
The signed offer carries the provider enrollment, channel policy, timing terms
and both sides’ caps, deposits, penalties and forfeiture routes. Every paid
Work and WorkSetup connection verifies a fresh Open proof before sending its
request. The proof binds the TLS exporter, nonce, service ALPN, enrollment and
producer key; the producer must also be the payment channel's provider.
Result verification takes the assurance from the client's signed input and
rejects a weaker output scheme.

## Application interface

`hellas-sdk` is the application boundary for both CLI and signed hosts:

- `paid_client::PaidWorkSession` authenticates the provider, resumes journaled
  jobs, verifies results and pays. A standalone session owns its payer observer.
  The daemon observes each funded channel across requests and configuration changes,
  and its gateway sessions attach to that channel. `hellas_sdk::transact` executes folders and helper-built jobs.
- `grant_client::GrantSession` owns a private grant channel and records its
  jobs in the home's database. It lives in `hellas-client`
  (`hellas_client::grant`, the `grant` feature), so a device can run granted
  Fetch without the host parts;
  `hellas_client::grant::AccessClient` opens one access file and runs Fetch
  jobs under it. Both session types use `WorkLink` for authenticated transport
  and the common Work policy and transcript verification code.
- `PreparedInvocation` and `InvocationPolicy` select Compute or Fetch. Each
  profile validates its own canonical input, bounds and terminal result; the
  payment lifecycle does not interpret HTTP or model output.
- `daemon::Core` runs the same document for the CLI and embedding hosts. It
  validates local/Fetch resources before binding iroh, retains admitted backends
  across configuration changes, and uses the host's enrollment and root prover.
  Resources and budgets commit atomically with that document. Grant and Paid
  work share the provider listener and its authority.
- `HttpFetchRequest` and `HttpFetchResponse` express HTTPS semantics. The Fetch
  backend executes an admitted request; canonical transcript verification checks
  its result under the assurance requested by the caller.

The native host SDK composes both funding modes in one build; funding is explicit
runtime configuration. Consumers needing only the underlying grant protocol or
ledger can use `hellas-rpc` and `hellas-channel` and `hellas-authority` without a chain runtime.

Both funding paths reserve a `WorkPermit` before entering the executor queue.
`AdmittedWork` carries that permit into `RunningWork`, which owns it until the
physical invocation ends. Live Grant and Paid acceptance reserve their selected backend before co-signing;
recovered paid obligations wait for capacity. Grant execution and gateway tasks are
joined at shutdown, including after a journal failure. Provider and gateway
shutdown return errors after cleanup, so callers must handle the result.

A session serializes its jobs. After cancellation, recover the journal before
admitting another job. Compute step loops deliver one signed, chained event per
step; Fetch currently returns a complete bounded response. Fetch journals are
metadata-only on both endpoints.

Apple App Attest requires a provisioned, signed macOS host. The
`apple-app-attest` assurance setting requires that provider root.
`producer-signed` also accepts software roots. The Apple policy applies
whenever the provider presents a Secure Enclave root.

Tests inspect provider journal files after each commit and rotation, reopen
them after simulated process loss, verify payment recovery without bodies,
and cover both signed result schemes. Local TLS tests exercise roots, pins,
wrong hostnames, redirects, address restrictions and response bounds. Portable
App Attest tests cover connection/service binding and replay counters. They do
not contact a paid upstream or enroll a real Apple device.

Each request selects its funding kind and channel ID. A paid channel has one
edge. Raise discharges an open turn and sets the floor for the opposite
payer's lane. A watcher can also concede its turn. Either side can keep
raising its incoming floor until the response deadline. The worker retains each
valid certificate. If its current close can omit the amount, it reports that
confirmation is pending and wakes its watcher. The finalized floor secures the
payment. After the raise deadline an uncovered certificate remains available
for cooperative settlement only. A default at the deadline leaves the lane floors intact
and charges the missed-turn penalty from the responsible side's deposit.
Either close pays the recorded lanes and faults. Agreed permits a jointly signed
increase in the final lanes and waives unfiled evidence.
