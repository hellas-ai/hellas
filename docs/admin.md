# Node administration

A principal is a person or bot, identified by one P-256 key. A node holds
only machine keys: an iroh transport key for QUIC and a secp256k1 node key.
`--home` (default `~/.hellas`) selects the directory holding
the node's keys and state (`<home>/identity`). The CLI acts for the home's
principal key, `<home>/principal.key`, a private software key created on first
use by every command that acts for a principal. `--passkey FILE` (32 raw bytes
or 64 hex digits) points at a key held outside the home instead, as services do
with secrets under `/run`.

Start the daemon with `hellas serve`, pair its invite, then configure packages
with `hellas route add PATH`. Fetch upstreams use `hellas backend add NAME URL
--key-file FILE` and `hellas route add MODEL@NAME`. The verbs build one complete
document and send one atomic `Configure`; `hellas routes` reads `Watch`.
Each configured package or upstream publishes bounded resources that allowances
can select. A program executes with the provider user's permissions; process
isolation contains failures but is not a sandbox. Sharing a resource that admits
arbitrary Compute requires `share --knowingly-unsafe`.

A node with no owner prints one `hellas-invite:` line and
waits. `hellas pair INVITE [--name NAME]` claims it with the home principal key.
The pairing owner receives one year of full node administration, and the
profile, kept at `<home>/nodes/NAME/profile.json` (`NAME` defaults to
`default`), retains the node pin from the authenticated invite. An explicit
different `--node` is rejected. See the
[sharing section](../README.md#2-share-your-gpu).

Node administration requires a scoped application credential and explicit
operation grants. A credential is issued to a principal and held by a device: it
records the node key of the device that holds it. Each session proves the
credential's secret plus one of two keys over a digest bound to the live
connection:

- a **passkey session**: the subject's passkey asserts the digest;
- a **daily session**: the holder's node key signs it.

Step-up operations require a passkey session and refuse a daily one: issuing or
revoking credentials, issuing grants that name another principal or carry
administrative rights, and binding a provider. The same HostControl service
checks local TLS and remote QUIC calls. Socket ownership only limits admission.
It grants no application rights. The node writer rechecks current credentials and
grants before each effect.

Online `admin`, `share` and daemon configuration commands use the only paired
node. With no paired node, they use the local owner profile created by
`hellas --passkey KEY serve --config FILE` in the same home. Pass `--profile`
to select a different profile or choose among several paired nodes.
With a principal key (the home's `principal.key`, or `--passkey`) the
session is a passkey session; without one, the node key in `<home>/identity`
opens a daily session:

```sh
hellas admin status
hellas admin grant change.json
hellas admin issue-credential --scope recipient-scope.json --holder recipient-holder.json --credential-out recipient.credential
hellas admin revoke-credential --credential-id ID --expected-revision 1
hellas admin bind-provider --enrollment provider.enrollment
hellas admin work allowance.json
hellas admin work export.json --offer-out recipient.offer
hellas admin --profile remote.json --node node.enrollment --address 192.0.2.10:9000 status
```

`status` requires `host.status` on this authority's host resource. It includes the
machine budget the node's grant configuration applies (see below).
`work` also accepts `SetPaidPolicy { expected_revision, policy }` to set the
provider's price, execution limits and automatic-offer bounds. It requires the
authority owner's passkey session and `work.paid.configure` on the machine
resource. The node generates the policy salt and retains the original terms
with each signed offer; changing the standing policy does not alter open channels.
Use `hellas admin work docs/examples/faucet-provider.json` for the first approval;
its `SetPaidPolicy.expected_revision` is 0. Keep the returned revision for the
next edit. The policy commits separate caps and deposits for A and B. Each deposit has
three penalty amounts and a route for forfeited value. All seven timing fields
are finalized block counts. If the response or filing window is omitted, the
provider converts 10 minutes or 1 hour respectively to blocks using the
observed finalized block rate. A secured channel defaults its evidence window
to admission + dispatch + delivery + filing. The offer includes the resulting
block counts. An omitted deposit defaults to violation + max(understate, miss),
and an omitted award defaults to that deposit.

An owner can delegate a deposit using
`--deposit-max`, `--deposit-max-award`, `--deposit-max-job-price` and
`--deposit-expiry`. Include `--deposit-remainder` when the route has a remainder
destination. A plain delegation can fund a cap with zero deposit.
The [paid work guide](paid-gateway.md#sell) explains the complete JSON
policy, evaluator selection and funding amounts. The provider runs each Catena job in a
separate worker process. That isolation is crash/timeout containment, not a
sandbox, and there is no memory metering. Requesters pay only for a result
signed by this provider that matches their job; Hellas does not re-run it.

`grant` accepts the
Auth crate's `GrantCommand` JSON, including its explicit authorization grant and
any required revision. Grant issuance and credential scope both bound the action;
there is no blanket admin boolean. Possessing a passkey alone is insufficient.
Each command prints its record; the record's `caller.before` revision plus one is
the new revision of the grant it changed, and revisions are never reused. Only node grants issue or revise grants; delegated rights cascade with their
parent instead. An administrator cannot assign itself administrative rights, and its
own execution grants cannot outlive its authorization. The bootstrap grant changes
only through offline recovery. Revoked and expired grants are reclaimed when the
table is full.

`issue-credential` takes an Auth `GrantSpec` scope, bounded by the issuer's explicit
credential-issuance ceiling, and a `--holder` file: the JSON `CredentialHolder` of
the device that will hold it, `{"Node":"secp256k1:COMPRESSEDHEX"}`: that device's node key as
66 hexadecimal digits after the curve prefix. (`hellas share` takes the holder
from the contact string instead.) Issuing creates no grant: the recipient also needs current
grants for the requested operations. The client prepares the credential using the
authenticated session generation and saves its secret in a new private file before
submitting the verifier and ID. The secret never crosses the issuance RPC. After
the node confirms the durable record, the CLI prints its ID, revision,
path, authority ID, subject key and subject fingerprint. Transfer that file securely
to the holding device; a session also requires the subject's passkey or that
device's node key. The holder `"Bearer"` issues a `gateway.invoke`-only credential
for local HTTP clients: its secret alone authenticates it, and it opens no session.
The server stores only the verifier.

`revoke-credential` requires the separate credential-revocation permission and the
credential's current revision (one for a newly issued credential). Revocation applies
to live sessions and survives restart. Rotate by issuing a replacement to the same
subject, installing it, and explicitly revoking the previous credential. This does
not change the subject or reset accounting. A lost reply can follow a durable issue;
do not retry issuance automatically. A refused request or lost reply leaves the
local file pending confirmation, not evidence of usable access. The error reports
its exact ID and path. Inspect that ID and compare its scope, holder and generation
with the intended credential before using it; no scope-matching guess is needed.
If private file publication fails, no issuance request is sent.

`bind-provider` requires `host.provider.bind` on the host resource. It binds the
provider enrollment of an authority bootstrapped without one, such as an embedded
host that initialized before its provider enrolled. The node verifies the canonical
enrollment offline. It checks the software root signature or the App Attest
certificate chain at the enrollment's validation time and the root assertion
against that credential. The consumer applies its Apple policy when it uses
the provider. The authority retains this binding through restart and offline recovery.
Repeating it with the identical enrollment succeeds, so a lost reply can be retried.
Any other enrollment is refused with `FailedPrecondition` (`provider already bound`),
and a malformed or unverifiable one with `InvalidArgument`. There is no unbind. The
command prints the bound enrollment's content ID.

`work` accepts [WorkControlCommand](../crates/authority/src/model/grant/admin.rs) JSON. It selects resources from
the authority's current resource policies and uses the profile's authorization grant.
These operations require distinct rights on this authority's Work machine resource:

`List`, `Inspect`, `InspectResource`, `InspectBudget` and `Catalogue` use
`work.allowance.read`. `Create` and `Revise` use
`work.allowance.configure`. The remaining Work commands use their corresponding
budget, resource, offer, generation or repair operation. The mounted operation
table below is checked against the implementation by the Work tests.

<!-- operations:start -->
| Required operation | Resource | Mounted service |
| --- | --- | --- |
| `content.read` | Content ID and its verified closure; Host for owner | Host |
| `content.upload` | Host | Host |
| `content.acquire` | Host | Host |
| `content.pin.set` | Host | Host |
| `content.collect` | Host | Host |
| `host.status` | Host | Host |
| `host.configure` | Host | Host |
| `host.job.cancel` | Host | Host |
| `host.provider.bind` | Host | Host |
| `gateway.invoke` | Host | Host |
| `work.allowance.read` | Work machine | Provider |
| `work.allowance.configure` | Work machine | Provider |
| `work.budget.configure` | Work machine | Provider |
| `work.offer.export` | Work machine | Provider |
| `work.generation.reset` | Work machine | Provider |
| `work.resource.repair` | Work machine | Provider |
| `work.paid.configure` | Work machine | Provider |
| `work.execute` | Selected allowance | Provider |
<!-- operations:end -->

The node's grant configuration owns the machine and account budgets. Pool and
subject budgets are configured with `ConfigureBudget`, which refuses the machine and
accounts. Its [BudgetDef](../crates/authority/src/model/grant/budget.rs)
names a node, its parent, the new revision, limits and maximum concurrent jobs.
An account is an Auth resource ID and has the machine as parent. A pool has a stable
16-byte ID and an account parent. A subject node is the pair `(pool, principal)`;
its parent is that pool or another subject in the same pool. At most eight subject
levels are permitted. Parentage is immutable, and revisions start at one and increase
by exactly one. Configuration returns the changed node and revision; `InspectBudget`
requires the read permission and returns the current definition and accounting.

The daemon document declares resource inputs and budgets. Core derives their
executable policies, and Configure commits the document and authority changes in
one SQLite transaction. The writer assigns policy revisions when terms change. Resource
and account IDs are stable; a resource cannot move to another account. Removing a
resource withdraws it from `Catalogue` and new grants. The authority retains its
recorded terms for existing allowances and accepted work. Each resource chooses
whether changed terms keep or release previously accepted work.

A model resource can declare `rules` inside its `kind` table. Each rule may
specify an `evaluator`, a `program` ID or a `model` ID. A job must satisfy
every field of one rule. Omitting
`rules` derives exact program rules from the configured package. A rule may
declare `pure_setup_entries` when it pins a program or model. The signed
resource advertises its registered evaluator so a client can render a program
for a grant whose rules leave that field open.

An owner can replace the paired node's daemon configuration with
`hellas configure --profile PROFILE daemon.toml`. Supply the complete document,
including the work listener. The command uses the same TOML as `serve --config`
and submits it against the observed daemon revision. Set paid policy through
`admin work`, which requires its own authority.

Each Fetch admission in a resource's `invocation_policy` carries a required
`contract` descriptor. The descriptor selects a compiled request/result
schema and commits the adapter, driver and egress terms. New offers and jobs
use `http_v3` (`http-0.0.4`); `http_v2` is retained only for verifying and
draining legacy `http-0.0.3` contracts (excluding interim unversioned
`491b0f5a` peers); unsupported schemas or mismatched pairs deny. The current
contract is:

```json
{"adaptor":"http-0.0.4","schema":"http_v3","driver":"https-request-roots-and-spki-no-redirect-0.0.2","egress":"request_url"}
```

`"egress":"request_url"` takes the URL and, for HTTPS, the TLS terms from the
signed request. A contract hash never substitutes for independently configured
provider/build trust. The driver disables proxy inheritance, redirects and
automatic HTTP retries.

A shared or sold HTTP resource (`kind.http`) signs one destination and its
operations. `origin` is the scheme, host and port; `tls` is present exactly when
it is HTTPS (see [HTTPS Fetch](../crates/providers/HTTPS.md)). `operations` is an
ordered list of at most 32. Each operation binds:

| Field | Meaning |
|---|---|
| `method`, `path` | The method and an exact path; one `{segment}` may stand for one path segment. |
| `queries` | Exact serialized queries; without any, a request has no query. |
| `max_request_body_bytes`, `max_response_bytes` | Body and response caps. A request may ask for less response; a metered one must ask for exactly the cap, so it cannot cut usage off. |
| `headers` | The only headers a request may carry, each at most once: `name`, `values` (`"any"`, `{"one_of":[…]}` or `{"list_of":[…]}`, a token set: any subset of the allowed items, comma-separated, in any order, each named once, signed sorted) and `required`. |
| `response_headers` | Public response field names this operation can attest. |
| `replace` | Headers the seller sets from its own credentials (at most eight). A request may not carry them. |
| `formats`, `quirks` | The wire formats a buyer may encode the body in (`openai-chat`, `openai-responses`, `anthropic-messages`) and where the vendor departs from them (`no-namespaces`, `hoist-system`). They tell a buyer how to prepare a request; they do not change the bill. |
| `models` | `"any"` accepts a model name from an open catalogue. A list admits only its named models. |
| `profile` | The seller's only vendor-aware reader of the exchange (below). Without one the operation is priced per request. |

No two operations may admit the same request, so the final signed bytes match
exactly one operation, on the buyer's side and the seller's. Framing,
hop-by-hop and forwarding headers and `x-hellas-*` are reserved: no operation
lists or replaces them. Headers are lowercase.

A `profile` is a versioned name, tagged by `kind`:

| `kind` | Operation | Reads |
|---|---|---|
| `openai-chat-v1`, `openai-responses-v1`, `anthropic-messages-v1` | `POST` with a body, listing its own format in `formats`; `max_output_tokens` is required and positive | The model and output cap from the request; usage, the vendor terminal and account errors from the response |
| `openai-models-list-v1`, `anthropic-models-list-v1` | `GET` without a body or `models` | Nothing; the listing request is priced per request |

A generation profile's operation starts from one JSON `content-type`, an optional
JSON or SSE `accept`, a required identity `accept-encoding` (also on a listing
operation) and, for Anthropic, the pinned
`anthropic-version: 2023-06-01`; `anthropic-beta` stays absent unless the
operation lists its approved beta tokens as a token set in `list_of`. For
example, `["a","b","c"]` permits `b,a`, `c` and `a, b, c`, and the request is
signed with `a,b`, `c` and `a,b,c`. A `one_of` list of combinations is refused.
A gateway translating a Messages client to another protocol accepts only the
pinned `anthropic-version` from the client and sends the destination
operation's own headers. It leaves the client's `anthropic-beta` tokens and
query (Claude Code's `claude-code-20250219` and `?beta=true`) behind: both
belong to the client's protocol, and the translation still refuses any body
field the destination cannot express. An `openai-beta` header it would have to
translate is refused. Every request must state its output cap (`max_output_tokens`
for Responses; `max_tokens`, or an equal `max_completion_tokens`, for Chat and
Messages), at most the profile's, and `n` may only be 1. A streamed Chat request
must ask for usage. Missing or excessive caps are refused before reservation;
the seller never inserts or reduces them. A buyer's client fills them in before
signing.

The seller forwards a profiled body exactly as signed, so the profile checks the
signed body. An `openai-responses-v1` request must say `"store":false` and is
refused if it asks for an earlier stored response, conversation, prompt, item
reference or background run, refers to a file, vector store, existing container
or connector held by the owner's account, asks for a service tier other than
`auto` or `default`, or sets `metadata`, `user` or `safety_identifier`: the
result depends only on the signed request and a recipient spends tokens and
nothing else from the owner's account. Built-in tools that bill the owner more
than tokens are refused: web search and its preview, image generation, code
interpreter, file search, a `shell` tool without `"environment":{"type":"local"}`,
and unrecognized tool types, including inside a `namespace` or an
`additional_tools` input item.

An `anthropic-messages-v1` request sets only `model`, `messages`,
`max_tokens`, `system`, `stop_sequences`, `stream`, `temperature`, `top_p`,
`top_k`, `tools`, `tool_choice`, `metadata`, `thinking`, `cache_control` and
`output_config`. A beta field is admitted only on a request whose
`anthropic-beta` header, which the operation must allow, names its beta:
`context_management` with `context-management-2025-06-27`. Any other field is
refused, including `container`, `diagnostics`, `speed`, `inference_geo`,
`service_tier`, `user_profile_id`, `workspace_id` and other beta fields. A
`cache_control` anywhere in the request may only use the default 5-minute
lifetime. A content block with a `file` source or a `file_id` names a file in
the owner's workspace and is refused. Only client tools are admitted, by exact
type: the caller's own and Anthropic's `bash_20250124`, `text_editor_20250124`,
`text_editor_20250429`, `text_editor_20250728`, `memory_20250818`,
`computer_toolset_20260801` and `wait_20261101`. Server tools such as web
search, web fetch and code execution run in the owner's account and are
refused, as are other tool types, including other versions. A caller's tool schemas and inputs and inline
documents and images are not checked for these names.

Every profiled operation requests `accept-encoding: identity`. The outcome
classifier never decodes a response: a profiled response in another encoding
has unreadable evidence, so an error status pays nothing and a metered 2xx has
invalid usage.

The operator holds credentials on the backend, one per origin and header name
(see [HTTPS Fetch](../crates/providers/HTTPS.md)). Admission matches a signed
request to exactly one resource operation, or to generic egress when the
admission names no resource, and hands only that operation's `replace` names to
the provider. The provider fills each from the credential for that header at the
request's origin. It never chooses a credential from the request URL, so generic
egress runs anonymously even to a credentialed origin. A resource is account
backed when one of its operations replaces a header. The buyer signs either generic
egress or the resource ID and operation index. When both products match,
`hellas fetch` requires `--generic` or `--fetch-resource ID` and lists the choices.

Generic HTTP signs all end-to-end response fields, including Location, ETag
and WWW-Authenticate. Each bound operation signs its `response_headers`
allowlist. Each operation must include Content-Type, Content-Encoding and
Retry-After on that list. The signed terminal identifies how the body ended.
Both products exclude Set-Cookie, credential and account fields,
hop-by-hop and Connection-nominated fields, forwarding and trace fields,
and the reserved `x-hellas-*` prefix.

The sealed shared-Responses upstream is retired: there is no `responses`
resource kind, `openai_responses` or `external_responses` upstream,
`stateless_responses_v1` schema, `daemon::Options::open_upstream` or Responses
gateway presentation. A document that names them is refused. A Responses share
is an HTTP resource with an `openai-responses-v1` operation, as
`backend add-responses` writes (below).
The HTTP wire rules use the `http_v3` schema (`http-0.0.4`) and a new manifest ID. Reissue contracts and policies that name a previous HTTP manifest or a fixed endpoint; upgraded providers decline fresh paid offers while a persisted `http-0.0.3` (`http_v2`) policy remains installed, while continuing to serve existing live channels. The Fetch input transcript now signs a product event. Buyers must sign fresh requests, and operators must reissue resource policies with materialised response headers. Paid and grant stores record the accepted Fetch selection, and paid authorizations commit to that selection. For incompatible journals, see [Node home format](nix.md#node-home-format).

`hellas fetch` runs only under the HTTPS contract its caller names with
`--contract`: `http`, the contract built into the release, or an exact
descriptor file. It never takes the contract from the provider's quote; a quote
that does not admit the named contract is refused before funding. The signed
request includes the contract's canonical bytes; `--save-job DIR` retains the reusable caller-owned input. Provider policy and input must commit the
same descriptor. Missing descriptors and old bundle shapes deny.

Every resource also requires a `pricing` block. For example, this fragment rates a
request at two USD micro-units plus three micro-units per four output tokens:

```json
{"pricing":{"revision":1,"rates":[{"meter":"Requests","usd_micros":2,"units":1},{"meter":"OutputTokens","usd_micros":3,"units":4}]}}
```

These are operator-defined Hellas rates, not a promise to match an upstream invoice.
Each rate has positive `units`; `usd_micros` is a nonnegative integer. Each component
rounds up once per job for both reservation and settlement. Unlisted usage meters cost
zero. `rates: []` explicitly declares free usage; `rates: null` declares an unpriced
resource, which cannot be selected by a grant whose budget path contains money limits.
Rates must name distinct supported usage meters; pricing `UsdMicros` itself is invalid.
A rate may name `Requests`, and `OutputTokens` on a resource with a generation
profile; input meters cannot be priced.
A `UsdMicros` budget limit uses the ordinary Hour/Day/Week/Total windows.

Prices start at revision one. Changing or removing a rate table increments its revision
by exactly one along with the enclosing resource policy revision. An unrelated policy
change may retain the same pricing block. Revise allowances to select the new policy;
accepted running jobs retain their signed price revision. Unrepresentable maximum
charges are refused before admission. Unknown final usage or dispatched crash recovery
keeps the full money reserve; verified overruns charge actual usage and quarantine.
An unrepresentable verified overrun exhausts the money counter without wrapping or
refunding it. Counter growth, price changes and restart never reset prior spending.

`Create` and `Revise` select policies by name from the durable catalogue and name the
configured subject budget in their terms. Every selected resource must belong to that budget's pool/account hierarchy. Names select configuration; jobs sign the resource ID, exact policy and pricing
revisions as well as their Work input commitments. Changing a resource releases queued
jobs, ends active execution/delivery authority and discards cached bodies. Removing it
from an allowance has the same effect. Running work retains its original policy for
settlement; policy changes and renamed resources retain quarantine and usage. Revise
allowances explicitly before admitting work under a new resource revision.

The corresponding subject budget must already exist. Limits and concurrency belong to budgets, and
all allowances attached to that budget share them, regardless of the authenticated caller. Budget changes preserve used and
reserved amounts; lowering a cap can deny new jobs while accepted jobs retain their
settlement duties. Each job charges machine, account, pool and every subject ancestor
atomically. Budget administration and allowance administration are separate rights.

`Revise` supplies complete Work terms, including `enabled`; the budget attachment
is immutable. Set `enabled` false to pause new acceptance, queued dispatch and new
delivery requests. Already dispatched work and established delivery retain their Auth
checks and job deadlines. Auth owns identity, expiry and revocation; Work has no
separate revocation state. Revisions require the current allowance revision.
Resetting a generation ends execution and delivery on its old channels, including
buffered output. The provider retains outstanding holds and charges for settlement.
Generation reset and
resource repair require their own expected versions, so retrying an old request
cannot silently reset another generation or clear newer faults. Mutations return
the changed versions; private usage is returned only by authorized inspection.
`Offers` with one explicit allowance ID can write one signed offer with
`--offer-out`; export prints the provider's enrollment content ID to stderr.

A contact is a person on one device. `hellas contact [--name NAME]` prints one
`hellas-contact:` string: a contact card signed by the principal key (its public
key and display name, `$USER` by default) plus this device's node key. Send it
to whoever will share with you; `share --to` verifies it. The credential subject
fingerprint matches that subject's contact card. These displays do not approve
provider trust; the full keys remain authoritative.

Work terms confer no authorization, and Work administration cannot issue Auth grants
or credentials without their separate permissions. Allowances require explicit
policies and an existing subject budget. Auth may authorize other callers to use that
sponsored budget. Standing returns only that budget's counters and the minimum
remaining allowance across ancestors; ancestor usage requires checked inspection.
Offers have no recipient and confer no permission. A channel serves one principal on
one device: it is keyed by the principal and the node key its credential is bound
to, so two devices of one principal never share a channel or its job nonces. Each
device signs its jobs with its node key. Channels are created on first accepted work;
standing and delivery require the same principal and device, including after Auth
grant revisions. A bearer credential has no channel. Work audience IDs are the same
validated principals used by Auth. Provider trust still pins the provider enrollment.
The CLI stores grant attempts and channel state per principal under
`p256-<compressed key>` in the grant data directory.

The profile has these fields. Unknown fields are refused.

| Field | Value |
| --- | --- |
| `authority` | This node's provisioned `AuthorityId`, serialized as a 64-digit hexadecimal JSON string. |
| `authorization` | The selected `GrantId`, serialized as a 32-digit hexadecimal JSON string. |
| `credential` | Path to the private application credential file. |
| `local` | For local connections, an object with `certificate` (DER certificate path) and `server_name` (certificate DNS name). Omit for remote-only profiles. |

Paths in a profile resolve relative to that profile. A credential file contains its
16-byte ID followed by its 32-byte secret. Profiles, credentials, certificates and
private keys must be regular private files. Files are bounded to 64 KiB; credentials
must be exactly 48 bytes. Provision trust independently: a local profile pins the
server certificate, and a remote command pins the node's transport key with `--node`,
that node's enrollment (`identity export-enrollment`), verified out of band. The
expected authority always comes from the profile. The client never learns trust or
permission from the server's authentication challenge.

The default local path is this home's `control.sock`; use `--control-socket`
when administering a different local daemon.
The directory must be private (0700 on Unix); the listener creates a 0600 socket and
checks peer ownership. Both carriers require the application credential and a
passkey or node-key proof bound to the live connection. Revocation applies to an
existing authenticated connection too.

The CLI daemon enables credential-gated remote control after pairing. Each caller
still needs its application credential, session proof and operation grant. The
client normally uses its node's transport key (`identity show-node-id`). When
administering the daemon in the same home, it creates a separate temporary
transport endpoint; the credential holder remains the home's node key.
Embedded hosts can instead restrict `RemoteControlAdmission` to a set of approved
transport peers or disable remote control.

Local and remote control each have 16 connection slots. Authentication must finish
within five seconds; authenticated sessions close after 30 seconds without another
request. Filling the remote pool does not prevent local administration.

The shared node and grant Work services emit `hellas_authority_audit` events through
the host's tracing sink. Keep that target at INFO to retain allowed private reads and
authority checks as well as WARN denials, unavailable decisions and cancelled requests.
Choose a log rotation schedule for the required retention period. The authority
database stores successful mutations atomically. Audit events go only to the tracing sink.
Events contain fixed decision codes and IDs, never request content or credential
secrets. `credential_claimed` is an unverified locator; only `verified=true` supplies
an actor validated by this node. A revoked credential or wrong session binding cannot
attribute a request to that actor.

## Share a resource

`hellas share` gives one principal, on one device, metered access to one
resource declared by the node's grant configuration. Its subject is the
contact's verified card, and the credential is bound to the device named in the
same contact string. A principal can have many devices; each device sends its
own contact. Sharing with yourself follows the same metered path.

On the receiving device:

```sh
hellas contact --name me
```

The administrator shares with the printed string:

```sh
hellas share --to hellas-contact:… --resource compute \
  --limit requests:total:100 --max-job 15m --expires 1h --label "My node" --out me.access
```

`--resource` names a configured resource and defaults to the node's only one;
its account comes from the node's configuration. `--profile` selects the node
when more than one is paired. Each recipient gets one pool per upstream account,
so sharing another resource on that account uses the same quota. The allowance
and Auth grant identify the recipient and resource within the authority. The
command creates the pool under the account, then a subject budget with the supplied limits
and `--max-in-flight` jobs at once (default 1; a coding agent with subagents needs one
per agent). The allowance admits only that resource, including its
configured upstream account when applicable. Its grant carries only
`work.execute` on the allowance. The node's machine and account limits continue
to apply.

A metered resource (an HTTP resource with a generation profile) is shared only with
`--requests-per-day`, `--input-tokens-per-day`, `--cached-input-tokens-per-day` and
`--cache-write-tokens-per-day`:
input tokens bound what the owner's account processes, and requests bound refused
calls, which charge no tokens. Input the vendor serves from its prompt
cache, most of a coding agent's input, has its own quota: it still counts against
the owner's vendor usage, at a discount the vendor sets, so the owner chooses both
numbers. Input the vendor writes to its prompt cache (reported by Anthropic Messages)
is billed above plain input and has its own quota too. Repeat `--limit METER:WINDOW:AMOUNT` for different meter/window pairs. Meters are
`requests`, `input-tokens`, `cached-input-tokens`, `cache-write-tokens`, `output-tokens`, `device-millis` and `usd-micros`;
windows are `hour`, `day`, `week` and `total`. Duplicate pairs are refused.
Omitting all limits bounds concurrency and job duration only. `--max-job`
defaults to the resource's execution timeout and cannot exceed the node's
configured maximum. Durations accept `ms`, `s`, `m`, `h` and `d`; `--expires`
defaults to `30d` and must fit the administrator's issuance ceiling.

A rerun uses the same identifiers and changes only differing budget/allowance
terms with checked revisions, preserving usage and reservations. It resumes after
an interrupted creation. With the same validity duration, an unchanged live grant
keeps its original expiry, so a second device's share does not invalidate the
first. A changed duration or an expired grant starts a new validity period on the
same grant. A revoked grant stays revoked. A share is refused while a different
grant in force already gives the recipient one of its allowances, such as an
embedder sharing `A` and then `A` with `B`: the two would overwrite each other’s
terms. Share the same resources to change a derived grant, or revoke it first.
A custom grant ID also blocks a share for the same resources. Revoke the
custom grant before issuing a share with a derived ID and send the recipient
the new credential bundle.
Concurrent edits fail their revision check; inspect and rerun. Each successful
call issues a new credential for the contact's device, so use a new output path.

## Access files

`share` writes one signed offer and one new device-bound credential into a
private access file. It also carries the authority, grant and subject IDs,
holder, expiry and optional provider label (at most 64 bytes). It contains no
provider trust. The file is canonical DAG-CBOR tagged
`hellas.access-bundle.v2`; the secret is never printed.

The file is saved before the credential verifier is submitted, as with
`issue-credential`. The output never replaces an existing file. Failed or
unconfirmed issuance leaves that file pending: inspect its reported credential
ID before distributing it or retrying issuance.

The receiving device runs jobs with it directly:

```sh
hellas transcribe --model hf://unsloth/whisper-tiny@34457cb234c8624f23ac716000773b367000df6e --audio speech.wav --access me.access \
  --backend hellas/catena-b6ce4019110e-hip-gfx1151
```

Job commands take `--access FILE`. Hellas checks the file against this home's
principal and device and verifies the provider's signature. For an offer with
several policies, specify `--resource ID`. Otherwise Hellas selects the only
resource. The provider address comes from the signed offer. An explicit
`--provider ENROLLMENT_ID@NODE_ID` must match it. Job commands use the
[requester's Apple policy](paid-gateway.md#buy) to verify Apple providers.
Use `--assurance apple-app-attest` to require a Secure Enclave provider.
Repeated jobs reuse durable attempts by provider, grant and job; `--attempt
FILE` keeps the ID of an explicit one, creating the file on first use. See [jobs](jobs.md) for recovery and results.
The file holds the credential secret: keep it private.

### Renew a share

Rerunning an unexpired share with the same `--expires` duration keeps its original
expiry. After it expires, the same duration starts a new validity period. To
renew earlier, choose a different duration that fits the administrator's issuance
ceiling, and repeat the desired limits and job duration:

```sh
hellas share --to hellas-contact:… --resource compute \
  --limit requests:total:100 --max-job 15m --expires 2h --out me-renewed.access
```

The example renews the earlier `1h` share for `2h`; it requires an issuance
ceiling that permits that duration. Deliver the new file privately to the same
device. Each call issues a new credential while retaining the pool, allowance
and grant identifiers and their used counters.

On that device, use the new file. To re-run a saved job with the new credential
rather than replay its retained result, name a new attempt:

```sh
hellas transact --job ./saved-job --access me-renewed.access \
  --attempt ./renewed-attempt --output ./renewed-result
```

The default attempt for an identical provider, grant and job replays its
retained result. Keep old attempt files until unresolved work has been
recovered. When retiring the previous credential, the administrator can use
`admin revoke-credential` with its old credential ID; the shared grant remains
the same.

`admin work` and `admin grant` remain the typed primitive commands for custom
administration.

## Explicit offline initialization and recovery

Stop the daemon before initializing or recovering its exclusively locked authority database.
Prepare `administrator.json` and `application-scope.json` as Auth `GrantSpec`
values: the authority, the administrator principal as subject, exact
operation/resource pairs, validity, delegation depth and issuance ceiling. The
application scope cannot exceed the administrator's rights. `--holder` names the
device that will hold the initial credential. The administrator's `--passkey` must
be given: it asserts the ownership digest, which commits to the root grant or
expected revision, both specs and the holder, so nobody can initialize or recover an
authority administered by someone else's passkey. Initialization requires an empty
authority directory and a new output file. Ordinary daemon startup never creates authority or
issues credentials.

Verify system UTC before starting the node. While running, the node refuses authority
times more than one minute ahead of startup UTC plus monotonic elapsed time, so a
forward clock spike cannot become a permanent clock floor. Correct a bad
clock. After a large adjustment or long suspend, verify UTC and restart.
Work inspection and standing queries calculate current windows without writing clock
ticks. Existing spending and reservations are preserved.

`--journal` accepts a directory relative to `--home` or an absolute path.
For recovery, set `REVISION` to the authority revision returned by
`admin inspect-offline` after stopping the daemon. The JSON files and passkey
below are the independently prepared administrator, credential scope and holder.

```sh
hellas --home node-home --passkey operator.passkey admin bootstrap --journal provider/authority --root-grant 01010101010101010101010101010101 --administrator administrator.json --credential-scope application-scope.json --holder holder.json --credential-out operator.credential
hellas --home node-home --passkey operator.passkey admin recover --journal provider/authority --expected-revision "$REVISION" --administrator administrator.json --credential-scope application-scope.json --holder holder.json --credential-out recovered.credential
```

Bootstrap can also issue a bearer for an HTTP gateway: `--bearer-scope` names its
`gateway.invoke` GrantSpec and `--bearer-out` a new private file. The
administrator's passkey session on the new authority issues it, after the initial
credential, as a separate credential.

The credential output is private and published without overwriting an existing file,
only after the authority commit is durable. If publication fails, the command reports
that the authority committed; inspect/recover the state explicitly before retrying.
Recovery preserves accounting and advances the generation, invalidating prior
credentials and sessions. The CLI prints the credential ID, file path, authority and
subject fingerprint, never the secret. Build the caller profile using the initialized
authority and grant values.

For local service startup, independently provision `control.cert.der` and its
PKCS#8 `control.key.der` under `<home>/provider`. The control socket and TLS files
use that directory. The authority database is `<home>/provider/authority/authority.sqlite`.
The daemon validates TLS identity before
opening the provider and binding listeners. Startup does not generate trust files.
After explicit initialization, start `hellas serve`. Routing and resource
configuration live in the authority database. `Configure` validates the whole
candidate, including resource revisions, then commits the document, machine
budget, accounts and resources in one transaction. A rejected update leaves all of
them unchanged in memory and after restart. Budget edits preserve usage and
reservations. Configuration never issues allowances or credentials.

A resource's `config_change` is `keep` by default: accepted jobs retain their
original policy through execution and delivery. `release` ends accepted work
as Released and cancels running work and delivery. Grant revocation, expiry
and resource quarantine stop work under either option. There is no separate
resource history or document file.

Provision an OpenAI Platform Responses resource on the running provider with a private API key file.

```sh
hellas backend add-responses team --key-file ./platform.key --model configured-model \
  --max-output-tokens 1024 --max-request-body-bytes 65536
```

It writes an HTTP resource for `https://api.openai.com` with one
`POST /v1/responses` operation under the `openai-responses-v1` profile, the one
model, and `authorization` replaced from the key file, and a backend holding that
credential. `--max-output-tokens` defaults to 32,768 and `--max-request-body-bytes`
to 8 MiB. A larger output cap also raises what a job without verified usage is
charged. `--max-in-flight` (default 16) bounds the account's jobs at once
across every share; each share's own `--max-in-flight` applies within it.

Embedders use `hellas_share::SharedUpstream::configure` to attach an HTTP
resource to a daemon document, then open `hellas_sdk::daemon::Core`.
`hellas_share::prepare_grant` configures the recipient’s budgets and allowances
and returns a device-bound bundle to store before issuing its credential.
Prepare shares for one recipient one at a time: the check for overlapping grants
is not atomic with issuing.
`hellas admin work publish --resource NAME --terms terms.json --expected-revision N`
approves a fixed-price job offer for that named resource. Every paid Fetch offer
names a configured resource and carries exactly its invocation policy, operations
included, so admission holds a buyer to the same origin, TLS terms, operations,
models and output caps as a grantee. Paid jobs still pay the fixed price, not
their usage. An HTTP resource whose response cap exceeds what its output bound
delivers cannot be sold. The terms file
supplies `channel_policy`, `fixed_price`, `timing` and `offers`. The iroh listener uses the host's supplied enrollment and root
prover, including App Attest in Gate.

Configure revised limits
through `Configure` with the next resource revision, then revise the allowance's selection.
To change or remove a resource with an enabled paid offer, disable the standing
policy first or provide matching resource and paid terms together at declarative
startup. Offers already made keep the terms they were signed with, as they do
after a price change; disabling the standing policy stops them.
Work reserves each signed output cap against the output-token meter at every
shared budget ancestor. After complete transcript verification, it charges the final
output count and releases the unused reservation. Missing or invalid usage keeps the
full bound, as does crash recovery of dispatched work. A verified output overrun is
charged in full and immediately quarantines that resource for every recipient until
the owner repairs it. Spending and quarantine survive restart and resource policy
revisions.
Input tokens are known only after a request ran: built-in vendor tools such as web
search add input the request does not contain. Admission therefore reserves one token
per request on each input meter, so a used-up input or cached-input budget refuses the
next request, naming the meter, the limit and its period. Settlement charges the
vendor's reported cached input (`input_tokens_details.cached_tokens`, or
`prompt_tokens_details.cached_tokens` for `openai-chat`) as cached input tokens and
the rest of its `input_tokens` as input tokens; a missing cached count, or one larger
than the input, charges all input as uncached. An `anthropic-messages` resource reads
`message_start` and the final `message_delta` of a stream and charges
`cache_read_input_tokens` as cached input tokens, `cache_creation_input_tokens` as
cache write tokens and `input_tokens` as input tokens. Its tools are checked as
described under profiles: only client tools are admitted. The request that crosses the limit is served and
charged; requests already in flight when it does are charged too, so a budget can be
exceeded by at most the input of the requests in flight at that moment (bounded by the
allowance's concurrency). Exceeding the one-token reservation never quarantines the
resource, and input tokens cannot be priced.

A completed job is charged by the outcome table in
[crates/fetch/src/outcome.md](../crates/fetch/src/outcome.md), which the code is
tested against: the recipient pays when the vendor would have charged the owner,
plus one request when the recipient caused the error. Exhausted credit,
authentication failures, an unreachable upstream, 429, 408, 5xx and 529, signed
failures without a response head, 403 and 404 charge nothing. A vendor refusal of
the request (400, 409, 413, 415 or 422) charges one request. A metered response
with a billable vendor terminal and valid usage charges that usage; one cut by the
recipient's signed cap charges its valid usage, else one request; a stream cut
before its terminal charges only the complete usage reports before the cut. A
request-priced operation charges one request for any 1xx, 2xx or 3xx response.
Until quota and payment are separate meters, a row that pays nothing but counts
against quota (a stream cut before any usage report) is charged one request.

A job that ends without verified usage (a vendor terminal with missing, repeated,
malformed or oversized usage, an unreadable result, or a crash after dispatch) may
still have had all its input processed, so it is charged its output reservation and
at least its own request size in uncached input tokens.
A metered HTTP request must use the operation's response cap, so it cannot cut usage off.

Provisioning uses the client-side `machines --credential-source FILE
--provider-config FILE create --spec FILE` command, with matching `list` and
`destroy ID` commands. The provider settings and credential-source formats are
shown in [machine provider configuration](machine-provider-config.md). Provisioning
passes no owner credential or transport secret to the provider.

The ordinary node image runs `serve --port 31145`. A node with no owner prints one `hellas-invite:` line: its public transport pin, direct
addresses, expiry and a fresh random secret. Copy it from the node's own
console or output and keep it private. Before ownership, only the bounded
one-shot bootstrap exchange is available. Eight incorrect pairing proofs
invalidate the invite. Malformed traffic and stalled connections do not consume
that budget; concurrent handshakes and per-source capacity are bounded separately.
The invite expires after 15 minutes. Restarting generates a fresh 256-bit secret
and resets the attempt budget, so unauthenticated exhaustion cannot permanently
disable bootstrap. No attempt state or pairing secret is persisted.

The owner runs `hellas pair INVITE`. The CLI saves the prepared credential and
pinned remote profile before sending the owner approval. The v3 bootstrap
digest binds that approval to the machine's public transport pin as well as the
authority and credential scope. A lost acknowledgement does not require issuing
a second credential: use the saved profile to inspect the node. The authority
store is published atomically and refuses another bootstrap after success.

The normal host keeps that endpoint and authority alive across provider restarts.
Use `admin` (with `--profile <home>/nodes/NAME/profile.json` when several
nodes are paired) for status, capacity, authority and Work administration.
Configure an upstream with `backend add` and publish its model with `route add`:

```sh
hellas backend add upstream https://api.openai.com/v1 --key-file upstream.key
hellas route add gpt-5@upstream
hellas routes
```

The key file contains the upstream API key. Configuration is one validated,
revision-checked `Configure` operation; a rejected edit leaves the previous
document unchanged. Route status exposes backend availability and errors without
printing key material. Remove a route with `hellas route rm gpt-5@upstream`
and remove its backend with `hellas backend rm upstream`.

Share execution with `hellas share`; the recipient passes the access file to
job commands. Import it with `pair FILE --name CONTACT` for gateway
`--model NAME@CONTACT` or `--model PATH@CONTACT`.


## Embedded host lifecycle

`hellas_sdk::daemon::Core` owns one snapshot, backend sessions, listeners and
admitted jobs. Open it with the host's `NodeCoordinator`, content store,
identity and optional iroh prover; `restore` reads its document from the
authority database. The local HostControl listener attaches to `core.control()`.

`Configure(expected_revision, document)` requires `host.configure`. Preparation
may be cancelled, but database commit and publication form one daemon-owned
task that survives the requesting connection. `Watch` requires `host.status`
and streams the initial document, backend health and jobs followed by changes.
Secrets are redacted. `CancelJob` requires `host.job.cancel`: it stops an
unproposed job, cancels local execution, or stops remote delivery while retaining
collection and settlement. `GetHostStatus` reports identity and authority
metadata; runtime state comes from `Watch`.

An unchanged entry is reused by ID. Preparation errors retain the old snapshot;
a removed backend survives until its accepted jobs end. A daemon owns one iroh
provider identity and may bind several HTTP listeners. Iroh accepts only local
Compute and Fetch backends, with unambiguous evaluator or service/method keys.
Remote Grant and Paid backends serve HTTP requests, never forwarded prepared
invocations. Shutdown drains accepted work before closing transports and stores.

Remote control remains credential-gated; an optional transport allowlist
further limits ingress. Neither a local socket nor an allowed transport key
grants application authority. A standalone `NodeControl` has no daemon methods
until it is attached to a `Core`.

Grant and Paid backend entries verify Apple providers using the consumer's
`require_apple_app_id` and `require_apple_cdhash` settings. Set
`assurance = "apple-app-attest"` to require a Secure Enclave provider.
See [paid work](paid-gateway.md).

A paid backend sets the buyer's channel limits in an `acceptance` object. The
fields mirror the paid job command flags and take their defaults when omitted.
For example,
`"acceptance": {"max_deposit": 20, "max_funding": 120, "min_response_wait_ms": 15000}`
posts at most 20 units of collateral, funds a channel with at most 120 units in
total and requires at least 15 seconds to answer. Unknown fields and zero
values for the positive fields are rejected when the document is loaded.

| Field | Limit | Default |
| --- | --- | --- |
| `max_payment_blocks` | Blocks from a job proposal to its payment deadline, at least 1 | 10,000 |
| `max_close_window` | Blocks of unilateral wait after a contest starts | 10,000 |
| `max_horizon_blocks` | Blocks from the current height to the channel horizon | 100,000 |
| `max_deposit` | Collateral the buyer posts | 0 |
| `max_funding` | Total funding, including collateral and fees. Zero forbids new funding. | `max_deposit` plus 100 jobs at the quoted price |
| `max_miss_penalty` | Penalty the buyer accepts for missing an answer | 0 |
| `min_filing_blocks` | Filing opportunity in blocks on a secured channel | 0 |
| `min_response_wait_ms` | Minimum real time to answer, in positive milliseconds | Watcher poll interval (7,500 ms) |
| `min_provider_violation_penalty` | Minimum the provider forfeits for a proven violation | 0 |
| `allow_uncovered_deposit` | Accept provider collateral that cannot cover all simultaneous faults | `false` |

## HTTP gateway authority

A stateless `gateway` creates an ephemeral authority and issues a bearer for
`gateway.invoke`. Stateful listeners check bearers against the node's authority.
See [HTTP access](http-gateway.md#upstreams-and-http-access) for loopback
rules and how to require a bearer.

Provision a grant for `gateway.invoke` on the authority's host resource. Issue
a bearer credential containing only that permission, with no issuance ceiling
or delegation, for the same subject. Its selected grant must remain current.
Device-held and administrator credentials are rejected as HTTP credentials.
Revocation or expiry blocks subsequent use of the bearer. Accepted Work
retains its independent execution authority and settlement obligations.

### Inspecting and reconciling administration

`admin inspect QUERY.json` reads authority metadata through the selected profile.
Queries are `{"Grants":{"after":null}}`, `{"Credentials":{"after":null}}`,
`{"Grant":{"id":ID}}`, or `{"Credential":{"id":ID}}`. IDs use the same JSON
representation as grant commands (32-digit hexadecimal strings). A page contains
at most eight records; pass its `next` ID as `after` for the next page. Stop when `next` is null.
Every reply includes the authority revision, generation and root grant. If the
revision changes between pages, restart enumeration before making decisions from
that combined view.

Both the selected live grant and the credential must carry `grant.administer`
and an issuance ceiling covering each returned record. Enumeration omits records
outside either ceiling; singular queries do not distinguish missing from hidden
records. Revoked and expired records remain inspectable until normal capacity
reclamation. Credential metadata contains its ID, scope, holder, generation,
revision and revocation flag, never its secret or verifier.

After a lost grant update reply, compare the inspected grant spec with the intended
change as well as its revision before deciding to retry. After a lost credential
issuance reply, use the singular `Credential` query with the retained 16-byte ID
and compare the returned scope, holder, generation and revocation state with the
intended issuance. The client retains the exact ID and secret before submission,
so identical concurrent issuances remain distinguishable.

With the daemon stopped, `admin inspect-offline --journal PATH QUERY.json` reads
these same bounded views without an identity, credential or passkey. It takes the
writer's exclusive identity lock and replays a private temporary copy of the database
and any crash-left WAL inside the data directory. The temporary copy is removed
after inspection; the source database and sidecars remain unchanged. Inspection
does not create authority state, run startup recovery, change clocks or migrate the
database. Use
its revision for `admin recover --expected-revision`, including after a recovery
whose reply or credential file was lost. Successful bootstrap and recovery print
the committed revision; credential publication failures report it too.

An authorized stale revision returns `FailedPrecondition`, requiring inspection
before retrying. Invalid authority records and invalid Work limits return
`InvalidArgument`; authorization failures remain non-disclosing.

## Node durability

The Commonware upgrade changes the genesis payload and execution storage format.
Custom networks need a fresh network ID and genesis. Keep the old data separate.

`hellas --durability crash <command>` (the default) commits channel, wallet,
operation and grant data using SQLite WAL with `synchronous=NORMAL`.
Committed work survives a **process crash**. An OS crash or power loss may roll
back recent commits with **no time bound**. Content publication skips file and
directory fsync. The setting applies to every command, including serve, gateway,
transact, fetch and settle. Commonware flushes chain state at its durability
barriers in both modes.

Use `--durability power` (Nix: `services.hellas.serve.durability = "power"`)
for WAL with `synchronous=FULL`, macOS `fullfsync=ON`, and flushed content
publication. Identity, key, profile and configuration writes always keep their
durable writes. A competing writer for the same store is refused immediately.
