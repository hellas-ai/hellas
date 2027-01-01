# HTTP gateway

`hellas gateway` builds one daemon document from repeatable flags and runs in
the foreground. It saves no routing configuration. Local models, friends'
grants, paid providers and API upstreams can appear together:

```sh
hellas gateway \
  --model hf://ggml-org/Qwen3-0.6B-GGUF@afe8ad3577aa22500b3cd1c880f153b3b0e1cae8/Qwen3-0.6B-BF16.gguf \
  --model hf://unsloth/whisper-tiny@34457cb234c8624f23ac716000773b367000df6e \
  --model hf://black-forest-labs/FLUX.2-klein-4B@e7b7dc27f91deacad38e78976d1f2b499d76a294 \
  --model hf://ggml-org/Qwen3-0.6B-GGUF@afe8ad3577aa22500b3cd1c880f153b3b0e1cae8/Qwen3-0.6B-BF16.gguf@alice \
  --upstream openrouter=https://openrouter.ai/api,key-file="$HOME/or.key" \
  --model gpt-5@openrouter
```

The gateway serves local or pinned GGUF text and decision models, original
Whisper, MMS, OmniVoice, Flux and Phonon checkpoints. It discovers the modality and API paths from the model.
Append `@NAME` to a model path or pinned URI to choose where it runs. `NAME` is
first a backend in the configuration (local, grant or paid; a model package
then runs there), else a paired contact (a remote Compute grant). A Fetch grant
uses `NAME@CONTACT`, checked against the models in its signed offer; a grant
backend with Fetch resources is checked the same way. When the grant's HTTP
resource has operations that list wire formats (`formats`), the model is served
on all four text APIs: the gateway sends a request in the client's own format
when an operation accepts it, else writes it in the first listed format, and
reads the signed vendor response back, refusing before anything is sent what
that format cannot express (such as encrypted reasoning for Chat
Completions). A request in the client's own format still gets the operation's
preparation, such as asking for usage on a streamed Chat request. An operation's
`quirks` name where its vendor departs from the format: `no-namespaces` sends
namespaced tools under flat `NS__NAME` names, and `hoist-system` moves each
`system` entry inside a Messages `messages[]`, in order, to the end of the
top-level `system` blocks. Without it a later system entry keeps its place.
When no operation accepts a request, the refusal lists up to four
operations' reasons, the closest first: one at the request's own path, then
the one that got furthest. A vendor's refusal is quoted from the same error
evidence that settlement reads. A paid backend serves
other model names on the Fetch routes its provider's quote offers.
Import contacts and access with `hellas pair … --name CONTACT`. The gateway
verifies Apple providers against the built-in Gate app ID by default.

## Model sources

For a GGUF, give the gateway a pinned Hub reference. Append the contact name to run on a grant provider:

```sh
hellas gateway --model hf://LiquidAI/LFM3-1.7B-GGUF@cd0c74c575b5c416f3011b5b4c298077f26ca8c2/LFM3-1.7B-BF16.gguf@alice
```

The gateway reads the GGUF header for the tokenizer, template and tensor ranges. The provider acquires and verifies the weight file. Local GGUF paths also work.

Whisper clients read the tokenizer, generation settings and safetensors header. The provider verifies the original weight file and prepares the selected tensors on its GPU. You can also select a local directory containing the original checkpoint files.

```sh
hellas gateway --model hf://unsloth/whisper-tiny@34457cb234c8624f23ac716000773b367000df6e@alice
hellas program hf://MisterCD/whisper-small@98533e05a8a8d670fa562f13392b78841424f44f --backend hellas/catena-b6ce4019110e-cuda-sm_120
```

For Phonon, add `codec=SOURCE` and `voices=SOURCE` to the model selection to choose the codec and voice catalog. Put the destination on the primary model. Each source accepts a local path or Hub reference. Repeat `--voice` to select the voices the gateway serves.

```sh
hellas gateway --model '/srv/phonon/model@alice,codec=/srv/phonon/codec,voices=/srv/phonon/voices' --voice Easton --voice Zoey
```

For MMS English and other speech checkpoints, see [speech](speech.md).

## Upstreams and HTTP access

`NAME@UPSTREAM` selects a named OpenAI-compatible HTTPS endpoint. Its key file
is read once and the key remains write-only in the configuration. Startup
prints a table of model, modality, API path, backend, state and jobs in flight.
The same model selection is available in a TOML service configuration; there
are no per-modality flags.

Without `--config`, the foreground gateway listens on `127.0.0.1:8080` by
default. Change it with `--bind ADDRESS:PORT`. On loopback, any local process
can spend through the gateway without a bearer if the request host and any
browser `Origin` are loopback. Use `--require-auth` to require a bearer.
A non-loopback bind always requires one.

Send the `gateway.invoke` bearer in the `Authorization: Bearer` header.
The `/v1/messages` route also accepts `x-api-key` for clients that use
`ANTHROPIC_API_KEY` and rejects requests that send both headers.

When authentication is required, the foreground command prints its bearer to
the controlling terminal unless you use `--wrap` or `--bearer-file`.

```sh
hellas gateway --model hf://ggml-org/Qwen3-0.6B-GGUF@afe8ad3577aa22500b3cd1c880f153b3b0e1cae8/Qwen3-0.6B-BF16.gguf --wrap claude
```

`--wrap` supplies OpenAI and Anthropic URLs and tokens, and drains accepted
work when the child exits. For headless clients, `--bearer-file` writes the
token to a private file.

```sh
hellas gateway --model hf://ggml-org/Qwen3-0.6B-GGUF@afe8ad3577aa22500b3cd1c880f153b3b0e1cae8/Qwen3-0.6B-BF16.gguf --require-auth --bearer-file "$HOME/gateway.bearer"
# In another shell:
curl -H "Authorization: Bearer $(cat "$HOME/gateway.bearer")" \
  -H "Content-Type: application/json" \
  -d '{"model":"Qwen3-0.6B-BF16","messages":[{"role":"user","content":"Hello"}]}' \
  http://127.0.0.1:8080/v1/chat/completions
```

The parent directory must exist. The file is replaced atomically with mode
0600 on each start. When a bearer is required and there is no wrapper, bearer
file or controlling terminal, startup fails. The NixOS gateway unit writes `/run/hellas-gateway/bearer` inside
its private runtime directory; an administrator can read it for an authorized
client. The bearer changes on restart.

## Shared TOML configuration

For repeatable startup, both forms accept `--config PATH`:

```toml
models = ["/srv/models/qwen3.gguf", "hf://unsloth/whisper-tiny@34457cb234c8624f23ac716000773b367000df6e", "gpt-5@api"]

[upstreams.api]
url = "https://api.example.com/v1"
key_file = "/run/secrets/api.key"

[listeners.api]
kind = "http"
bind = "127.0.0.1:8080"
zdr = true # default; set false explicitly to retain request/response data
require_auth = true # default; false is allowed only on a loopback bind
```

```sh
hellas gateway --config gateway.toml --wrap claude
```

An upstream's `key_file` is a private one-line file the operator wrote (or
`credential:NAME` under systemd). The serving process re-reads it when it is
replaced, so an atomic rename rotates the key on the next request. Rename a new
file into place to rotate: a key rewritten in place keeps its inode, and one of
the same length written within the same timestamp tick looks unchanged, so the
old key is served until the file next changes. `-` reads
the key once from standard input and `/dev/fd/N` from a passed descriptor. An
upstream may instead use the credential source fields of
[HTTPS Fetch](../crates/providers/HTTPS.md).

### Sign in

A subscription upstream uses a sign-in that Hellas keeps in its own secret
store. Hellas never reads another tool's login file:

```toml
[upstreams.grok]
url = "https://api.x.ai/v1"
prefix = "Bearer "
oauth = { login = "xai" } # or "openai"; add directory = "/var/lib/hellas/logins" when headless
```

```sh
hellas upstreams login --config gateway.toml grok --client-id CLIENT_ID
hellas upstreams logout --config gateway.toml grok
```

`login` prints a URL and a code to enter in any browser, then stores the tokens
under the upstream's name in the native secret store, or in private files under
`directory`. Signing in again replaces them; the server refreshes them in
place. Hellas has no OAuth client of its own: pass `--client-id` or set
`client_id` in `oauth`. Serve one sign-in from one process; two processes
refreshing it log each other out. Within one process, every upstream naming
the same sign-in shares one refresh.

The stored sign-in records the vendor, client and token endpoint it was made
with. An upstream whose `oauth` names another vendor, another `client_id` or
an issuer on another origin refuses it: run `hellas upstreams login` again.

`logout` deletes the stored sign-in and revokes nothing at the vendor. A node
already serving the upstream keeps the access token it holds until that token
expires, at most 24 hours after it was issued (Hellas clamps the vendor's
stated lifetime to between one minute and 24 hours), then stops: its next
refresh fails "signed out" and never recreates the entry. A refresh that
finds a new sign-in in place keeps that one.

The configuration a remote `hellas configure` or `hellas backend add` sends
carries key values. A node refuses one that names an environment variable,
secret store entry, key file or sign-in it holds, unless that credential is
exactly the one its own configuration already set at the same place.

`gateway --config` requires exactly one HTTP listener (its name is arbitrary). It rejects
paid provider terms and cannot be mixed with `--model`, `--upstream` or `--bind`.
The existing flags remain useful for foreground use and compile into the same
daemon document. The gateway retains its ephemeral HTTP authority and bearer
behavior; it does not journal routing configuration.

The TOML schema is the SDK's daemon document (`listeners`, `backends`, `routes`,
`resources`, `machine`, `budgets`, `limits`, `execution`), plus `models`,
`upstreams` and optional `paid_policy`. Models and upstreams are resolved into
that document with the same logic as route/backend edits. Use a pinned Hub URI or a local model path. Multiple local model routes share a serialized executor for each
evaluator, rather than running GPU jobs concurrently.

A `paid` backend buys from one provider; see
[buying through a gateway](paid-gateway.md#buy-through-a-gateway).

For a remote Grant or Paid backend, set `assurance = "apple-app-attest"` to
require a Secure Enclave provider. Set `require_apple_app_id` to an array of
app IDs to replace the default, or `require_apple_cdhash` to an array of
full CDHashes to restrict accepted builds. See [paid work](paid-gateway.md).

`execution.queue_capacity`, `execution.session_programs`,
`execution.session_asset_bytes` and `execution.preparation_timeout_seconds`
bound the local executor. Queue capacity may be
zero (no waiting jobs); the others must be positive. Absent values use
native defaults. Changing them requires a daemon restart.
For a provider add an iroh listener, for example:

```toml
[listeners.work]
kind = "iroh"
port = 31145
backends = ["local"]
```

`hellas --passkey /run/secrets/owner.passkey serve --config provider.toml`
approves a fresh local authority without a pairing prompt, then reconciles the
complete document before listening. The software passkey, saved approval and
initial credential remain runtime data. Identical restarts retain revisions;
changes and removals are journaled while identity, payment state, usage and
outstanding duties survive. `--config` conflicts with `serve --port`; declare
the listener port in TOML. Existing paired authorities without a local startup
credential are refused rather than replaced. See [Nix deployments](nix.md) for
paid terms, runtime paths and retained control-profile details.

## Persistent service

`hellas serve` runs the same core, restoring its document from the authority
journal. An explicit `serve --port PORT` changes the saved iroh port through
a journaled configuration edit before listening; later starts without the flag
restore that port. A fresh node has no HTTP listener. Pair its printed invite first, then use the
paired profile for edits:

```sh
hellas backend add upstream https://api.example.com/v1 --key-file "$HOME/api.key"
hellas route add gpt-5@upstream
hellas route add hf://ggml-org/Qwen3-0.6B-GGUF@afe8ad3577aa22500b3cd1c880f153b3b0e1cae8/Qwen3-0.6B-BF16.gguf
hellas route listen 127.0.0.1:8081
hellas routes
hellas route rm gpt-5@upstream
hellas backend rm upstream
```

Each mutation reads `Watch`, changes the complete document and sends one
`Configure` with its expected revision. A stale revision or invalid candidate
changes nothing. The authority journal commits the document, resources and
budgets in one frame; the serving snapshot changes only after durability.
Commit and publication survive the control caller disconnecting. `Watch`
reports the result to other callers. Keys are never echoed.

A missing model or failed backend activation appears as Down with its error;
the control service remains available to repair the document. A failure after
the journal commit returns an error naming the committed revision and is also
visible on Watch. Paid backends contact their provider on the first request.
An unreachable provider marks that backend Down; other routes remain usable.

Local package paths must be readable at the same path by the editing CLI and
the daemon. A removed backend stays alive for admitted work. Resource edits
keep accepted terms by default; a resource's `release` option instead cancels
its existing work. Revocation, expiry and quarantine always stop work.

The stateful HTTP listener uses explicitly issued HTTP credentials from the
node authority; a control credential is not an HTTP bearer. Embedders use
`Configure`, `Watch` and `CancelJob` for the same operations.

## Routing and sessions

Repeating a model for several backends preserves their order. Before a
proposal, selection skips paused candidates, and full ones while another has
room. After a proposal, the job belongs to that backend: errors and connection
loss never replay it elsewhere.
Several jobs can run on the same Grant or Paid backend within its capacity.

A request waits when every eligible backend is full. Each backend gives its
free slots to requests in the order they joined its queue. Nothing has been proposed
or charged while a request waits, so a grant's job time starts after the wait.
The gateway sets no deadline: the wait ends when the client disconnects, or
with a 503 when `CancelJob` or a change of the backend's configuration ends it.
A backend that the upstream asked to pause is not waited for.

An iroh listener makes one exact lookup by Compute evaluator or Fetch service
and method, and can serve only local and Fetch backends.

Affinity recognizes `x-hellas-session-id`, Claude Code's
`x-claude-code-session-id`, Codex's `session-id`/`thread-id`, Claude's session ID
in `metadata.user_id`, and `prompt_cache_key` (used by Kimi Code), in that order.
An explicit session survives changes of client connection. Without one, requests
for the same model/API on the same accepted HTTP connection stay together.
Connection-only bindings are reclaimed once that connection closes. Different
explicit sessions may share that connection. Affinity is scoped by
model and API family; Responses compaction and Messages token counting share
their generation API's family. Unchanged backends keep their instance across
configuration edits. Replacing or removing a pinned backend drops session and
connection affinity so a full-context request can select again.

Responses API IDs observed in JSON or SSE bind `previous_response_id` and
`conversation` continuations to the original backend, including continuations
that omit the model. Unknown, expired or
conflicting state returns 409 before contacting an upstream. A continuation tied
to a replaced backend returns 409 and its binding is discarded; resend full
context without that continuation to establish fresh affinity. Session identifiers
are held as salted hashes in a bounded memory table (16,384 entries, 24 hours
idle). Unexpired entries are not evicted to admit new sessions; a full table
returns 503. Restarting the gateway clears affinity. Server-side continuations
whose mapping was lost require full context rather than being sent to a guessed
account. Full-history requests can establish new affinity after a restart.

Model routing reads JSON, gzip or zstd requests with an 8 MiB decoded limit and
an 8 MiB zstd window limit. A route to a signed operation that does not list
`content-encoding` signs and sends the decoded body without that header; a
route without an operation forwards the original encoded bytes. An unsupported
model receives 404; malformed or unsupported routing input receives 400. These
checks precede upstream execution. Model-less, empty-body auxiliary requests use
an eligible backend; account-specific quota endpoints are not aggregated.

`hellas routes` reads the existing Watch snapshot without contacting a
provider. `Up` means the backend is present, has available slots and has no
recorded health error. Individual requests can still encounter scope,
admission or execution errors.

### Hosted transcription

Use an HTTP Fetch target with `path = "/v1/audio/transcriptions"`,
`method = "POST"` and `models = ["hosted-transcription"]`. Point its URL
at a provider that accepts OpenAI multipart transcription requests. The form's
`model` selects the route, so a native Whisper alias and a hosted alias can
share the endpoint. The Fetch target sends the original multipart body within
the Fetch byte limit. Keep provider credentials at the executing backend.

## Payloads and cancellation

HTTP listeners default to ZDR: request and response payloads are not archived.
This governs application writes, not OS swap, upstream retention or client logs.
Setting `zdr = false` enables archives under `<home>/gateway-archive`, excluding
authentication headers. A request can further restrict persistence with
`x-hellas-zdr: true`.

The archive keeps at most 1,024 exchanges and 4 GiB, removing the least
recently written first. Each exchange captures at most 64 MiB of request and
response bytes; a longer response is still delivered, and its archive is left
incomplete.

Before proposal, disconnect or `CancelJob` prevents execution. After a grant
job is accepted, either one cancels it: the gateway sends the seller
`Work/CancelWork`, the seller stops the execution and closes its upstream
request, and it confirms once the job has given back its capacity. The gateway
then releases the job's slot. The job ends with the terminal the seller records
and is charged as that terminal says, usually its reservation; a job that had
already ended is left as it was. If the seller does not confirm in
time, the gateway collects the job until its delivery ends. Losing the shared Work connection cancels all running grant
jobs on it, including CLI jobs. Dropping one HTTP request leaves other jobs
on the connection alone. Once the seller hands the terminal to the stream
and its last writer closes, the seller can discard the grant response body
even if the client missed it. For paid jobs the daemon retains collection and
settlement obligations, and cancellation only stops delivery. Shutdown
drains these obligations. Fetch payloads held
only in memory cannot be reconstructed after restart; retained signatures and
payment evidence still support recovery without replaying the request.

A grant or paid seller that names wire formats serves every text API through
one translated route: the gateway encodes the request in the seller's own
protocol when it differs from the client's. A query belongs to the client's
protocol, such as Claude Code's `/v1/messages?beta=true`: it reaches only a
seller of that protocol and a translated request goes without it. So do a
Messages client's `anthropic-beta` tokens (Claude Code sends
`claude-code-20250219,...`): translated, they stay behind, and a body field
the seller's protocol cannot express is still refused. Only Messages marks a
tool result as failed; every other protocol, and a local model, gets the
failure's message as the result, and a failed result with no message is
refused, since it would read as a success. A Chat client's earlier
`reasoning_content` is left out, as Chat vendors do. `n` above 1 works only
for an unstreamed response a Chat seller answers as it is. `include` selectors
other than encrypted reasoning and log probabilities reach only a Responses
seller. Messages requires an output token limit: a translated request without
one takes the operation's `max_output_tokens`, and an operation that states none
is passed over before anything is sent. A model's refusal to answer arrives in the client's own form: Chat's
`refusal`, a Responses `refusal` part, or a Messages text block with stop
reason `refusal`. That holds for the explanation a Messages seller gives, and
for a refusal the output limit cut short. A tool call the limit cut short is
never offered as a whole one: one without arguments counts as whole only when
the seller says so or went on after it, and a seller that contradicts itself
about a call fails the response. A call the limit cut short in a local model's
output is left out, and the response ends for the limit. Built-in tool items
reach only a Responses client. A Messages turn with text after a tool call keeps its order for a
Messages or Responses seller and becomes one message for a Chat seller; a
local model's chat template refuses it. Responses
`developer` instructions reach a Chat seller as `system`, the role every Chat
implementation takes; a Chat client's own role is sent as written. A streamed
request (`"stream": true`) gets its 200 and SSE headers as soon as the seller's
successful event-stream head arrives, not at the first token, so a long prompt
does not trip a client's header timeout. A failure after that head ends the
stream with an error event in the client's protocol. A request that is not
streamed, and an untranslated HTTP route, still wait for the first body byte,
so a refusal before it keeps its HTTP status.

A completed job's signed transcript ends its response as evidence. A
translated or adapted response puts it in the final chunk's or body's `hellas`
object: `transcript` holds the base64 canonical bytes while they fit 8 KiB
(`MAX_INLINE_TRANSCRIPT_BYTES`), and a larger transcript is replaced by
`transcript_digest`, the lowercase hex SHA-256 of those bytes. An untranslated
HTTP route applies the same rule to its `x-hellas-transcript` and
`x-hellas-transcript-digest` trailers. A digest does not deliver the
transcript: it verifies a copy obtained out of band, and the gateway neither
retains nor serves one.

Upstream HTTP status and allowed end-to-end headers reach the caller. Cookies,
hop-by-hop headers and gateway credentials are removed. Responses obey the
signed Fetch envelope and transcript limits as well as the granted or paid
policy. Bodies that exceed those limits fail as incomplete rather than being
silently truncated into a successful result.

The [outcome table](../crates/fetch/src/outcome.md) says which HTTP responses a
paid Fetch pays for.

Generic HTTP Fetch admits up to 8 MiB of raw response bytes. Its default policy
sizes event JSON, artifact framing, signed envelopes and retained memory
separately; the raw allowance is not the transcript spool allowance. The signed
policy also bounds the number of response events, so a stream fragmented into
too many tiny deliveries can exhaust that allowance before reaching 8 MiB.
A response whose Content-Length already exceeds the signed raw bound is refused
before forwarding its head. With an unknown length, bytes within the bound can
already have streamed: exceeding it terminates the signed job with `CallerLimit`
and leaves the HTTP body incomplete. Failed jobs are not credited as completed
responses.

## Telemetry

An `otel` build enables `--metrics-port` and `--metrics-addr` for Prometheus.
The metrics endpoint is unauthenticated and binds to loopback by default.
`hellas routes` reads current backend health and jobs from `Watch`. Trace
attributes name configured backends and models; they exclude payloads,
credentials and raw session identifiers.

The gateway logs the HTTP status of refusals (4xx) at `info` and server
errors (5xx) at `warn` on the `hellas_request` target. These events omit
request paths and error details.

Speech uses the same gateway routes and backends: see [hosted and MMS speech](speech.md).
