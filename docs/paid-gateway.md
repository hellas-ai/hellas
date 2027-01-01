# Paid work on the devnet

A provider sells jobs for devnet coins under terms it publishes; a buyer pays
only for a result signed by that provider that matches its job. Hellas does not
re-run the job, so this shows who answered, not that the answer is correct.

## Sell

Start `hellas serve`, pair its invite, and configure the local packages or
Fetch backends it may execute. Routing uses `backend` and `route` verbs; paid
terms are a separate owner-approved policy in the same authority.

```sh
hellas faucet
hellas serve
# In another shell, pair the printed invite, then configure a package:
hellas pair hellas-invite:… --name mine
hellas route add hf://unsloth/whisper-tiny@34457cb234c8624f23ac716000773b367000df6e
hellas admin work docs/examples/faucet-provider.json
```

Run the example from the repository root with the paired owner's passkey
(`--passkey PATH`, or the owner's configured key). With several paired nodes,
select this node using `hellas admin --profile "$HOME/.hellas/nodes/mine/profile.json"
work docs/examples/faucet-provider.json`.

The JSON is a complete `WorkControlCommand`: `SetPaidPolicy` contains
`expected_revision` and `policy`. The first approval expects revision 0 and
returns `{"PaidPolicyChanged":{"revision":1}}`. For later approvals, copy the
file and set `expected_revision` to the last returned revision. Stale revisions
and daily node-key sessions cannot change paid terms. Raw administration also accepts
`{"DisablePaidPolicy":{"expected_revision":N}}`. Set and disable share startup's
owner/passkey checks and idempotent comparison. The expected revision is checked
before equality: a stale request fails; equal terms at the current revision
retain their revision and salt. Disabling the policy also starts a
unilateral close of every open channel; `hellas admin work close-channel
CHANNEL_ID` closes one. The provider signs a Start for both lane balances,
the payer keeps its whole response window, and the close settles once both
windows have passed.

The example admits Compute programs for the evaluator shown by `hellas routes`.
Each `{"kind":"compute", ...}` admission is one rule. A single rule must
match all its specified fields. Omit a field to leave it unconstrained.

| Rule field | What the provider checks |
|---|---|
| `evaluator` | The exact interpreter named by the manifest. |
| `program` | The content ID of the exact executable manifest. |
| `model` | The ID of the model committed by that manifest and its opened environment. |

For example, `{"kind":"compute","model":"MODEL_ID"}` admits variants of that model.
An evaluator-only rule also admits arbitrary programs on that evaluator.
Only a rule pinning a program or model can declare `pure_setup_entries`.
Fetch has its own admission in the same policy.

The example charges 20 per completed job. Side A, the buyer, funds a cap of 200.
Side B can accept jobs priced up to 20. Its outgoing cap is zero. Each deposit,
penalty and award is zero, so the example offers unsecured work. A side that
receives a certificate keeps it durably and answers a contest with it.

Both sides sign the same block counts. The first four job margins are admission,
dispatch, delivery and grace. The response window W is the number of blocks to
answer a turn. The evidence window E is the earliest contested close after the
first record. On a secured channel E must cover admission + dispatch + delivery
+ the promised filing margin F. The example commits W = 600 and E = F = 0.
Explicit W must allow at least two blocks. Before quoting or granting, the
provider also refuses a W that spans less than `offers.min_response_wait_ms`
(default: its watcher poll, 7,500) at the latest certified block rate, a
horizon too near for one job, and a buyer signing with its own settlement key.
The buyer's request carries the funding delegation its owner will sign; the
provider puts it in the buyer's party unchanged and refuses terms it does not
admit. Its refusal names the term, the offered value and the limit, and the
buyer's client adds the flag that sets that limit when the limit is its own.
When a standing policy omits W,
the provider budgets ten minutes at the faster of two consecutive certified
intervals spanning up to sixteen blocks. Both samples must average 10 ms to
60 s per block. The budget assumes at most one watcher poll (7.5 s) per block,
giving W a minimum of 80 blocks. A missing or implausible sample refuses the
automatic quote. A secured channel's default F budgets one hour at the same
rate, and its default E is admission + dispatch + delivery + F.
Each signed offer carries the resulting block counts.

To secure B's work at the example price, one possible policy has a deposit of 22,
a violation penalty of 20, a missed-turn penalty of 2 and an award of 22.
With the example job margins and F = 3,600 set E to at least 5,000. Choose block
counts using the observed block rate and your watcher availability. The owner
may authorize a node to post this deposit with
`chain delegate --deposit-max 22 --deposit-max-award 22 --deposit-max-job-price 20 --deposit-expiry HEIGHT`.
The expiry must reach H + max(W, E), where H is the signed job horizon. Give every
funding coin of that side the same delegation. Configure `--deposit-remainder`
when the signed route sends any excess beyond the award to another destination.
Keep both homes across restarts: they hold the node identities and every channel.

The provider address combines its enrollment ID and transport node ID. Buyers
pin that enrollment; native programs run with the provider user's permissions.
Only admit programs you trust. A policy admitting arbitrary programs grants
those callers the same filesystem and device access as the provider process.

For unattended service startup, `serve --config provider.toml` also accepts the
policy itself under `[paid_policy]`, without the command wrapper or
`expected_revision`. The provisioned owner passkey authenticates the change;
startup compares against the saved terms under the writer lock. Identical terms
retain their salt and revision. Removing the section disables the policy: no
new automatic offers, one revision increment, and a close of every open
channel; channels and signed terms are kept. Restarting with the section still absent is a no-op.
This never funds or delegates coins. See [the shared TOML schema](http-gateway.md#shared-toml-configuration)
and [NixOS settings](nix.md).

## Buy

```sh
hellas faucet
hellas transcribe --model hf://unsloth/whisper-tiny@34457cb234c8624f23ac716000773b367000df6e --audio speech.wav --pay 20 --provider ENROLLMENT_ID@NODE_ID \
  --backend hellas/catena-b6ce4019110e-hip-gfx1151
hellas transact --settle --provider ENROLLMENT_ID@NODE_ID
```

The client renders the program for `--backend`, the renderer the provider's GPU
runtime registers, before anything else; a provider refuses a program for an
evaluator it did not register. `--pay MAX` asks the provider for a quote first, refuses it above `MAX`, and only
then builds and signs the job at exactly the quoted price. `transcribe`,
`text`, `image`, `run`, `fetch` and `gateway` take the same flags; a saved
`transact --job DIR` keeps its own signed price. The first job opens a channel.
Later jobs reuse available channels. `transact --settle` closes them and returns
unspent funding. This saves the rendered job before submission, uses the existing
transaction and payment records, and prints decoded text.

Each paid job derives its acceptance, dispatch, delivery and payment deadlines
from its finalized proposal height and the channel's signed timing margins.
Payment must fall strictly before the channel admission horizon. The provider's
`channel_lifetime_blocks` sets the span to that horizon on new offers. Both
sides hold the complete terms to the same kind of limits before signing. The
client checks job duration against `--max-payment-blocks`, the horizon against
`--max-horizon-blocks`, and max(W, E) against `--max-close-window`, all in
finalized blocks. It also checks its funding, deposit and missed-turn penalty
against `--max-funding`, `--max-deposit` and `--max-miss-penalty`, the
provider's stake against `--min-provider-violation-penalty` and, on a staked
channel, `--min-filing-blocks`. It refuses a response window that observed
block production says spans less than `--min-response-wait` (default: the watcher's
poll). A quote reports each side's cap, deposit, penalties, award, remainder,
highest job price and coverage. The maximum unilateral wait
counts from the first record. Its wall-clock estimate uses observed block
production. A halted chain freezes every window. The `--timeout` flag limits how long the
caller waits.

Execution limits are A's: a job over the upload limit is refused before it
runs, and a job that exceeds `execution_timeout_ms` is killed with its worker
process group and is not paid. That timeout starts when the compiled program
begins to load. Opening content and compiling before it have a separate limit,
`execution.preparation_timeout_seconds` in the daemon configuration (30 minutes
by default), or the grant's deadline if that is sooner; a paid job that
exceeds it ends with the same signed timeout, unpaid. Catena jobs run in a separate worker process;
that isolation is crash/timeout containment, not a sandbox, and there is no
memory metering. The compiler and worker processes receive only a fixed list of
environment variables (`WORKER_ENVIRONMENT` in
`crates/executor/src/catena/process.rs`), so a GPU tuning variable not on it has
no effect on them. Before paying, the client checks that each result is signed
by the provider and matches this job; Hellas does not re-run it.

Compute terms should allow at least 4 MiB of upload for Whisper. The faucet
example uses `"max_upload_bytes": 4194304`; provider and grant limits are explicit
terms, with no implicit runtime default. Whisper ships roughly 0.47–0.85 MB of
rendered program, 960,000 bytes of log-mel features, and three F32 vocabulary
masks (622,380 bytes for a 51,865-token model). The allowance also covers input
metadata. The client includes the program with every job; a provider may deduplicate
received sources by content ID, but never needs a preinstalled model program.
Weights remain a separate ordinary content-addressed asset.

The process selects one chain with `--chain devnet` or `--chain-config FILE`.
The custom JSON file contains the exact `genesis_json` bytes as a JSON string,
`trust`, and a nonempty `validators` URL list. The buyer and gateway start
no chain node. They authenticate remote state against the selected genesis and
trust; relay URLs supply transport only.
`transact` defaults to the embedded devnet trust and
`wss://devnet.hellas.ai/ws/validator-{0..5}`. Local transport and settlement
keys are created on first use and retained with the identity.

The buyer's principal key funds channels; on the devnet, `hellas faucet` gives it
coins. A new channel asks for one owner approval over its exact quoted amount: the
buyer's cap and deposit, plus the fixed opening tariff, rent and close reserve when the buyer is the fee payer.
At most four eligible owner coins fund one delegated output; change returns
undelegated to the same owner. The wallet records the signed reshape in
`<home>/hellas.sqlite` before submission, and with it the channel that spends it.
A buyer that stopped in between takes the same reshape up again. It asks for a new
approval if the amount has changed since, if the time limit of a deposit has moved
on, or if the coins were spent elsewhere. The coin split off before can then be
split again. Coins one provider's channel may still spend are never used for
another's. `transact --settle --provider ENROLLMENT_ID@NODE_ID` closes that
provider's channels and returns unspent funding.

The gateway and commands choose the newest open channel with time to finish
a job and enough capacity for its price. Both signed payments and running jobs
count against the cap. A channel on which the provider refused a payment for
good takes no more jobs. When none qualifies, the next request opens a channel
under the usual funding limits. Concurrent gateway requests share that opening.
More than one deposit can be tied up while earlier channels settle.

The daemon watches each funded channel across restarts, even if the provider
stops answering or leaves the configuration. Once the remaining cap or time
cannot cover another job and every job is paid or past its payment deadline,
the daemon starts a one-sided close. A failed channel observer blocks new work
with that provider and reports its error.

A request without funding coins returns a quote and records nothing.
The quote previews both lane policies, the horizon, all timing windows and exact buyer funding. The provider signs the funded offer, and the buyer checks that its terms match the quote. A funded request proves live coins owned by the client's
principal and delegated to its settlement key. Their sum must match the quote.
The provider keeps one unopened offer per client principal and key, subject to
`max_open_offers`. The original signed offer, policy and authenticated peer
are durable together. Repeated requests return that offer until its channel
opens; a buyer resumes an open channel from its own database, so a later request
gets a new offer. An unanswered offer expires once no job could finish before its
horizon.

One paid edge holds the two caps, two deposits and the close reserve. Anyone can
file signed evidence against a secured worker while the edge is live. The first
proof marks that worker once and starts a contest when needed. It cannot change
a lane or reset an existing deadline. Both parties may co-sign an immediate
Agreed close, which waives unfiled evidence. A Contested close can settle only after both the
response and evidence windows have elapsed, even if both sides have answered. Both closes settle
every fault already proved by the record.

`--provider` takes the address `hellas serve` prints: the content ID of the
provider's enrollment bundle and the node ID it binds. Each live Open checks
that the provider presents exactly that enrollment, that it names the live
transport, and verifies the producer proof; a retained channel whose offer names
another enrollment is refused on restart.

Every Apple-attested provider must match the requester's Apple policy. By
default, clients accept any build of `2F53L9ZR3N.ai.hellas.gate`. Use
`--assurance apple-app-attest` to require a Secure Enclave provider.
Repeat `--require-apple-app-id ID` to replace the default app ID with the IDs
you accept, and repeat `--require-apple-cdhash HEX` to limit those apps to
specific builds. For example, to require a specific build of another app:

```sh
hellas fetch https://api.example.com/v1/models --contract http \
  --pay 20 --provider ENROLLMENT_ID@NODE_ID --assurance apple-app-attest \
  --require-apple-app-id TEAM123456.com.example.provider --require-apple-cdhash "$REVIEWED_CDHASH"
```

The caller's Hellas home holds the assertion counters. Apple policy checks
apply before funding or request disclosure and also cover grant-funded work.

Owners delegate or reclaim coins with their principal key:

```sh
hellas --chain-config ./chain.json chain delegate --rpc ws://127.0.0.1:8788 \
  --node NODE_SETTLEMENT_KEY \
  --coin COIN_ID --split 12
hellas --chain-config ./chain.json chain sweep --rpc ws://127.0.0.1:8788 \
  --coin COIN_ID
```

`--split VALUE` creates up to three delegated coins of that value and returns the
remainder undelegated to the owner. The node cannot authorize that owner action.
`--node` uses base58 settlement keys and coin IDs use hex. Automatic offers
delegate the provider's payment payout to its node by default. Set
`offers.redelegate_payout = false` to keep that payout undelegated with the
owner. A signer-authorized paid open can retain its funding delegation on its payout,
scope included. Owner-authorized contest statements or an explicit owner Exit
strip that side's payout delegation. The close pays each side its remaining cap
and deposit, plus incoming debt and awards. Each fault draws from the same
deposit. The counterparty receives up to the award and the committed remainder
destination gets any excess. The fee payer receives the unused close reserve.

The provider verifies the buyer's delegated funding and retains the
first authenticated peer with its offer. All participants must use the same
compatible chain revision.

## Buy through a gateway

A `paid` backend in `gateway --config` buys from one provider. It names the
provider and the maximum price. `MODEL@NAME` in `models` (or `--model` beside
it) routes to that backend as it does for local and grant backends. A model
package renders for the backend's `evaluator`. Any other model name is served
on the provider's offered Fetch routes: at startup the gateway asks the provider
for a quote, which funds nothing, and derives the routes from the terms the
quote carries, the same way a grant's routes come from its access bundle.

```toml
models = ["grok-4@shop", "hf://unsloth/whisper-tiny@34457cb234c8624f23ac716000773b367000df6e@shop"]

[listeners.api]
kind = "http"
bind = "127.0.0.1:8080"

[backends.shop]
kind = "paid"
max_in_flight = 4
provider = "ENROLLMENT_ID@NODE_ID"
addresses = ["203.0.113.7:31145"]
max_price = 20
evaluator = "hellas/catena-b6ce4019110e-cuda-sm_120"
```

Optional `assurance`, `require_apple_app_id` and `require_apple_cdhash` fields
use the same rules as grant backends. Use arrays of strings for app IDs and
CDHashes. Several requests share its channel within the configured capacity;
proposals serialize only the channel negotiation, and collection and settlement
remain owned by each job. Embedders put the same backend in a
`daemon_config::Document` and run `daemon::Core`.

A CI runner keeps its device identity and principal key in two secrets and
needs no other state in its home than its channels:

```sh
printf '%s' "$HELLAS_IDENTITY" | base64 -d > "$RUNNER_TEMP/identity"
printf '%s' "$HELLAS_PASSKEY" > "$RUNNER_TEMP/owner.passkey"
chmod 600 "$RUNNER_TEMP/identity" "$RUNNER_TEMP/owner.passkey"
hellas --identity "$RUNNER_TEMP/identity" --passkey "$RUNNER_TEMP/owner.passkey" \
  gateway --config gateway.toml --wrap codex -- exec "fix the failing test"
```

`--identity FILE` must name an existing identity; `hellas contact --identity FILE
--passkey KEY` prints the contact that owners share access with.

HTTP Fetch routes use the same paid channels. The provider's paid policy must select the HTTP Fetch manifest and a
matching Fetch route policy. See [HTTP routing](http-gateway.md). An offered
HTTP resource has no model allow-list, so `MODEL@shop` keys its routes by the
model the buyer names; the client's requests must still match the upstream's
wire protocol.

For paid HTTP Fetch, a verified result pays the fixed job price when its row
in the outcome table (`crates/fetch/src/outcome.md`) permits payment; a
zero-payment row (credential refusals, 429, 5xx, an exhausted account) retires
it unpaid. A response the caller's signed response cap cut
after its head is paid; the gateway forwards the paid prefix of a stream and
ends it with the client protocol's error event, or answers a whole response with
a 422 error in the client's protocol, both saying "response cut by your cap", so
a client does not retry and pay again. Producer-signed
mode authenticates the producer and the transcript it signed. A provider can
fabricate the status or body, so the signature alone cannot establish what the
origin sent.

Each text job fixes the rendered program, the GGUF weights, the prompt tokens
and the token budget (`max_tokens`, else the presentation default), cut to what
the quoted or granted terms allow. The provider's step loop feeds each emitted
token back until that budget; a spent budget ends the response with the API's
length stop. The payment terms fix the price per job. Model presentation (the
GGUF's embedded Jinja chat template and Qwen3/Qwen3.5 function tools)
lives in the shared `hellas-presentation` adapter, usable by clients and the
gateway.

The provider reserves delivery credit before streaming signed output prefixes.
The gateway verifies each prefix as it arrives, then authenticates and records
the complete result before reporting completion, and then pays for it. One open
subscription replaces repeated result polls. Payment is an accumulating channel certificate. A paid Fetch result is
payable when its row in the outcome table (`crates/fetch/src/outcome.md`) pays
usage or a request fee; it then pays the job's fixed price. A row that pays
zero (a credential refusal, a 429, a 5xx, an exhausted account) retires the
job unpaid. The caller still receives the provider-signed response. Both ends
derive this from the signed exchange, never from the HTTP
status alone. The classifier never decodes a body, so a profiled response in
another encoding than identity pays nothing. An established, healthy
channel performs no validator RPCs on its request or streaming paths. Requests
use local credit checks, signatures and database commits. Channels settle through
the existing close protocol; nothing refills them automatically.

Each channel observes finalized history independently of its requests. Jobs
on the same channel collect output concurrently.
Proposals take turns on a channel, and so do payments. A payment or a result
that gets lost on the way is sent or fetched again until the provider answers.
Each job stays on the channel where it was proposed, including after an HTTP disconnect.
An HTTP response that stays open after an application completion event holds
its job until EOF. The generic HTTP route preserves those trailing bytes.
Applying a close and crediting a certificate use the same short channel lock.

Both endpoints read the edge and its contest record at the same verified
finalized block. A watcher can present a higher payer-signed certificate until
the response deadline, including after it opened the contest, raised an earlier
certificate or conceded. A first Raise or a Concede discharges an open turn.
Contested settlement waits for the response and evidence windows to end.
An unresolved turn defaults exactly at its block deadline and charges that
side's missed-turn penalty. A halt leaves the deadline at the same height.
Losing validator connectivity while blocks continue can cost the watcher its
turn.

### Cancellation and recovery

Keep the gateway's and the provider's homes across service restarts,
including when the operating system's store is ephemeral. At route startup
and when a request fails, the daemon takes up the jobs nobody waits for any more
and keeps trying in the background, on full channels too. A channel has one
unanswered proposal at most. Before the next one the gateway asks whether the
provider accepted it. This lookup cannot start a job. Once the provider has
refused a proposal and the gateway stops retrying it, the buyer releases its
reserved price immediately.

A disconnect stops work that no provider has accepted. After acceptance the
gateway asks the provider to cancel. Ctrl-C does the same for a command. A queued job
costs nothing. Once the worker takes the job, a buyer cancellation costs the
full fixed price, even before the first output or usage report. A job that the
provider failed or stopped itself costs nothing, and so does one whose answer
breaks the rules. If completion won, the buyer checks the output and applies the
usual payment rule.

After a restart, the daemon sends missing payments and pays verified results.
It cancels other accepted gateway jobs, including Compute. It collects an
accepted [numbered job](jobs.md#folder-rules-and-retries) only if it still
has the input. Fetch loses its input on restart. To resume it, repeat the
command with the saved job folder and the same number. The buyer can verify
a cancellation reply without the input. An unseen completion it can no longer
verify stays unpaid. If the provider never answers, the buyer holds the
reservation until the terminal deadline. Unfinished accepted jobs expire then
too. Jobs with results expire at the payment deadline.

Each backend bounds its running requests with `max_in_flight`. When every
eligible backend is full, [requests wait](http-gateway.md#routing-and-sessions)
before anything is proposed. SIGTERM and wrapped-command failures drain
outstanding operations. An operation that reaches its deadline retains its
channel for recovery, as does abrupt process termination.

A killed, out-of-memory or hung buyer closes nothing. Its funding stays in the
channel until the admission horizon, `channel_lifetime_blocks` after the open,
which the provider sets. The provider's clock then expires the channel and, once
the response window has passed, submits the contested close alone: it is paid
for every job the buyer signed a payment for, and the rest of the buyer's
funding returns to the buyer's owner. A buyer that restarts with its home can
reuse channels that still have room. A buyer that lost its home, such as a CI
runner with an empty home, can open another channel at once and pays its
opening tariff again. The old channel still settles at its horizon. At about five blocks a second, the example
policy's 3,000-block lifetime holds that funding for about 10 minutes, then two
more for its 600-block response window. Its job margins (200 + 4 + 1,196 + 200
blocks) leave each channel about 1,400 blocks to propose new jobs, and its
1,196-block delivery margin is about four minutes. A buyer refuses a horizon
beyond its `--max-horizon-blocks`, or a paid backend's
`acceptance.max_horizon_blocks` (default 100,000, about 5.5 hours).

See [HTTP authority](admin.md#http-gateway-authority)
and the [HTTP gateway guide](http-gateway.md) for stateless and persistent services.

If two requests compete for the last of a channel’s cap, the second chooses
again before signing. If the buyer lacks funds to open a channel and no other
backend can serve the request, the gateway returns HTTP 402 with
`X-Hellas-Payment-Required: insufficient_buyer_funds`. Once a proposal may
have reached the provider, the gateway never submits that job on another
channel, even if the provider reports that the acceptance deadline passed.

## Request traces

Build with the opt-in `otel` feature and set `OTEL_EXPORTER_OTLP_ENDPOINT`
to the collector's HTTP base URL on clients, gateways, providers and validators.
The SDK appends `/v1/traces` and `/v1/metrics`; signal-specific endpoint variables
accept complete URLs instead. Give these services distinct `OTEL_SERVICE_NAME`
values. Validators require both `validator` and `otel`. Sampling honors the
upstream sampled flag; `OTEL_TRACES_SAMPLER=parentbased_traceidratio` with
`OTEL_TRACES_SAMPLER_ARG` controls new root traces. Default packages omit the
metrics server, gateway/executor instruments and OTLP exporters. The `otel`
build also enables `serve` and `gateway --metrics-port` scraping, with an optional
`--metrics-addr IP` (default loopback, unauthenticated). Transitive dependencies
still include metrics and SDK crates. Nix module `otel` options select enabled builds.

The gateway accepts W3C `traceparent`/`tracestate` headers and returns
`traceparent` plus `x-hellas-trace-id` for trace lookup. Without an incoming
context it starts a new trace. HTTP spans remain alive while SSE is being
consumed; paid tasks retain their parent after an HTTP disconnect. Generic
Hellas RPC metadata carries the context over both Iroh and WebSocket mux
connections, including validator queries and submissions. Transparent frame
relays preserve this metadata. The explorer relay continues the context through
its forwarding span, and proof-origin HTTP queries continue the caller trace.
Background chain observation uses separate `paid.channel.observe` traces.

Useful spans include `http.server`, `paid.gateway`, GenAI `chat MODEL` and `text_completion` operations,
and RPC spans named for their full service/method. RPC method and status are
attributes. GenAI spans report first-chunk latency and token counts;
HTTP spans report first body delivery, status, byte
count and completion. Spans do not contain prompts, token values, authorization
headers or tool data. Log events stay in the log sink and are excluded from
the OTLP span exporter.

An instrumented HTTP client should inject its active context on every request.
For a manual correlation check, send a fresh valid W3C `traceparent` header and
look up its 32-character trace ID in Jaeger. Reusing one fixed header across
unrelated requests combines those requests into one trace and should be avoided.

### End-to-end check traces

The VM checks under `releaseJobs.cli.x86_64-linux.tests` use telemetry-enabled test
packages and a local collector. Each check publishes
`traces/<machine>/traces.jsonl` as a Hydra build product, with collector
diagnostics alongside it. The files contain newline-delimited
[OTLP JSON exports](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/exporter/fileexporter)
and can be imported through the collector's `otlpjsonfile` receiver.
They capture the requests made by the existing provider, gateway and chain
checks; test data stays inside the test VMs and their check outputs.

Hydra retains these outputs on test failure using its `nix-support/failed`
convention, so a failing check still has downloadable traces. Local
`nix build .#nixosTests.x86_64-linux.<name>` keeps the usual failing exit status;
use the Hydra attribute when retaining failure outputs is needed. Public
packages still build without metrics or OTLP export by default.

## Embedding

The CLI and Gate use `hellas_sdk::daemon::Core` with one complete document.
Backends are `Local`, `Fetch`, `Grant` or `Paid`; routes select ordered backend
IDs. `Configure` prepares and commits a replacement document atomically.
`Watch` reports the document, health and in-flight jobs; `CancelJob` retains
accepted remote settlement duties. Call `Core::shutdown` before closing the
host's content and authority stores. Wrapped children belong to the CLI.

Tracking and recovery behavior is described in
[Tracked native execution](jobs.md#tracked-native-execution).

## Retained settlement

`hellas transact --settle` and the SDK's `settle_channel` close an existing
funded channel after the entire provider has stopped, including its background
clock. A signed start records the opener's lane claim and any incoming
certificate. A permissionless expiry start at H grants both parties a turn.
The driver submits Contested once the evidence period matures and every turn
has resolved or defaulted. An Agreed settlement can close earlier when both
sides consent to the current contest facts. After finalized inclusion, inspect
the ordered side payouts and any nonzero penalty remainders.

`hellas transact --settle --provider ENROLLMENT_ID@NODE_ID` checks only that
provider on the selected chain.
