# Chain

The standard CLI includes `chain query`, `chain open`, and `chain close`.
The `indexer` feature adds `chain indexer serve`. The `validator` feature
includes the indexer and adds `chain validator`. Run
`nix run .#cli-validator -- chain validator --help` for the available commands.

Validator metrics default to `127.0.0.1`. A remote scraper requires an explicit
`metrics_bind_address` in validator TOML, `--metrics-bind-address` when generating
it, or `services.hellas-chain-validators.<name>.metricsBindAddress` in NixOS.
For the devnet's VictoriaMetrics WireGuard scrape, set that option to each
validator host's WireGuard IP before deploying this change.

## Validator keys on NixOS

A validator TOML holds the node's private key and threshold share. Supply one
runtime path per local node in
`services.hellas-chain-validators.<name>.runtimeConfigFiles` (normally from
sops-nix); systemd loads each as a private credential. Put `light_client_bind`,
`chain_sync_bind`, `relay_urls` and `metrics_bind_address` in those files and
open those firewall ports yourself (the module's `lightClientRpc`, `chainSync`
and `relayUrls` options apply to generated configs only).

- **Existing committee** (for example, the compiled `devnet`): supply each
  node's committee validator TOML and verify before deploying with
  `hellas chain validator check-config --config validator-0.toml` (adding
  `--chain-config chain.json` for a custom chain).
- **New committee**: `chain validator generate-network` creates `genesis.json`
  and random `validator-N.toml` files that do not match the compiled `devnet`.
  Export epoch-zero trust and build a matching `chain.json` profile as in
  [docs/proof-verify.md](proof-verify.md#run-the-native-origin), point
  `services.hellas-chain-validators.<name>.chainConfig` at that runtime file
  (outside the Nix store) alongside `runtimeConfigFiles`, and check with
  `hellas --chain-config chain.json chain validator check-config --config validator-0.toml`.
  Replacing the compiled `devnet` requires updating
  `crates/genesis/networks/devnet/` and rebuilding.

Without `runtimeConfigFiles` the module refuses to evaluate so keys never enter
the world-readable Nix store. Test networks can opt in with
`allowInsecureStoreConfigs = true` and a deterministic `seed` (anyone who knows
the seed can derive every key).

## Resetting validator state on NixOS

Changing `stateGeneration` to another positive number deletes the selected
chain's validator state once on the next start while keeping other chains in
the home. Each chain's generation is stored in `.state-generation-<state-key>`
in the validator's home (outside `chains/`). Use the exact marker path printed
in the refusal message, or resolve `<state-key>` with
`hellas chain validator state-key` passing the service's `--chain-config` or
`--chain` flag (without those flags it selects the compiled default chain).

A legacy `.state-generation` file is migrated only when no other chain exists
in the home and it matches the configured generation (or no validator state
exists yet); a mismatched legacy marker never deletes retained state. If the
marker is unreadable, malformed, ambiguous, mismatched against a legacy marker,
or missing while the selected chain has state, the service refuses to start and
deletes nothing. Write the configured `stateGeneration` to that chain's
`.state-generation-<state-key>` to keep existing state, or `0` to reset it on
the next start under a positive `stateGeneration`. Deploying with
`stateGeneration = 0` first records `0` only when no positive legacy
`.state-generation` marker is present (generation `0` leaves an existing
positive legacy marker untouched, so write `0` to
`.state-generation-<state-key>` directly to reset from one).

`chain query --rpc URL` supports `latest-block`, `state-root`, `finalization`,
`finalized-block`, `coin`, `edge`, `validators`, `coins-by-owner`, and
`edges-by-owner`. `latest-block` describes the newest certified block in the
server's archive. `state-root` prints the applied height and root from
`GetAppliedFinalizedBlock`. Coin and edge reads are proven at this applied root;
`--trusted-rpc URL` reads them without proofs from an endpoint you trust, such
as your own node.

`chain open` reads each 32-byte secret scalar from `--side-a-key FILE` and
`--side-b-key FILE`; `--side-a-auth` and `--side-b-auth` accept `webauthn` or
`native`. Funding IDs use repeatable or comma-separated `--side-a-funding` and
`--side-b-funding`. Terms use `--protocol`, `--timeout`, and repeatable or
comma-separated `--timeout-payout SETTLEMENT_KEY:VALUE`. `--terms-out FILE`
writes the canonical reveal for a later timeout close.

`chain close --kind mutual` takes repeatable or comma-separated
`--payout SETTLEMENT_KEY:VALUE` plus both key and auth pairs. `--kind timeout`
takes the same committed payouts and `--terms-file FILE`, with no signer
options.

Stored ownership uses raw, untagged 33-byte settlement keys. P-256 and
secp256k1 keys can own stored coins. The single kernel `Auth` verifier selects
the curve from the authorization variant.

Given two P-256 key files whose settlement keys each own a 100-value coin:

```bash
RPC=ws://127.0.0.1:56946
SIDE_A_KEY=side_a.key
SIDE_B_KEY=side_b.key
SIDE_A_OWNER=side_a-settlement-key
SIDE_B_OWNER=side_b-settlement-key
SIDE_A_COIN=side_a-coin-id
SIDE_B_COIN=side_b-coin-id

OPEN=$(
  cargo run -- chain open \
    --rpc "$RPC" \
    --side-a-key "$SIDE_A_KEY" --side-a-auth webauthn \
    --side-b-key "$SIDE_B_KEY" --side-b-auth webauthn \
    --side-a-funding "$SIDE_A_COIN" --side-b-funding "$SIDE_B_COIN" \
    --protocol 1 --timeout 1000 \
    --timeout-payout "$SIDE_A_OWNER:100" \
    --timeout-payout "$SIDE_B_OWNER:100"
)
EDGE_ID=$(printf '%s\n' "$OPEN" | awk '$1 == "edge_id" { print $2 }')

# After the open finalizes:
cargo run -- chain query --rpc "$RPC" edge --object-id "$EDGE_ID"

cargo run -- chain close \
  --rpc "$RPC" --edge-id "$EDGE_ID" --kind mutual \
  --payout "$SIDE_A_OWNER:100" --payout "$SIDE_B_OWNER:100" \
  --side-a-key "$SIDE_A_KEY" --side-a-auth webauthn \
  --side-b-key "$SIDE_B_KEY" --side-b-auth webauthn

# After the close finalizes:
cargo run -- \
  chain query --rpc "$RPC" coins-by-owner --owner "$SIDE_A_OWNER"
cargo run -- \
  chain query --rpc "$RPC" coins-by-owner --owner "$SIDE_B_OWNER"
```


## Wire protocol: closing connections

Chain RPC runs over a multiplexed connection, one stream per call. Each stream
ends with a status code: gRPC's canonical codes 0–16, plus `Refused` (17).

A server that is closing a connection stops accepting calls, but the
connection stays up until its in-flight streams finish. Any call that arrives
in that window gets a Reset with `Refused`, like HTTP/2's `REFUSED_STREAM`.
`Refused` means the call was never dispatched and the connection will open no
more streams. It is different from `Cancelled`, which a live handler sends
after a call has reached it, and from `Unavailable`, which handlers return for
their own state.

Only the server's mux sends `Refused`, as a Reset on a stream it never
dispatched. A handler cannot: a handler's reset or trailer that asks for
`Refused` is sent as `Cancelled`, and a client reads a received trailer that
says `Refused` as `Internal`. So a refusal always means the call never ran.

How the light client handles a refused call:

- A read is retried once. The unit of retry is the whole read, which can be
  more than one RPC. `get_latest_block` reads the tip and then the block that
  authenticates it; a refusal of either runs both again on a fresh connection.
  A read can only read: it is handed a read-only client, so it cannot submit.
  A second refusal is returned as an error.
- A submission is one RPC. A refused submission never reached the validator,
  so it is sent once more on a fresh connection. Nothing else is repeated.
- A subscription is open once its request is written, so its refusal arrives
  as the open's error, the stream's first item or its end. Before any item,
  the light client subscribes once more on a fresh connection, so it opens at
  most two streams. A second refusal, or any error after an item, ends the
  stream.
- A finalized-block read that is still refused does not fail. It waits until
  its subscription moves to another configured validator, then reads there.
- `Cancelled` from a live handler is still returned as an error, and is not
  retried.

A peer that predates `Refused` cannot decode the code, so it drops the Reset.
Its call then fails when the connection closes, as it would after any other
close.
