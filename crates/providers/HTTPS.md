# Caller-signed HTTP Fetch

The `http` environment signs raw HTTP metadata and bytes, allowing OpenAI,
Anthropic, Google, Kimi or another API without adding a vendor to the app.
It does not translate request schemas: supply the upstream's own JSON or binary
body, encoded as standard padded base64.

```json
{
  "url": "https://api.example.com/v1/messages",
  "method": "POST",
  "headers": [["content-type", "application/json"]],
  "body_base64": "e30=",
  "tls": {
    "roots": {"mode": "web_pki"},
    "spki_sha256": []
  },
  "max_response_bytes": 262144
}
```

`body_base64` above is `{}`; replace it with your actual API request. Header
names are lowercase. Requests contain no provider credential selector. The
response ceiling is at most 8 MiB.
All final HTTP statuses, including errors and redirects, are returned to the
client as signed responses; they are never logged with their bodies. Redirects
are not followed. A transport failure or an oversized response is not a
successful paid result, and is never retried automatically. An oversized
response still signs its head, so its status stays evidence.

`roots.mode` is either `web_pki` (bundled public trust roots) or `certificates`
with `der_base64`, a nonempty array of exact DER trust anchors. System roots
are not silently added. Hostname, certificate validity, chain signatures and
TLS handshake signatures are always checked. `spki_sha256` is an optional
array of lowercase 64-digit SHA-256 hashes of the leaf certificate's DER SPKI;
at least one must match when supplied. Pins add constraints to chain validation.
Provider credentials require the exact trust roots configured by the operator;
a caller cannot substitute different roots.

Plain HTTP requests omit `tls`. It must be present exactly for HTTPS; supplying
it on an HTTP URL is an error. HTTPS request bytes and signed transcripts are
unchanged. The signed request records the HTTP URL and absence of TLS, so a
verifier can see that the fetch has no transport authenticity. Plain HTTP relies
on the provider's honesty and its network path; use it only on networks the
operator controls.

Providers deny plaintext by default. To enable it, put each exact canonical
host in `plain_http_hosts` (no ports, suffixes or wildcards). The normal
`allowed_hosts` and DNS address checks still apply. A private service also needs
`allow_private_addresses: true` and its host in `allowed_hosts`. HTTP and HTTPS
use separate connection pools. Provider credential origins remain HTTPS-only,
and credential headers on plaintext requests are rejected with
`credentials require HTTPS`.

Gateway routes resolve omitted TLS settings when validated: HTTPS uses public
WebPKI and HTTP uses no TLS. Explicit TLS settings on an HTTP route are rejected.

A shared or sold resource (`kind.http` in the daemon document) follows the same
rule: its `tls` is present exactly when its origin is HTTPS, and a plain HTTP
origin's host must be in its backend's `plain_http_hosts`, or the configuration
is refused. A grant request must use the resource's origin, scheme included, and
its exact TLS terms or none, so a recipient cannot steer the provider to another
host or downgrade an HTTPS resource. A recipient of a plain HTTP resource can
verify what it asked for and that the provider signed the transcript, but not
that the bytes came from the upstream: the provider and its network path could
change them.

The operator configures one credential per origin and header name:

```json
{
  "allowed_hosts": [],
  "plain_http_hosts": [],
  "allow_private_addresses": false,
  "credentials": [
    {
      "origin": "https://api.example.com",
      "header_name": "authorization",
      "secret_env": "ACCOUNT_API_KEY",
      "prefix": "Bearer "
    }
  ]
}
```

The provider never selects a credential from the request URL. A signed
resource's operation names the headers it `replace`s; admission matches the
request to exactly one operation and hands those names to the provider, which
fills each from the credential for that header at the request's origin.
Generic egress has no operation, so it runs anonymously even to a credentialed
origin. A request that already carries an authorised header is refused. A
resource is account backed exactly when one of its operations replaces a
header.
`secret_env` names the variable the provider process reads; nothing else in
its environment is read. Alternatively, `key_file` names a private file
holding the key on one line. The loader rejects non-regular files, files that
are not owner-only and files over 16 KiB; an atomically replaced file is
picked up on the next request. Atomic rename is the supported rotation: the
file is recognised by device, inode, size and modification time, so a key
rewritten in place at the same length within one timestamp tick is not
noticed until the file changes again. `secret_store` names an entry in a secret
store whose native service starts with `hellas`.

`oauth = { login = "xai", account = "NAME" }` uses a sign-in kept in Hellas's
own secret store (see `hellas upstreams login` in the
[gateway guide](../../docs/http-gateway.md#sign-in)). The provider keeps the
access token in memory and refreshes it when it is within 30 seconds of expiry,
from `expires_in` (clamped to between one minute and 24 hours) or the token's
JWT `exp` (at most 24 hours away), writing the new tokens back to the same
store entry. One refresher per entry serves the whole process. The rotated
refresh token is saved before anything else can fail; if the store refuses
it, the new tokens stay in memory, keep serving, and are saved on the next
request. A save never recreates an entry a sign-out deleted, nor overwrites a
newer sign-in. The entry records the vendor, client and token endpoint, and
an upstream configured for another refuses it. A failed refresh names the
HTTP status and OAuth `error` code, never the response body, and fails
requests for 30 seconds. Upstream errors, including 401, are returned, never
retried.

A daemon configuration received from a remote caller may carry only literal
`secret` values. A `secret_env`, `secret_store`, `key_file` or `oauth` source
is accepted there only when it is identical to the credential at the same
backend and position in the node's current configuration; the node's own
TOML at `serve` or `gateway` start may use any source.

Resolved secrets are injected only into a request that matched an operation
naming the header, at the credential's exact origin, with the operator's
configured roots (public WebPKI by default). Callers cannot override that
account's header or change trust roots to impersonate its origin. Give the
account only the operations it is intended to expose; an operation's exact
`queries` bound query strings too.

Set `silence_timeout_seconds` in the HTTP upstream to a positive number of
seconds (default 600). It limits the wait for final headers and each gap
between body chunks. The admitted job's own deadline, at most the
`execution_timeout_ms` its policy signs, bounds the whole exchange, so an
upstream that queues requests before it answers can be given that long. An
upstream cut for silence before its head counts as unreachable; one cut by the
job's deadline is a job that timed out.

DNS answers are resolved and checked on every request. Connections are reused
only for the same origin, DNS address set and TLS roots/pins.
Each provider retains at most 32 client pools, with at most four idle connections
per origin and a 90 second idle expiry. Credentials are still resolved per request;
the pools contain no default authorization headers. Private,
loopback, link-local, multicast and other special-purpose addresses are denied
by default. An operator can explicitly enable private addresses only with a
nonempty exact host allowlist, for controlled private services. Environment
proxies, redirects, transparent decompression and request retries are disabled.

In Gate, select **HTTPS (caller selects URL)** and paste this operator config
into **HTTPS accounts and egress**. `{}` enables public HTTPS without provider
accounts. In the CLI's Fetch route file, use:

```json
{
  "service": "http",
  "method": "request",
  "destination": {"type": "http", "config": {"credentials": []}}
}
```

The route file wraps entries in `routes`. Work payment channels authorize jobs
and charge their fixed price; grants authorize jobs within their allowances.
For CLI paid requests, `hellas fetch URL --contract http --pay 20 --provider
ENROLLMENT_ID@NODE_ID` runs under the named contract; a quote that does not
admit it is refused. `--save-job DIR` writes a reusable
[job folder](../../docs/jobs.md) for `hellas transact --job DIR`.

Results contain one `Adaptor.Http.Head` event followed by base64 body events
and a signed terminal. Each bound operation lists its public response headers and must
include Content-Type, Content-Encoding and Retry-After in that list. Generic
egress signs end-to-end fields such as Location and ETag. Both omit hop-by-hop
fields, Connection options, forwarding and trace headers, cookies, credential
fields and `x-hellas-*`. Eligible fields can contain visible ASCII, spaces and
horizontal tabs. When the provider drops a value containing other bytes, it
marks the signed head and the gateway sends `x-hellas-dropped-non-ascii: true`. A response head
can carry 128 fields, with a 16 KiB limit on their combined names and values.

The seller sends the signed request headers, Host, the transport’s length and
any authorized credential. The buyer chooses Accept and Accept-Encoding.
Redirects return their actual response. The seller never retries a written
request or decompresses content. Content-Encoding describes the signed bytes.

A successful HTTP terminal records how the body ended. The client must read
the declared length, the terminating chunk, or an orderly close for a
close-delimited body. A plaintext FIN or TLS close_notify completes a close-delimited
body. A transport error or missing TLS close_notify signs a failure with the delivered
prefix. HEAD, 204, 205 and 304 carry an empty body. A 205 signs its observed
framing. Only a final response can complete the exchange. Origin framing stays out of the signed head,
except that HEAD and 304 may carry the representation’s Content-Length.
Transfer-Encoding takes precedence when both fields arrive. The buyer
verifies the signed end mode, body structure and request cap.

## Provider-owned credential demonstration

Generic HTTPS preserves provider-side API-key injection. The buyer signs the
HTTP request. The provider inserts the header the matched operation authorises
immediately before sending HTTPS.
The key is absent from the buyer input transcript and normal response transcript. Credentialed requests require the operator's configured
trust roots, the credential's exact origin,
and no caller override of the credential header. Redirects are not followed.
Scope credentials to upstreams you trust: an upstream receives the header and could
include it in its response; a transparent proxy cannot promise to hide a secret
that the upstream itself returns.

Run the offline TLS demonstration from the Hellas checkout:

```sh
nix develop --command cargo test -p hellas-providers provider_injects_secret -- --nocapture
```

It runs the production HTTP transport and route against a local TLS server,
checks that the server receives the key, verifies the signed input and output,
and confirms neither transcript contains the key. It also checks that warmed
connection pools cannot bypass trust-root or header-override checks. The
fixture configures its CA as the operator credential's trust root; a buyer
substitution of those roots is refused.
