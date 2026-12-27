The outcome of a completed Hellas exchange: one pure function over the
verified exchange facts, used by every endpoint that settles one. The buyer
pays when the vendor would have charged the seller, plus the Requests rate
when the buyer caused the error. Lifecycle events have no signed vendor
result and are not rows: a refusal before dispatch releases its reservation,
and death after dispatch is left to recovery.

The first matching row wins. "Request fee" is the Requests rate alone;
"usage" rates the reported tokens with the request component once. Health is
a block at a scope; only the seller resolves an account to the one it used,
and egress without an account applies only payment and quota.

| # | Evidence | Payment | Quota | Health |
|---|---|---|---|---|
| 1 | vendor quota or credit code, or 402 | zero | no | account |
| 2 | 401 or a verified vendor credential refusal at any status | zero | no | sign-in |
| 3 | unreachable before a head | zero | no | upstream |
| 4 | 429 | zero | no | account-model-retry |
| 5 | 408, 5xx, 529 | zero | no | account-model |
| 6 | caller limit, with a readable body | usage or request fee | yes | none |
| 7 | failure without a head | zero | no | account-model |
| 8 | 400, 409, 413, 415, 422, with a readable body | request fee | yes | none |
| 9 | 403 | zero | no | account-model |
| 10 | 404 or other unlisted status | zero | no | account-model |
| 11 | metered 2xx with a vendor terminal and valid usage | usage if billable | yes | by vendor code |
| 12 | metered 2xx cut before its vendor terminal | prefix usage | yes | account-model |
| 13 | metered 2xx with invalid usage | zero | yes | fault |
| 14 | request-priced 2xx or 3xx | request fee | yes | none |

A terminal with valid usage records a model block only for a recognised model, server or rate-limit error. A non-billable terminal alone has no health effect.

This table, the profiles' vendor error codes, the header value rules below
and the wire rules are the semantics of the Fetch adaptor version that signed
policies and offers name (`hellas_fetch::HTTP_ADAPTOR`); a change to any of
them needs a new version.

A token-set header value (`list_of`) admits any subset of its tokens, in any
order, each named once; the signed request carries the set normalised, its
tokens sorted and comma-separated. `anthropic-beta` is always a token set of
single beta tokens, never a list of exact combinations.

The classifier never decodes a response. A profiled response in an encoding
other than identity, which its operation does not request, is unreadable: its
vendor error and usage are not read, rows 6 and 8 do not match it, so an error
status pays zero and a metered 2xx has invalid usage.

A caller limit pays billable terminal usage or valid prefix usage. Otherwise
it pays the request fee. A metered 2xx is cut when its stream ends before the profile's
terminal; only complete, ordered usage reports before the cut are billed.
Usage that is missing, repeated, malformed or over its bound at a terminal
is an accounting fault: it pays nothing and counts against the grant's
unverified allowance. Under `http-0.0.4`, any second Responses terminal event
(`response.completed`, `response.incomplete` or `response.failed`), even
without usage, is also an accounting fault; contracts signed under `http-0.0.3`
retain their original parser rules during verification. The seller signs response fields on the operation's
allowlist, which must include Content-Type and Retry-After for metered
operations. Generic egress signs all end-to-end response fields. Both products
exclude credentials, account fields, Set-Cookie, hop-by-hop and Connection-nominated
fields, forwarding and trace fields, and the reserved `x-hellas-*` prefix.
