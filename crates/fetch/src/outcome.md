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
| 6 | caller limit | usage or request fee | yes | none |
| 7 | failure without a head | zero | no | account-model |
| 8 | 400, 409, 413, 415, 422 | request fee | yes | none |
| 9 | 403 | zero | no | account-model |
| 10 | 404 or other unlisted status | zero | no | account-model |
| 11 | metered 2xx with a vendor terminal and valid usage | usage if billable | yes | none if billable |
| 12 | metered 2xx cut before its vendor terminal | prefix usage | yes | account-model |
| 13 | metered 2xx with invalid usage | zero | yes | fault |
| 14 | request-priced 1xx, 2xx or 3xx | request fee | yes | none |

A caller limit with valid reported usage pays that usage; without it, the
request fee. A metered 2xx is cut when its stream ends before the profile's
terminal; only complete, ordered usage reports before the cut are billed.
Usage that is missing, repeated, malformed or over its bound at a terminal
is an accounting fault: it pays nothing and counts against the grant's
unverified allowance. The seller signs every end-to-end response header
except cookie, credential, account and private Hellas fields. Connection options and hop-by-hop fields are excluded. Content-Length can describe the representation on HEAD or 304.
