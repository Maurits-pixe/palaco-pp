# PALACO-PP v153 — HTTP Client & Session State Quarantine (DRAFT)

**Development GO · GO-13 HOLD · Authorization DENY · Issuance NOT_AUTHORIZED · Deployment BLOCKED**

## Predecessor verification boundary

At the start of v153, the exact-final-commit v151 run 47498688231 and v152 run 47499096331 were not confirmed successful; the latter was pending. The most recent independently confirmed final-commit SUCCESS was v146, run 47497127285 on SHA `8f818d7430ea4625e174a4cffb6bfb963deff08c`. Do not substitute queued, cancelled or pending workflow results for passing evidence.

## New protection

The bounded factory metadata snapshot rejects these standard-library HTTP client/session object families and subclasses:

- `http.client.HTTPConnection`, covering `HTTPSConnection`: mutable transport sockets, response state, buffers, and lifecycle.
- `urllib.request.Request`: mutable URL request headers, payload and method details.
- `http.cookiejar.CookieJar`, covering file-backed `MozillaCookieJar` and `LWPCookieJar`: mutable cookie and session state.

The classifier uses `type(item)` with `issubclass`; the verifier does not call `connect`, `request`, `send`, `getresponse`, `open`, `save`, `load`, `get_header`, `__repr__`, or any other metadata-supplied instance operation. Nested metadata receives the same quarantine. No network connection is made or required by these tests.

## Seven regression tests

1. Supported exact built-in scalar/container metadata still snapshots and verifies.
2. HTTPConnection rejected before and after a synthetic internal state change without connecting.
3. HTTPSConnection rejected in nested metadata without establishing TLS or a socket.
4. Request rejected before and after an in-memory header mutation.
5. CookieJar, MozillaCookieJar, and LWPCookieJar rejected as metadata without file I/O.
6. Hostile Request subclass rejected without invoking header or repr hooks.
7. Injected CookieJar during the first result factory probe fails closed.

## CI observability

The draft workflow currently triggers both push and pull_request runs and sets `cancel-in-progress: true`, so repeated updates can supersede earlier runs. A GitHub run must be completed with conclusion SUCCESS and checked against the exact final commit before claiming CI PASS. This draft change does not alter workflow concurrency behavior.

## Security scope and limitations

This finite runtime-family quarantine is not universal attestation of arbitrary custom network wrappers, and it does not supply network isolation or prove an uncompromised host. Other opaque identity-fallback paths require independent review. Unsigned CI receipts provide no authority.

## Release boundary

Require exact-final-commit PASS for the Python 3.11 and 3.12 synthetic recovery checks and independent unsigned receipt-pair verification followed by independent human review. Keep **GO-13 HOLD / DENY**: no merge, account registration, P.P.-number issuance, release, publication or deployment.
