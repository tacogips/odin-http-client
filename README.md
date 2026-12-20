# odin-http-client

Bounded HTTP/1.1 for Odin dev-2026-12 on macOS. Extracted from
tacogips/soko commit 830f0dd4e4e5e1bbb898cd0fbeaface9924262ba. The
historical Soko design and review live in `odin/http`.

Import `http "vendor/odin-http-client/odin/http"` from the project root.
Initialize the pinned Raven submodule and prepare TLS with the pinned Odin
and Python 3.13.18. From the application checkout run

```sh
git -C vendor/odin-http-client submodule update --init vendor/raven
mise exec python@3.13.18 -- python -B vendor/odin-http-client/scripts/prepare_tls.py
```

The script resolves the library's configured Raven output before preparing
the guarded local copy of core TLS. A conflicting real directory must be
reconciled before another build.
The script checks both zero-progress loops and leaves the toolchain intact.
No curl program, libcurl, Rust toolchain or shared OpenSSL library is needed
by the client. The offline loopback test uses Python and OpenSSL to issue
temporary certificates. Raven is a test-only submodule.

Use `http.new_request` for REST. It derives Host from the absolute URI,
rejects caller-supplied Host and applies default byte and time limits.
The URI must include a path starting with `/`. Keep all inputs alive
through the call.

```odin
req := http.new_request(.PATCH, "https://example.test/v1/items/42",
    []http.Field{{"Content-Type", "application/json"}}, []u8{'{', '}'})
resp, failure := http.perform(req)
if failure.err != .None { return }
defer http.response_destroy(&resp)
// Check resp.head.status before consuming resp.body.
```

For signed requests, construct `http.Request` directly with an explicit
Host and `http.default_limits()`. The transport preserves the exact target
and caller header order. The caller owns file descriptors. No automatic
redirects, retries, signing or URL rewriting.

For bounded streaming, return `http.Decision{action=.Stream, stream=on_data,
limit=budget}` from `req.decide`. The callbacks share `req.user`. Each
slice is a borrowed fragment of the decoded body and expires as soon as
the callback returns. Even a single UTF-8 code point may span callbacks.
Returning `.Stop` produces `.Cancelled` with the delivered byte count,
including the stopping slice, in `failure.committed`. A successful stream
returns an owned head and a byte count with no buffered body. See
[the external consumer](tests/consumer/main.odin) for both modes.

[USAGE.md](USAGE.md) has complete examples: buffered and streaming calls,
limits, exact lengths, signed requests and offline wire capture.

For verification, initialize submodules and run `mise install` then
`mise run test`. Verification artifacts are ignored under `.raven`.
