# odin-http-client

Bounded HTTP/1.1 for Odin dev-2026-12 on macOS. Extracted from
tacogips/soko commit 830f0dd4e4e5e1bbb898cd0fbeaface9924262ba. The
historical Soko design and review live in `odin/http`.

Import `http "vendor/odin-http-client/odin/http"` from the project root.
Before compilation, run `python3 -B vendor/odin-http-client/scripts/prepare_tls.py`
with the pinned Odin on PATH to prepare the guarded local copy of core TLS.
The script checks both zero-progress loops and leaves the toolchain intact.
No curl program, libcurl, Rust toolchain or shared OpenSSL library is needed
by the client. The offline loopback test uses Python and OpenSSL to issue
temporary certificates. Raven is a test-only submodule.

Use `http.perform` with a borrowed `http.Request`, an explicit Host and
`http.default_limits()`. The caller releases successful responses with
`http.response_destroy`. The caller owns file descriptors. No automatic
redirects, retries, signing or URL rewriting.

For verification, initialize submodules and run `mise install` then
`mise run test`. Verification artifacts are ignored under `.raven`.
