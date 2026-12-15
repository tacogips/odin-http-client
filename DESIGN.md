# Exact HTTP/1.1 requests and bounded REST responses

Proposed change in `odin/http` for Odin dev-2026-12 on macOS. Keep one validation, dial and exchange path. The key invariant is that **the caller observes a bounded prefix of decoded payload exactly once, including the slice that requests cancellation**. A successful response certifies complete framing. A callback invocation alone gives no such guarantee.

## Request construction

Keep `perform(req, allocator)`, `perform_with(req, dialer, allocator)` and `response_destroy(&resp)`. Append `.PATCH` to `Method`. Add one constructor and one zero-default field, `Request.auto_host: bool`. For example, a buffered request needs only

```odin
req := http.new_request(.PATCH, uri, headers, body)
resp, fail := http.perform(req, allocator)
defer http.response_destroy(&resp)
```

`new_request(method: Method, uri: string, headers: []Field = nil, body: []u8 = nil) -> Request` borrows its arguments, sets `source` to the byte slice, `auto_host = true` and `limits = default_limits()`. No parsing, allocation or I/O in the constructor. The caller keeps all inputs, callback state and any file descriptors alive through return, and leaves request bytes unchanged. The caller may tighten limits or install a head decision before calling either entry point.

| Request | Host contract before dialing |
| --- | --- |
| Direct `Request`, including signed traffic | Require exactly one case-insensitive Host name and byte-exact `Target.authority` value. Emit it unchanged in its original position. Missing, duplicate or mismatched Host fails validation. |
| `auto_host = true` | Reject every caller Host, even a matching one. Emit one `Host: <authority>\r\n` first, preserving case, IPv6 brackets and any explicit port. |

In `perform_with`, reuse the single `parse_uri` result. For automatic Host, prepend a borrowed Field in a local `[MAX_FIELDS]Field` after checking room by subtraction, then call the existing strict `build_request_head`. No mutation of caller storage. Keep the required slash and exact `Target.origin`, including escapes, repeated separators, query order and empty values. Preserve caller field spelling, order, duplicates where allowed and value whitespace. Keep token/control checks and the existing bans on Connection, Upgrade, Expect, Trailer and Transfer-Encoding. Reject an unknown method before serialization.

Use the same exact source length check for a single caller Content-Length. Generate it when absent for nonempty uploads and for empty PUT, POST and PATCH. Keep HEAD uploads forbidden and append Connection: close last. Count all generated fields against 128 fields, every line including CRLF against 8 KiB and the entire head including its blank line against 64 KiB. Reject excessive counts and lengths before copying or adding untrusted lengths. Validate upload size, file regions, policy and head before the first dial.

Defaults remain 16 MiB upload, 16 MiB success, 1 MiB error, 8 MiB chunk metadata and 10/60/60 seconds connect/request/idle. Explicit byte limits of zero mean zero, including on direct requests. Keep duration normalization. Require verified HTTPS except for explicit literal loopback plaintext opt-in. Retain the guarded local core TLS copy, trust and deadline machinery. One attempt, one connection close after successful dial, no redirect or retry. HTTP error statuses are ordinary responses. No provider rules, global state, runtime curl or new dependencies.

## Stream sink

Extend the existing final-head gate in `types.odin` and `exchange.odin` with these additions.

```odin
Stream_Action :: enum { Continue, Stop }
Stream_Proc :: proc(user: rawptr, data: []u8) -> Stream_Action
// Add .Stream to Sink_Action, stream: Stream_Proc to Decision,
// and .Cancelled to Error.
```

A `Request.decide` callback can inspect the borrowed, read-only final head and return `Decision{action = .Stream, stream = on_data, limit = budget}`. Both callbacks use `Request.user`. The head view expires when decide returns. Reject a nil stream proc for .Stream with .Invalid_Input in .Head before delivery. Keep nil decide as buffered memory, .Reject as .Head_Rejected and existing file capacity and ownership rules. Select a single sink by action.

* Run callbacks synchronously and serially on the calling thread. Each .Data event supplies a nonempty read-only view into scratch, valid only until that callback returns. Copy to retain. Bound the view's capacity to its length. Boundaries may split text or records. Deliver fixed or dechunked bytes in order, without HTTP metadata or content decompression. No callbacks for interim heads, HEAD, 204, 304, empty bodies, trailers or EOF.
* Use `min(decision.limit, status_cap)` where 200–299 select max_response and all other statuses select max_error. A stream never bypasses this ceiling. If expected is set, reject a known decoded length mismatch at the gate, reject an expectation above the ceiling and further bound delivery by expected. For chunked data exceeding expected within the policy cap, report .Length_Mismatch. Exceeding the policy cap takes priority on an oversized chunk. Verify exact equality again at completion.
* Reuse decoder_begin_body for fixed admission and the chunk-size gate for whole-chunk admission. Reject oversized fixed bodies in .Head before any callback and oversized chunks in .Body before **any** part of that chunk. Keep the policy and expected bounds distinguishable at the chunk check. Check `c <= cap` then `n <= cap - c` before advancing a u64 count. Never clip a chunk to fit. Retain max_meta, 128-byte chunk lines, 16 KiB/64-field trailers, four interim heads and existing head/framing checks.
* Keep stream storage independent of body length. Use the existing 64 KiB scratch and bounded decoder/head storage. Restrict memory buffer initialization, fixed reservation, append and final body copy to .Memory. No queue or retained payload. A stream can handle declared lengths above max(int) within its u64 budget.
* Check the active deadline before delivery. Once invoked, the entire slice counts as delivered even on Stop, including the last fixed slice. No partial acceptance within a slice. Track this in exchange's sink count separately from decoder.committed, which advances before dispatch. Stop immediately returns a zero Response and `Failure{err = .Cancelled, phase = .Body, status = status, committed = count}`. Discard unread scratch, skip completion, draining and further reads, unwind through deferred cleanup. Cancellation is cooperative and cannot undo an upload or callback side effects.
* Callback time consumes idle budget. The transport cannot preempt user code. Stop wins on simultaneous expiry. On Continue check the guard and monotonic clock against the old deadline before resetting it or reporting success. Expiry returns .Timeout with that slice counted. Check expiry after head selection too. Only timely payload progress refreshes idle, never framing or trailers.
* Only decoder completion with valid framing and length transfers the owned head, count and allocator to a successful Response with nil body. Require the terminating chunk and complete trailers for chunked success. On any failure free internal storage, return a zero Response and expose only typed error, phase, parsed final status or zero and the exact delivered prefix length. Later truncation, timeout or malformed framing cannot retract bytes. Never include URI, headers, body, user data or paths in diagnostics.

## Verification contract

For an admitted stream let C be the effective ceiling and P the sequence of slice lengths observed by the caller. Initially P is empty. At every return, success count or failure.committed equals sum(P) ≤ C. For the first Stop at index i, P ends **at** i, the outcome is cancelled and no suffix can affect the count, calls or outcome. A rejected offer leaves P unchanged. This distinguishes cancellation from both rejecting an offer and successfully completing the final byte.

1. In `odin/http/proofs/Verified.lean`, define a fold over positive lengths paired with Continue/Stop using existing consume. Prove by induction that for an admitted continuing prefix xs and fitting stop slice k, every suffix yields cancelled with count sum(xs) + k ≤ C and calls length(xs) + 1. Prove an over-budget next offer produces no call or increment. Instantiate at C ≤ U64_MAX. This proves arithmetic and prefix semantics, leaving framing, effects and timing to native tests. No axioms, admits or runtime Lean linkage.
2. Extend `specs/http.qnt` and `model.odin` with stream selection, calls, cancelled and pre-stop count/length. Record selection on Accept and Stop on Body_Bytes via flag, length via arg. Move bytes before terminal failure on Stop for both Body and Chunk_Data. Assert in safe that cancellation implies accepted stream, positive calls, exact pre-stop plus last length, Failed and closed once. Keep terminal states absorbing or disabled, existing cap and ownership checks, and prohibit calls outside admitted payload.
3. Extend `itf_test.odin` decoding and compare every field after init and each operation. Drive actual transitions only from recorded inputs. Factor the production stream dispatch/count decision into a private helper used by exchange and exercised with a recording callback during replay. Compare its calls, count and cancellation against traced stream steps independently of m_step. Include deterministic fixed-final Stop and chunked Continue then Stop witnesses in existing tests so random sampling cannot silently miss cancellation. Retain seed and failing ITF under .raven, shrink and replay before checking in a minimized regression under tests.

## Offline acceptance plan

* Capture exact wire bytes with the existing fake Dialer for signed and automatic requests, binary and empty PATCH, mixed-case duplicate fields, escaped targets, IPv6 and explicit ports. Check zero dials for Host conflicts, injection, invalid framing headers, mismatched length, unsafe plaintext and cap violations. Exercise exact and one-over generated head limits.
* Script fragmented and coalesced reads, including head plus payload in one read. Assert delivery before the next read, concatenated bytes, status, counts and nil body. Test zero/exact/one-over limits for both status classes, expected lengths, oversized later chunks, rejected heads, bodyless responses, bad trailers and truncation after progress. Check Stop on first, middle and final slices with more buffered data and a read trap. Assert one close, no subsequent calls and no second attempt.
* Use the fake clock for expired entry, slow Continue, Stop at expiry and metadata-only stalls. Use a counting/failing allocator and generated multi-scratch bodies to verify bounded peak live storage, no fixed-length reservation, cleanup and redaction. Retain memory/file tests and exercise the public API from the importing TLS fixture. Keep trusted/untrusted, hostname, malformed TLS, EOF and stall cases on loopback.
* Run foreground `mise run test` offline with the pinned tools. Require Lean proof, Quint check and simulation (seed 12345, 1,000 samples, 60 steps), 100 ITF replays, Odin vet and memory checks, loopback TLS and linked-library inspection. Keep complete logs, traces and binaries under .raven and record exit status. A blocked or incomplete run is not a pass.
