# Using `odin/http`

The examples form one Odin package. Save them together in a sibling
directory of `odin/` and add the package declaration. The verification
suite compiles these examples on Odin dev-2026-12 and runs the scripted
transport without a network connection. Borrowed inputs (URI, headers, body bytes,
callback state, file descriptors) must stay alive until `perform` returns. One
call is one attempt on one connection: no redirects, no retries, and HTTP error
statuses are ordinary responses.

## 1. A buffered REST call

`new_request` borrows its arguments, derives a single `Host` from the URI and
applies `default_limits()` (16 MiB upload, 16 MiB success body, 1 MiB error
body, 10 s connect, 60 s request, 60 s idle). The URI needs a path.

```odin
import "core:fmt"
import "core:time"
import http "../odin/http"

patch_item :: proc() -> bool {
	headers := []http.Field{
		{"Authorization", "Bearer <token>"},
		{"Content-Type", "application/json"},
	}
	body := transmute([]u8)string(`{"done":true}`)

	req := http.new_request(.PATCH, "https://api.example.test/v1/items/42?force=1", headers, body)
	resp, fail := http.perform(req)
	if fail.err != .None {
		// Typed, redacted: no URI, header, body or path is ever included.
		fmt.eprintfln("request failed: %v in %v (status %d)", fail.err, fail.phase, fail.status)
		return false
	}
	defer http.response_destroy(&resp)

	if resp.head.status < 200 || resp.head.status > 299 {
		// A 4xx/5xx is not an Error; its body is capped by limits.max_error.
		fmt.eprintfln("HTTP status %d", resp.head.status)
		return false
	}
	if ct, ok := http.head_get(&resp.head, "content-type"); ok {
		fmt.println("content-type:", ct)
	}
	fmt.println(string(resp.body))
	return true
}
```

On the wire the request is exactly:

```
PATCH /v1/items/42?force=1 HTTP/1.1
Host: api.example.test
Authorization: Bearer <token>
Content-Type: application/json
Content-Length: 13
Connection: close

{"done":true}
```

`Host` comes first, caller headers keep their spelling, order and duplicates,
and `Content-Length` is generated for non-empty bodies and for empty `PUT`,
`POST` and `PATCH`. A caller `Host` (even a matching one), `Connection`,
`Upgrade`, `Expect`, `Trailer` or `Transfer-Encoding` is rejected with
`.Invalid_Input` before any dial.

Plain `http://` is refused unless you set `req.allow_plain = true` **and** the
host is a literal loopback address (`127.0.0.1`, `[::1]`). Everything else needs
verified HTTPS.

## 2. Tighter limits

Zero is a real limit for byte fields (zero means zero bytes); zero durations
select the defaults.

```odin
limited :: proc() {
	req := http.new_request(.GET, "https://api.example.test/v1/list")
	req.limits.max_response = 256 * 1024
	req.limits.max_error    = 16 * 1024
	req.limits.request      = 5 * time.Second // start through the final head
	req.limits.idle         = 5 * time.Second // between payload progress
	resp, fail := http.perform(req)
	defer http.response_destroy(&resp)
	if fail.err != .None { fmt.println(fail.err) }
}
```

## 3. Streaming a response without buffering it

Select the stream sink from `req.decide`, which sees the borrowed final head.
The same `req.user` is passed to `decide` and to the data callback. Each call
receives a nonempty, read-only slice of already de-chunked payload that is valid
only until the callback returns. Copy to retain. Slice boundaries are arbitrary:
a record or a UTF-8 character may be split across calls.

```odin
Line_Reader :: struct {
	pending: [dynamic]u8, // bytes of an incomplete line
	lines:   int,
	want:    int, // stop after this many complete lines
}

choose_stream :: proc(user: rawptr, head: ^http.Head) -> http.Decision {
	if head.status != 200 { return http.Decision{action = .Reject} }
	// limit is a ceiling for this stream; the policy cap still applies.
	return http.Decision{action = .Stream, stream = on_data, limit = 8 * 1024 * 1024}
}

on_data :: proc(user: rawptr, data: []u8) -> http.Stream_Action {
	r := (^Line_Reader)(user)
	for b in data {
		if b != '\n' {
			if _, err := append(&r.pending, b); err != nil { return .Stop }
			continue
		}
		fmt.println(string(r.pending[:]))
		clear(&r.pending)
		r.lines += 1
		if r.lines >= r.want { return .Stop }
	}
	return .Continue
}

tail_events :: proc() {
	reader := Line_Reader{want = 3}
	defer delete(reader.pending)

	req := http.new_request(.GET, "https://api.example.test/v1/events", []http.Field{{"Accept", "text/plain"}})
	req.decide = choose_stream
	req.user = &reader

	resp, fail := http.perform(req)
	defer http.response_destroy(&resp)
	#partial switch fail.err {
	case .None:
		// Whole body was framed correctly. resp.body is nil; resp.count is the byte count.
		fmt.println("complete,", resp.count, "bytes")
	case .Cancelled:
		// Your callback asked to stop. The whole slice that returned .Stop was delivered.
		fmt.println("stopped after", fail.committed, "bytes")
	case .Limit, .Timeout, .Truncated, .Invalid_Framing, .Socket_Io:
		// Bytes already delivered stay delivered; fail.committed says how many.
		fmt.println("ended early:", fail.err, "after", fail.committed, "bytes")
	case:
		fmt.println("failed:", fail.err, fail.phase)
	}
}
```

What the stream guarantees:

* The caller observes a bounded prefix of the decoded payload exactly once. The
  sum of the slice lengths equals `resp.count` on success and
  `fail.committed` on failure, and never exceeds the ceiling.
  The ceiling is `min(decision.limit, cap)` where `cap` is
  `limits.max_response` for 2xx and `limits.max_error` otherwise.
  `Decision.limit = 0` means zero bytes; pass `max(u64)` to defer to the cap.
* A fixed-length body larger than the ceiling fails with `.Limit` in the head
  phase, before any callback. A chunk larger than the remaining ceiling fails
  with `.Limit` before any part of it is offered; slices already delivered stay
  delivered.
* A success means complete framing (full length, or terminating chunk and
  trailers). Truncation, a timeout or malformed framing after progress cannot
  retract delivered bytes; they return a typed failure with the exact count.
* `.Stop` returns `.Cancelled` with `phase = .Body`. No further read, no
  further callback; the connection is closed. It cannot undo the upload or your
  own side effects. Returning an out-of-range value is `.Invalid_Input`.
* No callbacks for interim heads, `HEAD`, 204, 304, empty bodies or trailers.
  A stream with a nil `stream` proc is `.Invalid_Input` in the head phase.
* Callbacks run synchronously on the calling thread. Time spent in a callback
  counts against `limits.idle` and the transport cannot preempt it.
  `.Stop` wins over a simultaneous expiry; an expiry after `.Continue` is
  `.Timeout` with that slice counted.
* Storage does not grow with the body: a 64 KiB scratch buffer plus bounded
  head and decoder state, regardless of `Content-Length`.

## 4. Requiring an exact decoded length

`Decision.expected` rejects mismatches, for every sink (memory, file, stream).
`expected` above the ceiling is `.Limit` in the head; a fixed body whose
declared length differs is `.Length_Mismatch` in the head; a chunked body that
would run past `expected` fails with `.Length_Mismatch` before the offending
chunk (the policy cap still takes priority); a short body fails at completion.

```odin
decide :: proc(user: rawptr, head: ^http.Head) -> http.Decision {
	return http.Decision{action = .Memory, limit = 4096, expected = u64(128)}
}
```

## 5. Signed requests (explicit Host, exact target)

For protocols that sign the exact bytes, build `http.Request` directly. The
`Host` header must appear exactly once, equal the URI authority byte-for-byte,
and is emitted in the position you gave it. `auto_host` stays `false`.

```odin
put :: proc(payload: []u8) {
	req := http.Request{
		method  = .PUT,
		uri     = "https://bucket.example.test/a//../%2f+%20?k=&k=2&z",
		headers = []http.Field{
			{"Host", "bucket.example.test"},
			{"x-amz-date", "20260101T000000Z"},
			{"Authorization", "AWS4-HMAC-SHA256 …"},
		},
		source  = payload, // []u8, or an http.File_Region for a file the caller owns
		limits  = http.default_limits(),
	}
	resp, fail := http.perform(req)
	defer http.response_destroy(&resp)
	if fail.err != .None { fmt.println(fail.err) }
}
```

The target is sent unchanged (escapes, repeated separators and query order
preserved). Existing callers of `perform`, `perform_with` and `response_destroy`
are unaffected by `PATCH`, `auto_host` or the stream sink.

## 6. Capturing the wire in tests (no network)

`perform_with` takes a `Dialer`, so tests can supply an in-memory connection and
inspect the exact bytes. This is how `odin/http/stream_test.odin` checks
requests, fragmented reads and cancellation.

```odin
Script :: struct {
	reply: []u8,
	sent:  [dynamic]u8,
	done:  bool,
}

script_dial :: proc(user: rawptr, target: ^http.Target, limits: http.Limits) -> (http.Conn, http.Error, http.Phase) {
	return http.Conn{
		user  = user,
		write = proc(user: rawptr, buf: []u8) -> (int, http.Io_Status) {
			s := (^Script)(user)
			append(&s.sent, ..buf)
			return len(buf), .Ok
		},
		read = proc(user: rawptr, buf: []u8) -> (int, http.Io_Status) {
			s := (^Script)(user)
			if s.done { return 0, .Eof }
			s.done = true
			return copy(buf, s.reply), .Ok
		},
		close = proc(user: rawptr) {},
	}, .None, .Dial
}

test_it :: proc() {
	s := Script{reply = transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")}
	defer delete(s.sent)
	req := http.new_request(.GET, "http://127.0.0.1:8080/ping")
	req.allow_plain = true // explicit literal-loopback opt-in
	resp, fail := http.perform_with(req, http.Dialer{user = &s, dial = script_dial})
	defer http.response_destroy(&resp)
	assert(fail.err == .None && string(resp.body) == "ok")
	assert(string(s.sent[:]) == "GET /ping HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n")
}
```

## 7. Errors

`Failure` is `{err, phase, status, committed}`. It never carries URIs, header
values, bodies, user data or paths. `phase` says how far the exchange got
(`.Validate` and `.Dial` mean nothing was sent). `status` is the parsed final
status or zero. `committed` is the decoded payload delivered to the sink before
the failure.

Allocation: on success, `response_destroy` frees the head and any buffered body
using the allocator you passed to `perform`. On failure the returned `Response`
is zero and everything internal has already been freed.
