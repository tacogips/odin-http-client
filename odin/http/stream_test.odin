package http

import "core:mem"
import "core:sys/posix"
import "core:strings"
import "core:testing"

// Offline tests for PATCH, automatic Host and the bounded stream sink. Every
// exchange runs over the in-memory Fake stream from http_test.odin.

// ---------------------------------------------------------------- helpers --

Collect :: struct {
	buf:           [dynamic]u8,
	sizes:         [dynamic]int,
	calls:         int,
	decides:       int,
	stop_at:       int, // 1-based call that answers Stop; 0 never
	bad_action:    bool, // answer an out-of-range Stream_Action
	action:        Sink_Action,
	region:        File_Region,
	cb:            Stream_Proc,
	limit:         u64,
	expected:      Maybe(u64),
	reject:        bool,
	fake:          ^Fake, // clock control for deadline tests
	advance:       i64, // clock advance per callback
	decide_advance: i64, // clock advance inside decide
}

collect_proc :: proc(user: rawptr, data: []u8) -> Stream_Action {
	c := (^Collect)(user)
	c.calls += 1
	append(&c.buf, ..data)
	append(&c.sizes, len(data))
	if c.fake != nil { c.fake.clock += c.advance }
	if c.bad_action { return Stream_Action(7) }
	if c.stop_at != 0 && c.calls == c.stop_at { return .Stop }
	return .Continue
}

collect_decide :: proc(user: rawptr, h: ^Head) -> Decision {
	c := (^Collect)(user)
	c.decides += 1
	if c.fake != nil { c.fake.clock += c.decide_advance }
	if c.reject { return Decision{action = .Reject} }
	return Decision{action = c.action, region = c.region, stream = c.cb, limit = c.limit, expected = c.expected}
}

collect_destroy :: proc(c: ^Collect) {
	delete(c.buf)
	delete(c.sizes)
}

// A request that streams into `c` with an explicit Host (the signed path).
stream_req :: proc(c: ^Collect, m: Method = .GET) -> Request {
	c.action = .Stream
	c.cb = collect_proc
	c.limit = max(u64)
	req := plain_req(m)
	req.decide = collect_decide
	req.user = c
	return req
}

bytes_of :: proc(s: string) -> []u8 {
	return transmute([]u8)s
}

count_fields :: proc(n: int) -> []Field {
	out := make([]Field, n, context.temp_allocator)
	for i in 0 ..< n { out[i] = Field{"X-N", "1"} }
	return out
}

STREAM_HEAD6 :: "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n"

// ------------------------------------------------------------- request ----

@(test)
test_patch_auto_host_wire_bytes :: proc(t: ^testing.T) {
	hdrs := []Field{{"Content-Type", "application/json"}, {"X-Dup", "1"}, {"x-dup", " 2 "}}
	req := new_request(.PATCH, "http://127.0.0.1:9/v1/a%2Fb?k=&k=2", hdrs, bytes_of("{}"))
	req.allow_plain = true
	f := Fake{pieces = [][]u8{bytes_of(OK_EMPTY)}, then = .Eof}
	resp, fail := run_fake(&f, req)
	testing.expect_value(t, fail.err, Error.None)
	want := "PATCH /v1/a%2Fb?k=&k=2 HTTP/1.1\r\nHost: 127.0.0.1:9\r\nContent-Type: application/json\r\nX-Dup: 1\r\nx-dup:  2 \r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
	testing.expect_value(t, string(f.out[:]), want)
	testing.expect_value(t, f.dials, 1)
	testing.expect_value(t, f.closes, 1)
	response_destroy(&resp)
	delete(f.out)

	// Binary bytes pass through unchanged.
	bin := []u8{0x00, 0xff, 0x80}
	req2 := new_request(.PATCH, "http://127.0.0.1:9/b", nil, bin)
	req2.allow_plain = true
	f2 := Fake{pieces = [][]u8{bytes_of(OK_EMPTY)}, then = .Eof}
	resp2, fail2 := run_fake(&f2, req2)
	testing.expect_value(t, fail2.err, Error.None)
	testing.expect_value(t, string(f2.out[:]), "PATCH /b HTTP/1.1\r\nHost: 127.0.0.1:9\r\nContent-Length: 3\r\nConnection: close\r\n\r\n\x00\xff\x80")
	response_destroy(&resp2)
	delete(f2.out)

	// An empty PATCH still announces its zero length.
	req3 := new_request(.PATCH, "http://[::1]:8080/p")
	req3.allow_plain = true
	f3 := Fake{pieces = [][]u8{bytes_of(OK_EMPTY)}, then = .Eof}
	resp3, fail3 := run_fake(&f3, req3)
	testing.expect_value(t, fail3.err, Error.None)
	testing.expect_value(t, string(f3.out[:]), "PATCH /p HTTP/1.1\r\nHost: [::1]:8080\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	response_destroy(&resp3)
	delete(f3.out)
}

@(test)
test_new_request_defaults :: proc(t: ^testing.T) {
	req := new_request(.GET, "https://example.test/x")
	testing.expect(t, req.auto_host && req.limits == default_limits() && !req.allow_plain && req.decide == nil)
	testing.expect_value(t, req.method, Method.GET)
}

@(test)
test_auto_host_and_validation_dial_nothing :: proc(t: ^testing.T) {
	bad := []struct {
		name: string,
		req:  Request,
	}{
		{"matching caller Host with auto_host", Request{method = .GET, uri = "http://127.0.0.1:9/", headers = []Field{{"Host", "127.0.0.1:9"}}, allow_plain = true, auto_host = true, limits = default_limits()}},
		{"unknown method", Request{method = Method(99), uri = "http://127.0.0.1:9/", headers = plain_headers[:], allow_plain = true, limits = default_limits()}},
		{"direct request without Host", Request{method = .GET, uri = "http://127.0.0.1:9/", allow_plain = true, limits = default_limits()}},
		{"direct request with other Host", Request{method = .GET, uri = "http://127.0.0.1:9/", headers = []Field{{"Host", "x:9"}}, allow_plain = true, limits = default_limits()}},
		{"injection", Request{method = .GET, uri = "http://127.0.0.1:9/", headers = []Field{{"X", "a\r\nb: c"}}, allow_plain = true, auto_host = true, limits = default_limits()}},
		{"framing header", Request{method = .PATCH, uri = "http://127.0.0.1:9/", headers = []Field{{"Transfer-Encoding", "chunked"}}, allow_plain = true, auto_host = true, limits = default_limits()}},
		{"mismatched length", Request{method = .PATCH, uri = "http://127.0.0.1:9/", headers = []Field{{"Content-Length", "5"}}, source = []u8{1}, allow_plain = true, auto_host = true, limits = default_limits()}},
		{"plaintext not allowed", Request{method = .GET, uri = "http://127.0.0.1:9/", auto_host = true, limits = default_limits()}},
		{"HEAD upload", Request{method = .HEAD, uri = "http://127.0.0.1:9/", source = []u8{1}, allow_plain = true, auto_host = true, limits = default_limits()}},
	}
	for c in bad {
		f := Fake{pieces = [][]u8{bytes_of(OK_EMPTY)}, then = .Eof}
		resp, fail := run_fake(&f, c.req)
		testing.expect(t, fail.err != .None && fail.phase == .Validate, c.name)
		testing.expect_value(t, f.dials, 0)
		response_destroy(&resp)
		delete(f.out)
	}
}

@(test)
test_auto_host_field_counts :: proc(t: ^testing.T) {
	probe :: proc(t: ^testing.T, m: Method, fields: []Field, auto: bool, want: Error, loc := #caller_location) {
		tg2, _ := parse_uri("http://127.0.0.1:1/", true)
		head, e := build_request_head(m, &tg2, fields, 0, context.allocator, auto)
		testing.expect_value(t, e, want, loc)
		delete(head)
	}
	// GET generates Host and Connection: 126 fit, 127 do not.
	probe(t, .GET, count_fields(126), true, .None)
	probe(t, .GET, count_fields(127), true, .Limit)
	// PATCH without Content-Length also generates it: 125 fit, 126 do not.
	probe(t, .PATCH, count_fields(125), true, .None)
	probe(t, .PATCH, count_fields(126), true, .Limit)
	// A caller Content-Length: 0 is one of the supplied fields.
	with_cl :: proc(n: int) -> []Field {
		out := make([]Field, n, context.temp_allocator)
		out[0] = Field{"Content-Length", "0"}
		for i in 1 ..< n { out[i] = Field{"X-N", "1"} }
		return out
	}
	probe(t, .PATCH, with_cl(126), true, .None)
	probe(t, .PATCH, with_cl(127), true, .Limit)
	// 128 supplied fields containing a forbidden Host: validation wins over the count.
	full := count_fields(128)
	full[127] = Field{"Host", "127.0.0.1:1"}
	probe(t, .GET, full, true, .Invalid_Input)
	// An unknown method is rejected before serialization.
	probe(t, Method(99), nil, true, .Invalid_Input)
}

// -------------------------------------------------------------- stream ----

@(test)
test_stream_delivers_fixed_every_partition :: proc(t: ^testing.T) {
	msg := "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world"
	data := bytes_of(msg)
	for k in 1 ..= len(data) {
		pieces := split_every(data, k)
		f := Fake{pieces = pieces, then = .Eof}
		c: Collect
		resp, fail := run_fake(&f, stream_req(&c))
		testing.expect_value(t, fail.err, Error.None)
		testing.expect_value(t, string(c.buf[:]), "hello world")
		testing.expect(t, resp.body == nil)
		testing.expect_value(t, resp.count, u64(11))
		testing.expect_value(t, resp.head.status, 200)
		testing.expect_value(t, f.closes, 1)
		if k == 1 { testing.expect_value(t, c.calls, 11) }
		for s in c.sizes { testing.expect(t, s >= 1) }
		response_destroy(&resp)
		collect_destroy(&c)
		delete(f.out)
		delete(pieces)
	}
}

@(test)
test_stream_delivers_chunked_every_partition :: proc(t: ^testing.T) {
	data := bytes_of(CHUNKED)
	for k in 1 ..= len(data) {
		pieces := split_every(data, k)
		f := Fake{pieces = pieces, then = .Eof}
		c: Collect
		resp, fail := run_fake(&f, stream_req(&c))
		testing.expect_value(t, fail.err, Error.None)
		testing.expect_value(t, string(c.buf[:]), "Wikipedia in c")
		testing.expect_value(t, resp.count, u64(14))
		testing.expect(t, resp.body == nil)
		response_destroy(&resp)
		collect_destroy(&c)
		delete(f.out)
		delete(pieces)
	}
}

@(test)
test_stream_stop_first_middle_final :: proc(t: ^testing.T) {
	for stop_at in 1 ..= 3 {
		pieces := [][]u8{bytes_of(STREAM_HEAD6), bytes_of("ab"), bytes_of("cd"), bytes_of("ef")}
		f := Fake{pieces = pieces, then = .Error}
		c: Collect
		req := stream_req(&c)
		c.stop_at = stop_at
		resp, fail := run_fake(&f, req)
		testing.expect_value(t, fail.err, Error.Cancelled)
		testing.expect_value(t, fail.phase, Phase.Body)
		testing.expect_value(t, fail.status, 200)
		testing.expect_value(t, fail.committed, u64(2 * stop_at))
		expected := "abcdef"
		testing.expect_value(t, string(c.buf[:]), expected[:2 * stop_at])
		testing.expect_value(t, c.calls, stop_at)
		testing.expect_value(t, f.idx, 1 + stop_at) // no read after Stop
		testing.expect_value(t, f.closes, 1)
		testing.expect_value(t, f.dials, 1)
		testing.expect(t, resp.head.raw == nil && resp.body == nil && resp.count == 0)
		collect_destroy(&c)
		delete(f.out)
	}
	// Head and payload coalesced in one read: the whole slice is delivered, then Stop.
	whole := "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabcdef"
	f := Fake{pieces = [][]u8{bytes_of(whole)}, then = .Eof}
	c: Collect
	req := stream_req(&c)
	c.stop_at = 1
	_, fail := run_fake(&f, req)
	testing.expect_value(t, fail.err, Error.Cancelled)
	testing.expect_value(t, fail.committed, u64(6))
	testing.expect_value(t, string(c.buf[:]), "abcdef")
	testing.expect_value(t, c.calls, 1)
	collect_destroy(&c)
	delete(f.out)
}

@(test)
test_stream_stop_chunked_prefix :: proc(t: ^testing.T) {
	for stop_at in 1 ..= 2 {
		f := Fake{pieces = [][]u8{bytes_of(CHUNKED)}, then = .Eof}
		c: Collect
		req := stream_req(&c)
		c.stop_at = stop_at
		_, fail := run_fake(&f, req)
		testing.expect_value(t, fail.err, Error.Cancelled)
		want_n := stop_at == 1 ? 4 : 14
		testing.expect_value(t, fail.committed, u64(want_n))
		expected := "Wikipedia in c"
		testing.expect_value(t, string(c.buf[:]), expected[:want_n])
		testing.expect_value(t, f.closes, 1)
		collect_destroy(&c)
		delete(f.out)
	}
}

@(test)
test_stream_limits_by_status_class :: proc(t: ^testing.T) {
	// Fixed bodies above the ceiling fail in the head, before any callback.
	m5 := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde"
	for lim in ([]u64{0, 4}) {
		f := Fake{pieces = [][]u8{bytes_of(m5)}, then = .Eof}
		c: Collect
		req := stream_req(&c)
		c.limit = lim
		_, fail := run_fake(&f, req)
		testing.expect_value(t, fail.err, Error.Limit)
		testing.expect_value(t, fail.phase, Phase.Head)
		testing.expect_value(t, c.calls, 0)
		testing.expect_value(t, fail.committed, u64(0))
		collect_destroy(&c)
		delete(f.out)
	}
	// Exact fits pass: zero for an empty body, five for five bytes.
	f := Fake{pieces = [][]u8{bytes_of(m5)}, then = .Eof}
	c: Collect
	req := stream_req(&c)
	c.limit = 5
	resp, fail := run_fake(&f, req)
	testing.expect_value(t, fail.err, Error.None)
	testing.expect_value(t, string(c.buf[:]), "abcde")
	response_destroy(&resp)
	collect_destroy(&c)
	delete(f.out)

	f0 := Fake{pieces = [][]u8{bytes_of(OK_EMPTY)}, then = .Eof}
	c0: Collect
	req0 := stream_req(&c0)
	c0.limit = 0
	resp0, fail0 := run_fake(&f0, req0)
	testing.expect_value(t, fail0.err, Error.None)
	testing.expect_value(t, c0.calls, 0)
	response_destroy(&resp0)
	collect_destroy(&c0)
	delete(f0.out)

	// The error cap applies to non-2xx statuses; a stream never exceeds it.
	m500 := "HTTP/1.1 500 E\r\nContent-Length: 3\r\n\r\nabc"
	f5 := Fake{pieces = [][]u8{bytes_of(m500)}, then = .Eof}
	c5: Collect
	req5 := stream_req(&c5)
	req5.limits.max_error = 2
	_, fail5 := run_fake(&f5, req5)
	testing.expect_value(t, fail5.err, Error.Limit)
	testing.expect_value(t, fail5.status, 500)
	testing.expect_value(t, c5.calls, 0)
	collect_destroy(&c5)
	delete(f5.out)

	// A later chunk beyond the ceiling is refused whole; earlier slices stay delivered.
	ch := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
	fc := Fake{pieces = [][]u8{bytes_of(ch)}, then = .Eof}
	cc: Collect
	reqc := stream_req(&cc)
	reqc.limits.max_response = 4
	_, failc := run_fake(&fc, reqc)
	testing.expect_value(t, failc.err, Error.Limit)
	testing.expect_value(t, failc.committed, u64(3))
	testing.expect_value(t, string(cc.buf[:]), "abc")
	testing.expect_value(t, cc.calls, 1)
	collect_destroy(&cc)
	delete(fc.out)
}

@(test)
test_stream_rejected_and_invalid_decisions :: proc(t: ^testing.T) {
	// A nil stream proc is invalid even on a bodyless response.
	f := Fake{pieces = [][]u8{bytes_of("HTTP/1.1 204 No Content\r\n\r\n")}, then = .Eof}
	c: Collect
	req := stream_req(&c)
	c.cb = nil
	_, fail := run_fake(&f, req)
	testing.expect_value(t, fail.err, Error.Invalid_Input)
	testing.expect_value(t, fail.phase, Phase.Head)
	testing.expect_value(t, f.closes, 1)
	collect_destroy(&c)
	delete(f.out)

	// Unknown sink action.
	f2 := Fake{pieces = [][]u8{bytes_of(OK_EMPTY)}, then = .Eof}
	c2: Collect
	req2 := stream_req(&c2)
	c2.action = Sink_Action(9)
	_, fail2 := run_fake(&f2, req2)
	testing.expect_value(t, fail2.err, Error.Invalid_Input)
	collect_destroy(&c2)
	delete(f2.out)

	// Reject is an ordinary head rejection.
	f3 := Fake{pieces = [][]u8{bytes_of(OK_EMPTY)}, then = .Eof}
	c3: Collect
	req3 := stream_req(&c3)
	c3.reject = true
	_, fail3 := run_fake(&f3, req3)
	testing.expect_value(t, fail3.err, Error.Head_Rejected)
	collect_destroy(&c3)
	delete(f3.out)

	// An out-of-range callback result fails closed with the slice counted.
	f4 := Fake{pieces = [][]u8{bytes_of("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab")}, then = .Eof}
	c4: Collect
	req4 := stream_req(&c4)
	c4.bad_action = true
	_, fail4 := run_fake(&f4, req4)
	testing.expect_value(t, fail4.err, Error.Invalid_Input)
	testing.expect_value(t, fail4.committed, u64(2))
	testing.expect_value(t, c4.calls, 1)
	collect_destroy(&c4)
	delete(f4.out)
}

@(test)
test_stream_bodyless_responses_make_no_calls :: proc(t: ^testing.T) {
	msgs := []string{
		"HTTP/1.1 204 No Content\r\n\r\n",
		"HTTP/1.1 304 Not Modified\r\nContent-Length: 77\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: 1\r\n\r\n",
	}
	for m, i in msgs {
		f := Fake{pieces = [][]u8{bytes_of(m)}, then = .Eof}
		c: Collect
		resp, fail := run_fake(&f, stream_req(&c))
		testing.expect_value(t, fail.err, Error.None)
		testing.expect_value(t, c.calls, 0)
		testing.expect_value(t, resp.count, u64(0))
		testing.expect(t, resp.body == nil, m)
		_ = i
		response_destroy(&resp)
		collect_destroy(&c)
		delete(f.out)
	}
	// HEAD never delivers, whatever Content-Length says.
	f := Fake{pieces = [][]u8{bytes_of("HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n")}, then = .Timeout}
	c: Collect
	resp, fail := run_fake(&f, stream_req(&c, .HEAD))
	testing.expect_value(t, fail.err, Error.None)
	testing.expect_value(t, c.calls, 0)
	response_destroy(&resp)
	collect_destroy(&c)
	delete(f.out)
}

@(test)
test_stream_truncation_after_progress_keeps_prefix :: proc(t: ^testing.T) {
	cases := []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n0\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n0\r\nbad trailer\r\n\r\n",
	}
	for m in cases {
		f := Fake{pieces = [][]u8{bytes_of(m)}, then = .Eof}
		c: Collect
		resp, fail := run_fake(&f, stream_req(&c))
		testing.expect(t, fail.err != .None && fail.err != .Cancelled, m)
		testing.expect_value(t, fail.committed, u64(3))
		testing.expect_value(t, string(c.buf[:]), "hel")
		testing.expect(t, resp.head.raw == nil && resp.count == 0)
		testing.expect_value(t, f.closes, 1)
		collect_destroy(&c)
		delete(f.out)
	}
}

@(test)
test_expected_length_and_cap_priority :: proc(t: ^testing.T) {
	two := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n"
	big := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n"
	for sink in ([]Sink_Action{.Stream, .Memory, .File}) {
		run :: proc(t: ^testing.T, sink: Sink_Action, msg: string, limit: u64, expected: Maybe(u64)) -> (c: Collect, fail: Failure, resp: Response, f: Fake) {
			pieces := make([][]u8, 1, context.temp_allocator)
			pieces[0] = bytes_of(msg)
			f = Fake{pieces = pieces, then = .Eof}
			req := stream_req(&c)
			if sink == .File {
				path: cstring = ".raven/http/expected.bin"
				fd := open_scratch(path)
				assert(fd >= 0)
				posix.unlink(path)
				sentinel := "0123456789"
				testing.expect_value(t, int(posix.pwrite(fd, raw_data(sentinel), uint(len(sentinel)), 0)), len(sentinel))
				c.region = File_Region{fd=i32(fd), offset=3, length=100}
			}
			defer if sink == .File {posix.close(posix.FD(c.region.fd))}
			c.action = sink
			c.limit = limit
			c.expected = expected
			resp, fail = run_fake(&f, req)
			if sink == .File && limit <= 3 {
				data: [10]u8
				testing.expect_value(t, int(posix.pread(posix.FD(c.region.fd), raw_data(data[:]), len(data), 0)), len(data))
				testing.expect_value(t, string(data[:]), "012A456789")
			}
			return
		}
		// Chunked overrun past `expected` within the cap: refused before the chunk.
		c1, fail1, resp1, f1 := run(t, sink, two, 100, u64(4))
		testing.expect_value(t, fail1.err, Error.Length_Mismatch)
		testing.expect_value(t, fail1.committed, u64(3))
		response_destroy(&resp1); collect_destroy(&c1); delete(f1.out)
		// `expected` above the ceiling is refused in the head, chunked or not.
		c2, fail2, resp2, f2 := run(t, sink, two, 50, u64(51))
		testing.expect_value(t, fail2.err, Error.Limit)
		testing.expect_value(t, fail2.phase, Phase.Head)
		testing.expect_value(t, fail2.committed, u64(0))
		response_destroy(&resp2); collect_destroy(&c2); delete(f2.out)
		// Past both: the policy cap wins.
		c3, fail3, resp3, f3 := run(t, sink, big, 4, u64(3))
		testing.expect_value(t, fail3.err, Error.Limit)
		testing.expect_value(t, fail3.committed, u64(0))
		response_destroy(&resp3); collect_destroy(&c3); delete(f3.out)
		// Both limits are evaluated after a committed prefix.
		prefix := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n2\r\nBC\r\n0\r\n\r\n"
		for limit in ([]u64{2, 3}) {
			c, fail, resp, f := run(t, sink, prefix, limit, u64(2))
			want := limit == 2 ? Error.Limit : Error.Length_Mismatch
			testing.expect_value(t, fail, Failure{err = want, phase = .Body, status = 200, committed = 1})
			testing.expect(t, resp.body == nil && resp.count == 0)
			if sink == .Stream {
				testing.expect_value(t, string(c.buf[:]), "A")
			}
			response_destroy(&resp); collect_destroy(&c); delete(f.out)
		}
		// Exact expectation succeeds; a short body fails at completion.
		c4, fail4, resp4, f4 := run(t, sink, two, 100, u64(6))
		testing.expect_value(t, fail4.err, Error.None)
		testing.expect_value(t, resp4.count, u64(6))
		response_destroy(&resp4); collect_destroy(&c4); delete(f4.out)
		c5, fail5, resp5, f5 := run(t, sink, two, 100, u64(7))
		testing.expect_value(t, fail5.err, Error.Length_Mismatch)
		testing.expect_value(t, fail5.committed, u64(6))
		response_destroy(&resp5); collect_destroy(&c5); delete(f5.out)
	}
}

@(test)
test_stream_deadlines :: proc(t: ^testing.T) {
	two_reads :: proc() -> [][]u8 {
		out := make([][]u8, 3, context.temp_allocator)
		out[0] = bytes_of("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
		out[1] = bytes_of("ab")
		out[2] = bytes_of("cd")
		return out
	}

	// The final head arrives after the request budget: decide never runs.
	f := Fake{pieces = [][]u8{bytes_of("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab")}, then = .Eof, read_adv = 100}
	c: Collect
	c.fake = &f
	req := stream_req(&c)
	req.limits.request = 50
	_, fail := run_fake(&f, req)
	testing.expect_value(t, fail.err, Error.Timeout)
	testing.expect_value(t, fail.phase, Phase.Head)
	testing.expect_value(t, c.decides, 0)
	testing.expect_value(t, c.calls, 0)
	collect_destroy(&c)
	delete(f.out)

	// A slow Continue counts its slice and then times out.
	f2 := Fake{pieces = two_reads(), then = .Eof}
	c2: Collect
	c2.fake = &f2
	req2 := stream_req(&c2)
	c2.advance = 1000
	req2.limits.idle = 100
	_, fail2 := run_fake(&f2, req2)
	testing.expect_value(t, fail2.err, Error.Timeout)
	testing.expect_value(t, fail2.phase, Phase.Body)
	testing.expect_value(t, fail2.committed, u64(2))
	testing.expect_value(t, c2.calls, 1)
	collect_destroy(&c2)
	delete(f2.out)

	// Stop wins over a simultaneous expiry.
	f3 := Fake{pieces = two_reads(), then = .Eof}
	c3: Collect
	c3.fake = &f3
	req3 := stream_req(&c3)
	c3.advance = 1000
	c3.stop_at = 1
	req3.limits.idle = 100
	_, fail3 := run_fake(&f3, req3)
	testing.expect_value(t, fail3.err, Error.Cancelled)
	testing.expect_value(t, fail3.committed, u64(2))
	collect_destroy(&c3)
	delete(f3.out)

	// decide overrunning the idle budget fails in the head with no callback,
	// even when the body arrived with the head.
	f4 := Fake{pieces = [][]u8{bytes_of("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab")}, then = .Eof}
	c4: Collect
	c4.fake = &f4
	req4 := stream_req(&c4)
	c4.decide_advance = 1000
	req4.limits.idle = 100
	_, fail4 := run_fake(&f4, req4)
	testing.expect_value(t, fail4.err, Error.Timeout)
	testing.expect_value(t, fail4.phase, Phase.Head)
	testing.expect_value(t, c4.calls, 0)
	collect_destroy(&c4)
	delete(f4.out)

	// An explicit rejection wins over the same expiry.
	f5 := Fake{pieces = [][]u8{bytes_of(OK_EMPTY)}, then = .Eof}
	c5: Collect
	c5.fake = &f5
	req5 := stream_req(&c5)
	c5.decide_advance = 1000
	c5.reject = true
	req5.limits.idle = 100
	_, fail5 := run_fake(&f5, req5)
	testing.expect_value(t, fail5.err, Error.Head_Rejected)
	collect_destroy(&c5)
	delete(f5.out)
}

@(test)
test_stream_huge_declared_length_stops_without_reservation :: proc(t: ^testing.T) {
	// 2^63 > max(int): a stream never reserves by declared length.
	msg := "HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775808\r\n\r\nabc"
	f := Fake{pieces = [][]u8{bytes_of(msg)}, then = .Eof}
	c: Collect
	req := stream_req(&c)
	req.limits.max_response = max(u64)
	c.stop_at = 1
	_, fail := run_fake(&f, req)
	testing.expect_value(t, fail.err, Error.Cancelled)
	testing.expect_value(t, fail.committed, u64(3))
	collect_destroy(&c)
	delete(f.out)
}

Count :: struct {
	n:     u64,
	calls: int,
}

count_proc :: proc(user: rawptr, data: []u8) -> Stream_Action {
	c := (^Count)(user)
	c.n += u64(len(data))
	c.calls += 1
	return .Continue
}

count_decide :: proc(user: rawptr, h: ^Head) -> Decision {
	return Decision{action = .Stream, stream = count_proc, limit = max(u64)}
}

@(test)
test_stream_storage_is_independent_of_body_length :: proc(t: ^testing.T) {
	total :: 300_000
	msg := make([dynamic]u8)
	defer delete(msg)
	append(&msg, ..bytes_of("HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n"))
	for _ in 0 ..< total { append(&msg, 'a') }

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	a := mem.tracking_allocator(&track)

	f := Fake{pieces = [][]u8{msg[:]}, then = .Eof}
	cnt: Count
	req := plain_req()
	req.decide = count_decide
	req.user = &cnt
	req.limits.max_response = max(u64)
	resp, fail := perform_with(req, Dialer{user = &f, dial = fake_dial}, a)
	testing.expect_value(t, fail.err, Error.None)
	testing.expect_value(t, cnt.n, u64(total))
	testing.expect(t, cnt.calls >= total / SCRATCH_BYTES)
	testing.expect(t, resp.body == nil)
	response_destroy(&resp)
	testing.expect(t, track.peak_memory_allocated < 2 * SCRATCH_BYTES, "stream peak storage grew with the body")
	// The fake transport also used the tracked allocator for wire capture.
	delete(f.out)
	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect_value(t, len(track.bad_free_array), 0)
}

// Fail each allocation in turn: no partial response, one close per dial.
Fault :: struct {
	base:  mem.Allocator,
	at:    int,
	calls: int,
	dials: int,
	closes: int,
	sent:  bool,
}

fault_alloc :: proc(
	data: rawptr, mode: mem.Allocator_Mode, size, alignment: int,
	old: rawptr, old_size: int, loc := #caller_location,
) -> ([]byte, mem.Allocator_Error) {
	f := (^Fault)(data)
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		f.calls += 1
		if f.calls == f.at { return nil, .Out_Of_Memory }
	}
	return f.base.procedure(f.base.data, mode, size, alignment, old, old_size, loc)
}

@(test)
test_stream_allocation_failure_rollback :: proc(t: ^testing.T) {
	dial :: proc(user: rawptr, tg: ^Target, l: Limits) -> (Conn, Error, Phase) {
		(^Fault)(user).dials += 1
		return Conn{
			user = user,
			write = proc(user: rawptr, buf: []u8) -> (int, Io_Status) { return len(buf), .Ok },
			read = proc(user: rawptr, buf: []u8) -> (int, Io_Status) {
				f := (^Fault)(user)
				if f.sent { return 0, .Eof }
				f.sent = true
				return copy(buf, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none"), .Ok
			},
			close = proc(user: rawptr) { (^Fault)(user).closes += 1 },
		}, .None, .Dial
	}
	for i in 1 ..= 64 {
		f := Fault{base = context.allocator, at = i}
		a := mem.Allocator{procedure = fault_alloc, data = &f}
		cnt: Count
		req := new_request(.GET, "http://127.0.0.1:9/", nil, nil)
		req.allow_plain = true
		req.decide = count_decide
		req.user = &cnt
		resp, fail := perform_with(req, Dialer{user = &f, dial = dial}, a)
		testing.expect(t, f.dials <= 1 && f.closes == f.dials)
		if fail.err == .None {
			testing.expect(t, f.calls < i && cnt.n == 3 && resp.body == nil)
			response_destroy(&resp)
			return
		}
		testing.expect_value(t, fail.err, Error.Allocation)
		testing.expect(t, resp.head.raw == nil && resp.body == nil)
	}
	testing.expect(t, false, "allocation sweep never reached success")
}

@(test)
test_memory_sink_unchanged_by_stream_support :: proc(t: ^testing.T) {
	// The buffered path still hands the exact body to the caller.
	f := Fake{pieces = [][]u8{bytes_of(CHUNKED)}, then = .Eof}
	req := new_request(.GET, "http://127.0.0.1:9/w")
	req.allow_plain = true
	resp, fail := run_fake(&f, req)
	testing.expect_value(t, fail.err, Error.None)
	testing.expect_value(t, string(resp.body), "Wikipedia in c")
	testing.expect(t, strings.has_prefix(string(f.out[:]), "GET /w HTTP/1.1\r\nHost: 127.0.0.1:9\r\n"))
	response_destroy(&resp)
	delete(f.out)
}

@(test)
test_stream_idle_before_first_delivery :: proc(t: ^testing.T) {
	cases := []struct {head, tail: string, phase: Phase}{
		{"HTTP/1.1 204 No Content\r\n\r\n", "", .Head},
		{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "", .Head},
		{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n", "a", .Body},
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n", "X-Test: 1\r\n\r\n", .Body},
	}
	for sample in cases {
		f := Fake{pieces=[][]u8{bytes_of(sample.head), bytes_of(sample.tail)}, then=.Eof, read_adv=10}
		defer delete(f.out)
		c := Collect{fake=&f, decide_advance=sample.phase == .Head ? 10 : 0}
		defer collect_destroy(&c)
		req := stream_req(&c)
		req.limits.idle = 10
		resp, failure := run_fake(&f, req)
		defer response_destroy(&resp)
		testing.expect_value(t, failure.err, Error.Timeout)
		testing.expect_value(t, failure.phase, sample.phase)
		testing.expect(t, c.decides == 1 && c.calls == 0 && failure.committed == 0 && f.closes == 1)
	}
}

// A satisfied payload length does not complete an unfinished trailer section.
@(test)
test_expected_payload_still_requires_complete_trailers :: proc(t: ^testing.T) {
	wire := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n0\r\nX-T: unfinished"
	for st in ([]Io_Status{.Eof, .Error, .Timeout}) {
		f := Fake{pieces = [][]u8{bytes_of(wire)}, then = st}
		c: Collect
		req := stream_req(&c)
		c.expected = u64(3)
		resp, fail := run_fake(&f, req)
		want := Error.Truncated
		if st == .Error { want = .Socket_Io }
		if st == .Timeout { want = .Timeout }
		testing.expect_value(t, fail, Failure{err = want, phase = .Body, status = 200, committed = 3})
		testing.expect_value(t, string(c.buf[:]), "hel")
		testing.expect(t, resp.body == nil && resp.count == 0)
		testing.expect_value(t, f.closes, 1)
		response_destroy(&resp)
		collect_destroy(&c)
		delete(f.out)
	}
}

@(test)
test_incomplete_trailer_terminal_io_is_arbitrated_at_return :: proc(t: ^testing.T) {
	Script :: struct {
		f: Fake,
		g: Guard,
		finish: i64,
		claim: bool,
		status: Io_Status,
		reads: int,
	}
	for c in ([]struct { status: Io_Status, finish: i64, claim: bool, err: Error }{
		{.Ok, 9, false, .None},
		{.Eof, 9, false, .Truncated},
		{.Error, 9, false, .Socket_Io},
		{.Timeout, 9, false, .Timeout},
		{.Eof, 10, false, .Timeout},
		{.Error, 10, false, .Timeout},
		{.Eof, 9, true, .Timeout},
		{.Error, 9, true, .Timeout},
	}) {
		wire := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\nX: ok\r\n\r"
		s := Script{f = {pieces = {bytes_of(wire)}}, finish = c.finish, claim = c.claim, status = c.status}
		defer delete(s.f.out)
		sink: Collect
		defer collect_destroy(&sink)
		sink.expected = u64(1)
		req := stream_req(&sink)
		req.limits.idle = 10
		resp, fail := perform_with(req, {user = &s, dial = proc(user: rawptr, _: ^Target, _: Limits) -> (Conn, Error, Phase) {
			return {
				user = user,
				now = proc(u: rawptr) -> i64 { return (^Script)(u).f.clock },
				set_deadline = proc(u: rawptr, d: i64) { guard_set_deadline(&(^Script)(u).g, d) },
				fired = proc(u: rawptr) -> bool { return guard_fired(&(^Script)(u).g) },
				write = proc(u: rawptr, b: []u8) -> (int, Io_Status) { return fake_write(&(^Script)(u).f, b) },
				close = proc(u: rawptr) { fake_close(&(^Script)(u).f) },
				read = proc(u: rawptr, b: []u8) -> (int, Io_Status) {
					s := (^Script)(u)
					s.reads += 1
					if s.reads == 1 { return fake_read(&s.f, b) }
					s.f.clock = s.finish
					if s.claim { guard_cas(&s.g, guard_snapshot(&s.g), -1) }
					if s.reads == 2 && s.status == .Ok { return copy(b, "\n"), .Ok }
					return 0, s.status
				},
			}, .None, .Dial
		}})
		defer response_destroy(&resp)
		testing.expect_value(t, s.reads, 2)
		testing.expect_value(t, s.f.closes, 1)
		testing.expect_value(t, sink.calls, 1)
		testing.expect_value(t, string(sink.buf[:]), "A")
		if c.err == .None {
			testing.expect_value(t, fail.err, Error.None)
			testing.expect_value(t, resp.count, u64(1))
		} else {
			testing.expect_value(t, fail, Failure{err = c.err, phase = .Body, status = 200, committed = 1})
			testing.expect(t, resp.body == nil && resp.head.status == 0 && resp.count == 0)
		}
	}
}

// A claimed guard remains authoritative even before shutdown is published.
@(test)
test_buffered_completion_observes_unpublished_guard_claim :: proc(t: ^testing.T) {
	Script :: struct { f: Fake, g: Guard, sink: ^Collect, renewal: bool, checks: int, claim_at_completion: bool, reads: int }
	for chunked in ([]bool{false, true}) {
		for completion in ([]bool{false, true}) {
			wire := "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"
			if chunked { wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\n\r\n" }
			sink: Collect
			defer collect_destroy(&sink)
			s := Script{f = {pieces = {bytes_of(wire)}}, sink = &sink, claim_at_completion = completion}
			defer delete(s.f.out)
			req := stream_req(&sink)
			resp, fail := perform_with(req, {user = &s, dial = proc(u: rawptr, _: ^Target, _: Limits) -> (Conn, Error, Phase) {
				return {user = u,
					now = proc(u: rawptr) -> i64 { return (^Script)(u).f.clock },
					set_deadline = proc(u: rawptr, d: i64) {
						s := (^Script)(u)
						if s.sink.calls > 0 {
							s.renewal = true
							if !s.claim_at_completion { guard_cas(&s.g, guard_snapshot(&s.g), -1) }
						}
						guard_set_deadline(&s.g, d)
					},
					fired = proc(u: rawptr) -> bool {
						s := (^Script)(u)
						if s.renewal && s.claim_at_completion {
							s.checks += 1
							if s.checks == 2 { guard_cas(&s.g, guard_snapshot(&s.g), -1) }
						}
						return guard_fired(&s.g)
					},
					write = proc(u: rawptr, b: []u8) -> (int, Io_Status) { return fake_write(&(^Script)(u).f, b) },
					read = proc(u: rawptr, b: []u8) -> (int, Io_Status) { s := (^Script)(u); s.reads += 1; if s.reads > 1 { panic("unexpected read") }; return fake_read(&s.f, b) },
					close = proc(u: rawptr) { fake_close(&(^Script)(u).f) },
				}, .None, .Dial
			}})
			defer response_destroy(&resp)
			testing.expect_value(t, fail, Failure{err = .Timeout, phase = .Body, status = 200, committed = 1})
			testing.expect(t, resp.body == nil && resp.count == 0 && resp.head.status == 0)
			testing.expect(t, s.renewal && s.reads == 1 && s.f.closes == 1 && sink.calls == 1)
			testing.expect_value(t, string(sink.buf[:]), "A")
		}
	}
}
