package http

import "core:mem"
import "core:sys/posix"
import "core:time"

Io_Status :: enum {
	Ok,
	Eof,
	Timeout,
	Error,
}

// Byte stream for one exchange. The stream does not interpret HTTP.
Conn :: struct {
	user:         rawptr,
	read:         proc(user: rawptr, buf: []u8) -> (int, Io_Status),
	write:        proc(user: rawptr, buf: []u8) -> (int, Io_Status),
	set_timeout:  proc(user: rawptr, d: time.Duration) -> bool, // bound for the next operation
	set_deadline: proc(user: rawptr, deadline: i64), // absolute deadline for the active deadline guard
	fired:        proc(user: rawptr) -> bool, // true once the deadline guard interrupted the socket
	close:        proc(user: rawptr),
	now:          proc(user: rawptr) -> i64, // monotonic ns; nil uses the OS tick
	start:        Maybe(i64), // monotonic ns at the start of the call, set by the dialer
}

conn_now :: proc(c: ^Conn) -> i64 {
	if c.now != nil { return c.now(c.user) }
	return time.tick_now()._nsec
}

// Applies the remaining budget to the next blocking operation. Any positive
// remainder below a microsecond is raised to a microsecond by the stream
// because a zero timeval would disable the timeout.
@(private = "file")
wait_budget :: proc(c: ^Conn, deadline: i64) -> Error {
	if expired(c, deadline) { return .Timeout }
	if c.set_deadline != nil { c.set_deadline(c.user, deadline) }
	if expired(c, deadline) { return .Timeout }
	rem := deadline - conn_now(c)
	if rem <= 0 { return .Timeout }
	if c.set_timeout != nil {
		if !c.set_timeout(c.user, time.Duration(max(rem, i64(time.Microsecond)))) {
			if expired(c, deadline) { return .Timeout }
			return .Socket_Io
		}
	}
	if expired(c, deadline) { return .Timeout }
	return .None
}

// A failed or closed stream after the deadline is a timeout, not an I/O error:
// the guard interrupts blocked sockets with shutdown at the deadline.
@(private)
expired :: proc(c: ^Conn, deadline: i64) -> bool {
	now := conn_now(c)
	return expired_at(c, now, deadline)
}

@(private)
expired_at :: proc(c: ^Conn, now, deadline: i64) -> bool {
	claimed := c.fired != nil && c.fired(c.user)
	return now >= deadline || claimed
}

@(private)
write_all :: proc(c: ^Conn, buf: []u8, deadline: i64) -> Error {
	rest := buf
	for len(rest) > 0 {
		if e := wait_budget(c, deadline); e != .None { return e }
		n, st := c.write(c.user, rest)
		switch st {
		case .Ok:
		case .Timeout: return .Timeout
		case .Eof, .Error:
			if expired(c, deadline) { return .Timeout }
			return .Socket_Io
		}
		if n <= 0 || n > len(rest) { return .Socket_Io }
		rest = rest[n:]
	}
	return .None
}

source_len :: proc(s: Source) -> u64 {
	switch v in s {
	case []u8: return u64(len(v))
	case File_Region: return v.length
	}
	return 0
}

// Validates region arithmetic and that the descriptor is a regular file. For
// sources it also checks that the file holds the bytes.
validate_region :: proc(r: File_Region, need_existing: bool) -> Error {
	if r.fd < 0 { return .Invalid_Input }
	limit := u64(max(i64))
	if r.offset > limit || r.length > limit - r.offset { return .Invalid_Input }
	st: posix.stat_t
	if posix.fstat(posix.FD(r.fd), &st) != .OK { return .File_Io }
	if !posix.S_ISREG(st.st_mode) { return .Invalid_Input }
	if need_existing {
		if st.st_size < 0 || u64(st.st_size) < r.offset + r.length { return .File_Io }
	}
	return .None
}

@(private = "file")
pread_full :: proc(r: File_Region, pos: u64, buf: []u8) -> bool {
	got := 0
	for got < len(buf) {
		n := posix.pread(posix.FD(r.fd), raw_data(buf[got:]), uint(len(buf[got:])), posix.off_t(r.offset + pos + u64(got)))
		if n < 0 && posix.errno() == .EINTR { continue }
		if n <= 0 { return false } // error or short file
		got += int(n)
	}
	return true
}

@(private)
Positional_Writer :: struct {
	user: rawptr,
	write: proc(rawptr, posix.FD, []u8, posix.off_t) -> (int, posix.Errno),
}

@(private)
write_at :: proc(_: rawptr, fd: posix.FD, buf: []u8, offset: posix.off_t) -> (int, posix.Errno) {
	n := posix.pwrite(fd, raw_data(buf), uint(len(buf)), offset)
	if n < 0 { return int(n), posix.errno() }
	return int(n), posix.Errno(0)
}

// Writes all of `buf` at pos; returns bytes actually persisted.
@(private = "file")
pwrite_full :: proc(r: File_Region, pos: u64, buf: []u8, writer: Positional_Writer) -> (written: int, ok: bool) {
	write := writer.write
	if write == nil { write = write_at }
	for written < len(buf) {
		offset := posix.off_t(r.offset + pos + u64(written))
		n, err := write(writer.user, posix.FD(r.fd), buf[written:], offset)
		if n < 0 && err == .EINTR { continue }
		if n <= 0 { return written, false }
		written += n
	}
	return written, true
}

@(private = "file")
mk :: proc(e: Error, p: Phase, status: int = 0, committed: u64 = 0) -> Failure {
	return Failure{err = e, phase = p, status = status, committed = committed}
}

// Hands one decoded slice to the stream callback and counts it. The whole
// slice counts as delivered once the callback ran, even when it asks to stop.
// Precedence: an expired budget before the call (nothing delivered) is
// .Timeout; Stop is .Cancelled and wins over expiry; an unknown result is
// .Invalid_Input; expiry after Continue is .Timeout with the slice counted.
// A nil `conn` skips the clock checks (model replay).
@(private)
stream_deliver :: proc(
	conn: ^Conn,
	idle_deadline: i64,
	cb: Stream_Proc,
	user: rawptr,
	payload: []u8,
	count: ^u64,
) -> Error {
	if conn != nil && expired(conn, idle_deadline) { return .Timeout }
	act := cb(user, payload)
	count^ += u64(len(payload))
	switch act {
	case .Stop:
		return .Cancelled
	case .Continue:
	case:
		return .Invalid_Input
	}
	if conn != nil && expired(conn, idle_deadline) { return .Timeout }
	return .None
}

// Runs one request/response over `conn`. `head_bytes` was built and validated
// by build_request_head. One call equals one attempt: no retry, no redirect.
exchange :: proc(
	conn: ^Conn,
	req: ^Request,
	head_bytes: []u8,
	allocator: mem.Allocator,
	writer: Positional_Writer = {},
) -> (
	resp: Response,
	fail: Failure,
) {
	limits, lerr := normalize_limits(req.limits)
	if lerr != .None { return {}, mk(lerr, .Send) }
	start := conn_now(conn)
	if s, has := conn.start.?; has { start = s }
	req_deadline, rok := deadline_add(start, limits.request)
	if !rok { return {}, mk(.Invalid_Input, .Send) }

	scratch, serr := make([]u8, SCRATCH_BYTES, allocator)
	if serr != nil { return {}, mk(.Allocation, .Send) }
	defer delete(scratch, allocator)

	// --- send ---
	if e := write_all(conn, head_bytes, req_deadline); e != .None { return {}, mk(e, .Send) }
	switch s in req.source {
	case []u8:
		if e := write_all(conn, s, req_deadline); e != .None { return {}, mk(e, .Send) }
	case File_Region:
		sent: u64
		for sent < s.length {
			n := min(u64(len(scratch)), s.length - sent)
			chunk := scratch[:n]
			if !pread_full(s, sent, chunk) { return {}, mk(.File_Io, .Send) }
			if e := write_all(conn, chunk, req_deadline); e != .None { return {}, mk(e, .Send) }
			sent += n
		}
	}

	// --- receive ---
	dec: Decoder
	if e := decoder_init(&dec, req.method == .HEAD, limits.max_meta, allocator); e != .None {
		return {}, mk(e, .Head)
	}
	defer decoder_destroy(&dec)

	mem_buf := make([dynamic]u8, 0, 0, allocator)
	success := false
	defer if !success { delete(mem_buf) }

	gated := false
	phase := Phase.Head
	idle_deadline: i64
	decision: Decision
	count: u64 // payload bytes handed to the active sink, including a stopped slice
	expected: Maybe(u64)
	status := 0

	for {
		deadline := gated ? idle_deadline : req_deadline
		if e := wait_budget(conn, deadline); e != .None { return {}, mk(e, phase, status, count) }
		n, st := conn.read(conn.user, scratch)
		switch st {
		case .Ok:
		case .Eof:
			if expired(conn, deadline) { return {}, mk(.Timeout, phase, status, count) }
			if dec.phase != .Complete { return {}, mk(.Truncated, phase, status, count) }
		case .Timeout: return {}, mk(.Timeout, phase, status, count)
		case .Error:
			if expired(conn, deadline) { return {}, mk(.Timeout, phase, status, count) }
			return {}, mk(.Socket_Io, phase, status, count)
		}
		if st == .Ok && (n <= 0 || n > len(scratch)) { return {}, mk(.Socket_Io, phase, status, count) }
		data := scratch[:n] if st == .Ok else scratch[:0]

		pos := 0
		inner: for {
			c, step, payload := decoder_feed(&dec, data[pos:])
			pos += c
			switch step {
			case .Continue, .Need_More:
				break inner
			case .Failed:
				return {}, mk(dec.err, phase, status, count)
			case .Head_Ready:
				status = dec.head.status
				// A head that arrives after the request budget never reaches
				// the caller's decision.
				head_now := conn_now(conn)
				if expired_at(conn, head_now, req_deadline) { return {}, mk(.Timeout, phase, status, 0) }
				dl, dok := deadline_add(head_now, limits.idle)
				if !dok { return {}, mk(.Invalid_Input, phase, status, 0) }
				// The default policy and any caller decision share the same
				// ceiling: the tighter of the two applies.
				default_cap := limits.max_error
				if status >= 200 && status < 300 { default_cap = limits.max_response }
				if conn.set_deadline != nil {conn.set_deadline(conn.user, dl)}
				if expired(conn, dl) { return {}, mk(.Timeout, phase, status, 0) }
				idle_deadline = dl
				if req.decide != nil {
					decision = req.decide(req.user, &dec.head)
				} else {
					decision = Decision{action = .Memory, limit = default_cap}
				}
				cap: u64
				switch decision.action {
				case .Reject:
					return {}, mk(.Head_Rejected, phase, status, 0)
				case .Memory:
					cap = min(decision.limit, default_cap)
				case .Stream:
					if decision.stream == nil { return {}, mk(.Invalid_Input, phase, status, 0) }
					cap = min(decision.limit, default_cap)
				case .File:
					if e := validate_region(decision.region, false); e != .None { return {}, mk(e, phase, status, 0) }
					cap = min(decision.limit, decision.region.length)
				case:
					return {}, mk(.Invalid_Input, phase, status, 0)
				}
				// Callback time consumes the idle budget; it is not refreshed here.
				if expired(conn, idle_deadline) { return {}, mk(.Timeout, phase, status, 0) }
				expected = decision.expected
				if exp, has := expected.?; has {
					if exp > cap { return {}, mk(.Limit, phase, status, 0) }
					known := dec.plan.kind == .Fixed || (dec.plan.kind == .None && !dec.is_head && status != 304)
					length := dec.plan.kind == .Fixed ? dec.plan.length : u64(0)
					if known && length > cap { return {}, mk(.Limit, phase, status, 0) }
					if known && length != exp { return {}, mk(.Length_Mismatch, phase, status, 0) }
				}
				if e := decoder_begin_body(&dec, cap, expected); e != .None { return {}, mk(e, phase, status, 0) }
				if decision.action == .Memory && dec.plan.kind == .Fixed {
					if dec.plan.length > u64(max(int)) { return {}, mk(.Limit, phase, status, 0) }
					if rerr := reserve(&mem_buf, int(dec.plan.length)); rerr != nil {
						return {}, mk(.Allocation, phase, status, 0)
					}
				}
				if expired(conn, idle_deadline) { return {}, mk(.Timeout, phase, status, 0) }
				phase = .Body
				gated = true
			case .Data:
				// A successful read can race the idle guard. Reject late bytes
				// before touching the sink. stream_deliver checks at dispatch.
				if decision.action != .Stream && expired(conn, idle_deadline) {
					return {}, mk(.Timeout, phase, status, count)
				}
				switch decision.action {
				case .Stream:
					// Cancellation, timeout and bad callback results end the
					// exchange here: unread scratch is discarded, nothing more
					// is read and the deferred cleanup closes the connection.
					if e := stream_deliver(conn, idle_deadline, decision.stream, req.user, payload, &count); e != .None {
						return {}, mk(e, phase, status, count)
					}
				case .File:
					w, ok := pwrite_full(decision.region, count, payload, writer)
					count += u64(w)
					if !ok { return {}, mk(.File_Io, phase, status, count) }
					// A blocking file write cannot be interrupted: fail closed
					// if it overran the idle budget instead of resetting it.
					if expired(conn, idle_deadline) { return {}, mk(.Timeout, phase, status, count) }
				case .Memory:
					if _, aerr := append(&mem_buf, ..payload); aerr != nil {
						return {}, mk(.Allocation, phase, status, count)
					}
					count += u64(len(payload))
				case .Reject:
					return {}, mk(.Invalid_Input, phase, status, count)
				case:
					return {}, mk(.Invalid_Input, phase, status, count)
				}
				now := conn_now(conn)
				if expired_at(conn, now, idle_deadline) { return {}, mk(.Timeout, phase, status, count) }
				dl, dok := deadline_add(now, limits.idle) // payload progress only
				if !dok { return {}, mk(.Invalid_Input, phase, status, count) }
				if conn.set_deadline != nil {conn.set_deadline(conn.user, dl)}
				if expired(conn, dl) { return {}, mk(.Timeout, phase, status, count) }
				idle_deadline = dl
			case .Complete:
				// A trailing zero chunk or trailer terminator makes no payload
				// progress and cannot turn an expired exchange into success.
				if expired(conn, idle_deadline) { return {}, mk(.Timeout, phase, status, count) }
				if exp, has := expected.?; has && count != exp {
					return {}, mk(.Length_Mismatch, phase, status, count)
				}
				resp.head = decoder_take_head(&dec)
				resp.count = count
				resp.allocator = allocator
				if decision.action == .Memory && len(mem_buf) > 0 {
					// Exactly sized so response_destroy frees what was allocated.
					body, berr := make([]u8, len(mem_buf), allocator)
					if berr != nil {
						head_destroy(&resp.head, allocator)
						return {}, mk(.Allocation, phase, status, count)
					}
					copy(body, mem_buf[:])
					resp.body = body
				}
				success = true
				delete(mem_buf)
				return resp, Failure{}
			}
		}
		if st == .Eof { return {}, mk(.Truncated, phase, status, count) }
	}
}
