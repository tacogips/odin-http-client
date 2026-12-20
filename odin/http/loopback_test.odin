package http

import "core:mem"

// Offline integration tests over real loopback sockets. Every peer is a
// finite scripted thread bound to an ephemeral 127.0.0.1 or ::1 port and is
// joined before its test returns. No external network is used.

import libc "core:c"
import "core:crypto/cert_store"
import tls "../../.raven/tls"
import "core:encoding/json"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Peer_Mode :: enum {
	Reply, // read the request, send the response, wait for the client to close
	Stall, // accept, then neither read nor write
	Hold_Open, // read the request, send the response bytes, keep the stream open
	Reset, // read the request head, then reset the connection
	Trickle, // send a prompt prefix, then one byte per pacing interval
	Half_Close, // send a cut response, then close only the write side
}

// The peer thread never allocates: the request lands in a fixed buffer so no
// allocator crosses a thread boundary.
Peer :: struct {
	listener:      net.TCP_Socket,
	mode:          Peer_Mode,
	response:      []u8,
	chunk:         int,
	hold:          time.Duration,
	authority:     string, // owned by the test thread
	req_buf:       [65536]u8,
	req_len:       int,
	client_closed: bool, // the client closed its end before the peer gave up
	reset_armed:   bool,
	held:          bool,
	cutoff:        i64,
	prompt:        int,
	required:      int,
	paced:         int,
	due:           i64,
	stage:         string,
	terminal:      string,
	write_polls, send_calls, closure_reads: int,
	write_ready:   bool,
	raw_closes:    int,
	joined_before_close: bool,
	decide:        Decide_Proc,
	user:          rawptr,
	sent:          int,  // response bytes accepted by the socket
}

peer_request :: proc(p: ^Peer) -> []u8 {
	return p.req_buf[:p.req_len]
}

peer_free :: proc(p: ^Peer) {
	delete(p.authority)
	p.authority = ""
}

@(private = "file")
find_head_end :: proc(b: []u8) -> int {
	for i in 0 ..< max(len(b) - 3, 0) {
		if b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n' { return i }
	}
	return -1
}

@(private = "file")
request_content_length :: proc(head: string) -> int {
	i := strings.index(head, "Content-Length: ")
	if i < 0 { return 0 }
	rest := head[i + len("Content-Length: "):]
	if end := strings.index(rest, "\r\n"); end >= 0 { rest = rest[:end] }
	n, ok := strconv.parse_int(rest, 10)
	if !ok { return 0 }
	return n
}

@(private = "file")
peer_retry :: proc(err: posix.Errno) -> bool {
	return err == .EINTR || err == .EAGAIN || err == .EWOULDBLOCK
}

@(private = "file")
peer_wait :: proc(fd: posix.FD, events: posix.Poll_Event, cutoff: i64, established: bool,
	clock: Request_Clock = {},
	poll: proc(rawptr, ^posix.pollfd, libc.int) -> (libc.int, posix.Errno) = peer_poll,
) -> bool {
	for {
		pfd := posix.pollfd{fd = fd, events = events}
		remaining := cutoff - request_tick(clock)
		if remaining <= 0 { return false }
		ms := min(remaining, i64(100 * time.Millisecond)) / i64(time.Millisecond)
		n, err := poll(clock.user, &pfd, libc.int(ms))
		if request_tick(clock) >= cutoff { return false }
		if n == 0 || err == .EINTR { continue }
		if n < 0 || .NVAL in pfd.revents { return false }
		return pfd.revents & events != {} || (established && pfd.revents & {.ERR, .HUP} != {})
	}
}

@(private = "file")
peer_poll :: proc(_: rawptr, pfd: ^posix.pollfd, ms: libc.int) -> (libc.int, posix.Errno) {
	n := posix.poll(pfd, 1, ms)
	if n < 0 { return n, posix.errno() }
	return n, posix.Errno(0)
}

@(private = "file")
peer_write_socket :: proc(_: rawptr, fd: posix.FD, buf: []u8) -> (int, posix.Errno) {
	n := posix.send(fd, raw_data(buf), uint(len(buf)), {.NOSIGNAL})
	if n < 0 { return int(n), posix.errno() }
	return int(n), posix.Errno(0)
}

@(private = "file")
peer_recv :: proc(fd: posix.FD, buf: []u8, cutoff: i64,
	clock: Request_Clock = {},
	poll: proc(rawptr, ^posix.pollfd, libc.int) -> (libc.int, posix.Errno) = peer_poll,
	recv: proc(rawptr, posix.FD, []u8) -> (int, posix.Errno) = peer_read_socket,
) -> (int, posix.Errno) {
	if !peer_wait(fd, {.IN}, cutoff, true, clock, poll) || request_tick(clock) >= cutoff {
		return -1, .ETIMEDOUT
	}
	return recv(clock.user, fd, buf)
}

@(private = "file")
peer_read_socket :: proc(_: rawptr, fd: posix.FD, buf: []u8) -> (int, posix.Errno) {
	n := posix.recv(fd, raw_data(buf), uint(len(buf)), {})
	if n < 0 { return int(n), posix.errno() }
	return int(n), posix.Errno(0)
}

@(private = "file")
peer_read_request :: proc(p: ^Peer, fd: posix.FD, clock: Request_Clock = {},
	poll: proc(rawptr, ^posix.pollfd, libc.int) -> (libc.int, posix.Errno) = peer_poll,
	recv: proc(rawptr, posix.FD, []u8) -> (int, posix.Errno) = peer_read_socket,
) -> bool {
	head_end := -1
	for {
		if head_end >= 0 {
			if p.mode == .Reset { return true }
			want := request_content_length(string(peer_request(p)[:head_end]))
			have := p.req_len - (head_end + 4)
			if have >= want { return have == want }
		}
		buf := p.req_buf[p.req_len:]
		if len(buf) == 0 { return false }
		// The reset script must leave the entire upload body unread.
		if p.mode == .Reset { buf = buf[:1] }
		n, err := peer_recv(fd, buf, p.cutoff, clock, poll, recv)
		if request_tick(clock) >= p.cutoff { return false }
		if peer_retry(err) { continue }
		if n <= 0 { return false }
		p.req_len += n
		if head_end < 0 { head_end = find_head_end(peer_request(p)) }
	}
}

@(private = "file")
peer_now :: proc(_: rawptr) -> i64 { return time.tick_now()._nsec }

@(private = "file")
peer_sleep :: proc(_: rawptr, delay: time.Duration) { time.sleep(delay) }

@(private = "file")
Peer_Wire_Ops :: struct {
	user: rawptr,
	now: proc(rawptr) -> i64,
	sleep: proc(rawptr, time.Duration),
	wait_write: proc(rawptr, i64) -> bool,
	send: proc(rawptr, []u8, i64) -> (int, posix.Errno),
	finish_write: proc(rawptr) -> bool,
	recv: proc(rawptr, []u8, i64) -> (int, posix.Errno),
}

@(private = "file")
peer_sleep_until :: proc(ops: Peer_Wire_Ops, due, cutoff: i64) -> bool {
	for {
		now := ops.now(ops.user)
		if now >= cutoff { return false }
		if now >= due { return true }
		ops.sleep(ops.user, time.Duration(min(due, cutoff) - now))
	}
}

@(private = "file")
peer_hold :: proc(p: ^Peer, ops: Peer_Wire_Ops) {
	p.stage = "hold"
	p.held = peer_sleep_until(ops, p.due, p.cutoff)
	p.terminal = p.held ? "held" : "failed"
}

@(private = "file")
peer_response :: proc(p: ^Peer, ops: Peer_Wire_Ops) {
	p.stage = "send"
	defer if p.terminal == "" { p.terminal = "failed" }
	for p.sent < len(p.response) {
		if !peer_sleep_until(ops, p.due, p.cutoff) { return }
		start := p.sent
		end := start + min(p.chunk, len(p.response) - start, int(max(i32)))
		pacing := p.mode == .Trickle && start >= p.prompt
		if p.mode == .Trickle {
			end = pacing ? start + 1 : min(end, p.prompt)
		}
		if ops.wait_write != nil {
			if !ops.wait_write(ops.user, p.cutoff) { return }
			p.write_polls += 1
			p.write_ready = true
		}
		now := ops.now(ops.user)
		if now < p.due || now >= p.cutoff { return }
		n, err := ops.send(ops.user, p.response[start:end], p.cutoff)
		p.send_calls += 1
		p.write_ready = false
		if n > 0 { p.sent += n }
		now = ops.now(ops.user)
		if now >= p.cutoff { return }
		if peer_retry(err) { continue }
		if n <= 0 {
			if start >= p.required && err == .ECONNRESET {
				p.client_closed = true
				p.terminal = "reset"
				return
			}
			if start >= p.required && err == .EPIPE { break }
			return
		}
		if pacing { p.paced += 1 }
		if p.mode == .Trickle && p.sent >= p.prompt && p.sent < len(p.response) {
			next, ok := deadline_add(now, 30 * time.Millisecond)
			if !ok { return }
			p.due = next
		}
	}
	p.stage = "receive"
	if p.sent < p.required || ops.now(ops.user) >= p.cutoff { return }
	if p.mode == .Half_Close && !ops.finish_write(ops.user) { return }
	buf: [16]u8
	for ops.now(ops.user) < p.cutoff {
		n, err := ops.recv(ops.user, buf[:], p.cutoff)
		p.closure_reads += 1
		if ops.now(ops.user) >= p.cutoff { return }
		if peer_retry(err) { continue }
		if n == 0 && err == posix.Errno(0) { p.terminal = "eof" }
		if err == .ECONNRESET { p.terminal = "reset" }
		p.client_closed = p.terminal != ""
		return
	}
}

@(private = "file")
peer_accepts :: proc(p: ^Peer, fail: Failure, want_phase: Phase) -> bool {
	if p.mode == .Stall { return p.held && fail.err == .Timeout && fail.phase == want_phase }
	if p.mode == .Trickle {
		return p.client_closed && p.paced >= 2 && fail.err == .Timeout && fail.phase == want_phase && (want_phase != .Body || fail.committed == 1)
	}
	if p.mode == .Reset {
		return p.reset_armed && fail.status == 0 && fail.committed == 0 &&
			((fail.err == .Socket_Io && (fail.phase == .Send || fail.phase == .Head)) ||
			 (fail.err == .Truncated && fail.phase == .Head))
	}
	return p.client_closed
}

@(private = "file")
peer_linger :: proc(_: rawptr, fd: posix.FD) -> bool {
	return net.set_option(net.TCP_Socket(fd), .Linger, time.Duration(0)) == nil
}

@(private = "file")
peer_close :: proc(_: rawptr, fd: posix.FD) -> bool { return posix.close(fd) == .OK }

@(private = "file")
peer_abort :: proc(p: ^Peer, fd: posix.FD, owned: ^bool, clock: Request_Clock,
	linger, close: proc(rawptr, posix.FD) -> bool,
) {
	if request_tick(clock) >= p.cutoff { return }
	if !linger(clock.user, fd) || request_tick(clock) >= p.cutoff { return }
	owned^ = false
	closed := close(clock.user, fd)
	p.reset_armed = request_tick(clock) < p.cutoff && closed
}

@(private = "file")
peer_reset_request :: proc(p: ^Peer, fd: posix.FD, owned: ^bool, clock: Request_Clock = {},
	poll: proc(rawptr, ^posix.pollfd, libc.int) -> (libc.int, posix.Errno) = peer_poll,
	recv: proc(rawptr, posix.FD, []u8) -> (int, posix.Errno) = peer_read_socket,
	linger: proc(rawptr, posix.FD) -> bool = peer_linger,
	close: proc(rawptr, posix.FD) -> bool = peer_close,
) {
	if peer_read_request(p, fd, clock, poll, recv) {
		peer_abort(p, fd, owned, clock, linger, close)
	}
}

@(private = "file")
peer_main :: proc(data: rawptr) {
	p := (^Peer)(data)
	listener := posix.FD(p.listener)
	client: posix.FD
	for {
		if !peer_wait(listener, {.IN}, p.cutoff, false) || time.tick_now()._nsec >= p.cutoff { return }
		client = posix.accept(listener, nil, nil)
		if client >= 0 { break }
		err := posix.errno()
		if !peer_retry(err) { return }
	}
	owned := true
	defer if owned { net.close(net.TCP_Socket(client)) }
	if time.tick_now()._nsec >= p.cutoff { return }
	if net.set_blocking(net.TCP_Socket(client), false) != nil { return }
	when ODIN_OS == .Darwin {
		one: libc.int = 1
		if posix.setsockopt(client, posix.SOL_SOCKET, posix.Sock_Option(0x1022), &one, size_of(one)) != .OK { return }
	}
	now := time.tick_now()._nsec
	if now >= p.cutoff { return }
	if p.mode == .Stall {
		due, ok := deadline_add(now, p.hold)
		if !ok { return }
		p.due = due
		peer_hold(p, {now = peer_now, sleep = peer_sleep})
		return
	}
	if p.mode == .Reset {
		peer_reset_request(p, client, &owned)
		return
	}
	if !peer_read_request(p, client) { return }
	peer_response(p, {
		user = &client, now = peer_now, sleep = peer_sleep,
		wait_write = proc(user: rawptr, cutoff: i64) -> bool {
			return peer_wait((^posix.FD)(user)^, {.OUT}, cutoff, true)
		},
		send = proc(user: rawptr, buf: []u8, _: i64) -> (int, posix.Errno) {
			return peer_write_socket(nil, (^posix.FD)(user)^, buf)
		},
		finish_write = proc(user: rawptr) -> bool {
			return posix.shutdown((^posix.FD)(user)^, .WR) == .OK
		},
		recv = proc(user: rawptr, buf: []u8, cutoff: i64) -> (int, posix.Errno) {
			return peer_recv((^posix.FD)(user)^, buf, cutoff)
		},
	})
}

// Runs one perform() against a fresh listener and the scripted peer. The
// caller destroys `resp` and calls peer_free.
loopback_exchange :: proc(
	p: ^Peer,
	method: Method,
	path: string,
	extra: []Field,
	body: []u8,
	limits: Limits,
	v6 := false,
) -> (
	resp: Response,
	fail: Failure,
	elapsed: time.Duration,
	ok: bool,
) {
	addr: net.Address = net.IP4_Loopback
	if v6 { addr = net.IP6_Loopback }
	lsock, lerr := net.listen_tcp(net.Endpoint{address = addr, port = 0})
	if lerr != nil { return {}, {}, 0, false }
	defer net.close(lsock)
	if net.set_blocking(lsock, false) != nil {
		return {}, {}, 0, false
	}
	ep, ep_err := net.bound_endpoint(lsock)
	if ep_err != nil { return {}, {}, 0, false }
	p.listener = lsock
	if p.chunk <= 0 { p.chunk = max(len(p.response), 1) }
	if p.hold <= 0 { p.hold = 1 * time.Second }
	if v6 {
		p.authority = fmt.aprintf("[::1]:%d", ep.port)
	} else {
		p.authority = fmt.aprintf("127.0.0.1:%d", ep.port)
	}
	if p.mode == .Trickle {
		if p.prompt == 0 { p.prompt = 1 }
		p.required = p.prompt + 2
	} else if p.required == 0 {
		p.required = len(p.response)
	}
	cutoff, valid := deadline_add(time.tick_now()._nsec, 5 * time.Second)
	if !valid { return {}, {}, 0, false }
	p.cutoff = cutoff
	th := thread.create_and_start_with_data(p, peer_main)
	if th == nil { return {}, {}, 0, false }
	defer thread.destroy(th)

	hdrs := make([dynamic]Field, context.temp_allocator)
	append(&hdrs, Field{"Host", p.authority})
	append(&hdrs, ..extra)
	req := Request{
		method      = method,
		uri         = fmt.tprintf("http://%s%s", p.authority, path),
		headers     = hdrs[:],
		allow_plain = true,
		limits      = limits,
		decide      = p.decide,
		user        = p.user,
	}
	if body != nil { req.source = body }
	started := time.tick_now()
	resp, fail = perform_at(req, net_dialer(), context.allocator, {}, {}, {
		user = p,
		raw_close = proc(user: rawptr, c: ^Tcp_Conn) {
			p := (^Peer)(user)
			p.raw_closes += 1
			p.joined_before_close = c.guard.th == nil
			net.close(c.sock)
		},
	})
	elapsed = time.tick_since(started)
	thread.join(th)
	want_phase: Phase = .Head
	if p.mode == .Stall && method == .PUT { want_phase = .Send }
	if p.mode == .Trickle && p.prompt > 1 { want_phase = .Body }
	return resp, fail, elapsed, peer_accepts(p, fail, want_phase) && p.raw_closes == 1 && p.joined_before_close
}

loop_limits :: proc(request, idle: time.Duration) -> Limits {
	l := default_limits()
	l.request = request
	l.idle = idle
	return l
}

// ---------------------------------------------------------- success paths --

@(test)
test_loopback_empty_put :: proc(t: ^testing.T) {
	p := Peer{mode = .Reply, response = transmute([]u8)string(OK_EMPTY)}
	resp, fail, _, ok := loopback_exchange(&p, .PUT, "/k", nil, nil, loop_limits(5 * time.Second, 0))
	defer peer_free(&p)
	defer response_destroy(&resp)
	testing.expect(t, ok)
	testing.expect_value(t, fail.err, Error.None)
	testing.expect(t, resp.body == nil)
	want := fmt.tprintf("PUT /k HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", p.authority)
	testing.expect_value(t, string(peer_request(&p)), want)
	testing.expect(t, p.client_closed)
}

@(test)
test_loopback_binary_put_and_get :: proc(t: ^testing.T) {
	data := make([]u8, 256)
	defer delete(data)
	for i in 0 ..< 256 { data[i] = u8(i) } // every byte value, including NUL, CR, LF

	// Binary upload: bytes arrive exactly once, after the head.
	p := Peer{mode = .Reply, response = transmute([]u8)string(OK_EMPTY), chunk = 5}
	resp, fail, _, ok := loopback_exchange(&p, .PUT, "/bin", nil, data, loop_limits(5 * time.Second, 0))
	defer peer_free(&p)
	defer response_destroy(&resp)
	testing.expect(t, ok)
	if !ok { return }
	testing.expect_value(t, fail.err, Error.None)
	got := peer_request(&p)
	testing.expect(t, len(got) > 256)
	if len(got) < 256 { return }
	testing.expect(t, string(got[len(got) - 256:]) == string(data))
	testing.expect(t, strings.contains(string(got), "Content-Length: 256\r\n"))

	// Binary download of the same bytes.
	wire := make([dynamic]u8)
	defer delete(wire)
	append(&wire, ..transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 256\r\n\r\n"))
	append(&wire, ..data)
	p2 := Peer{mode = .Reply, response = wire[:], chunk = 3}
	resp2, fail2, _, ok2 := loopback_exchange(&p2, .GET, "/bin", nil, nil, loop_limits(5 * time.Second, 0))
	defer peer_free(&p2)
	defer response_destroy(&resp2)
	testing.expect(t, ok2)
	testing.expect_value(t, fail2.err, Error.None)
	testing.expect(t, string(resp2.body) == string(data))
}

@(test)
test_loopback_interim_then_partial_with_duplicate_etag :: proc(t: ^testing.T) {
	wire := "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 206 Partial Content\r\nETag: \"a\"\r\nETag: \"b\"\r\nContent-Range: bytes 0-2/10\r\nContent-Length: 3\r\n\r\nabc"
	p := Peer{mode = .Reply, response = transmute([]u8)wire, chunk = 7}
	resp, fail, _, ok := loopback_exchange(&p, .GET, "/o", []Field{{"Range", "bytes=0-2"}}, nil, loop_limits(5 * time.Second, 0))
	defer peer_free(&p)
	defer response_destroy(&resp)
	testing.expect(t, ok)
	testing.expect_value(t, fail.err, Error.None)
	testing.expect_value(t, resp.head.status, 206)
	testing.expect_value(t, head_count(&resp.head, "etag"), 2) // the caller can reject duplicates
	testing.expect_value(t, string(resp.body), "abc")
}

@(test)
test_loopback_http_outcomes_are_single_attempt_responses :: proc(t: ^testing.T) {
	xml := "<Error>denied</Err>"
	msgs := []string{
		"HTTP/1.1 301 Moved\r\nLocation: http://127.0.0.1:1/x\r\nContent-Length: 0\r\n\r\n",
		fmt.tprintf("HTTP/1.1 403 Forbidden\r\nContent-Length: %d\r\n\r\n%s", len(xml), xml),
		"HTTP/1.1 429 Slow Down\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n",
	}
	want := []int{301, 403, 429}
	for m, i in msgs {
		// One listener accepts exactly one connection: a redirect or a retry
		// would fail to connect.
		p := Peer{mode = .Reply, response = transmute([]u8)m, chunk = 11}
		resp, fail, _, ok := loopback_exchange(&p, .GET, "/o", nil, nil, loop_limits(5 * time.Second, 0))
		testing.expect(t, ok)
		testing.expect_value(t, fail.err, Error.None)
		testing.expect_value(t, resp.head.status, want[i])
		if want[i] == 403 { testing.expect_value(t, string(resp.body), xml) }
		response_destroy(&resp)
		peer_free(&p)
	}
}

// ------------------------------------------------- deadlines on real sockets --

@(test)
test_loopback_head_stall_times_out :: proc(t: ^testing.T) {
	p := Peer{mode = .Stall, hold = 800 * time.Millisecond}
	resp, fail, elapsed, ok := loopback_exchange(&p, .GET, "/o", nil, nil, loop_limits(200 * time.Millisecond, 0))
	defer peer_free(&p)
	defer response_destroy(&resp)
	testing.expect(t, ok)
	// macOS reports an expired SO_RCVTIMEO as EAGAIN; it must still be a timeout.
	testing.expect_value(t, fail.err, Error.Timeout)
	testing.expect_value(t, fail.phase, Phase.Head)
	testing.expect(t, elapsed >= 150 * time.Millisecond && elapsed < 3 * time.Second)
}

@(test)
test_loopback_body_stall_times_out_after_prefix :: proc(t: ^testing.T) {
	wire := "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"
	p := Peer{mode = .Hold_Open, response = transmute([]u8)wire, hold = 800 * time.Millisecond}
	resp, fail, elapsed, ok := loopback_exchange(&p, .GET, "/o", nil, nil, loop_limits(5 * time.Second, 200 * time.Millisecond))
	defer peer_free(&p)
	defer response_destroy(&resp)
	testing.expect(t, ok)
	testing.expect_value(t, fail.err, Error.Timeout)
	testing.expect_value(t, fail.phase, Phase.Body)
	testing.expect_value(t, fail.committed, u64(3))
	testing.expect_value(t, fail.status, 200)
	testing.expect_value(t, resp.count, u64(0))
	testing.expect(t, resp.body == nil)
	testing.expect(t, elapsed < 3 * time.Second)
	testing.expect_value(t, p.sent, len(wire))
	testing.expect(t, p.client_closed)
}

@(test)
test_loopback_trailer_stall_times_out :: proc(t: ^testing.T) {
	wire := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n"
	p := Peer{mode = .Hold_Open, response = transmute([]u8)wire, hold = 800 * time.Millisecond}
	resp, fail, elapsed, ok := loopback_exchange(&p, .GET, "/o", nil, nil, loop_limits(5 * time.Second, 200 * time.Millisecond))
	defer peer_free(&p)
	defer response_destroy(&resp)
	testing.expect(t, ok)
	testing.expect_value(t, fail.err, Error.Timeout)
	testing.expect_value(t, fail.phase, Phase.Body)
	testing.expect_value(t, fail.committed, u64(3))
	testing.expect_value(t, fail.status, 200)
	testing.expect_value(t, resp.count, u64(0))
	testing.expect(t, resp.body == nil)
	testing.expect(t, elapsed < 3 * time.Second)
	testing.expect_value(t, p.sent, len(wire))
	testing.expect(t, p.client_closed)
}

@(test)
test_loopback_upload_stall_times_out :: proc(t: ^testing.T) {
	body := make([]u8, 32 * 1024 * 1024) // larger than any loopback socket buffering
	defer delete(body)
	p := Peer{mode = .Stall, hold = 1500 * time.Millisecond}
	lim := loop_limits(300 * time.Millisecond, 0)
	lim.max_upload = 64 * 1024 * 1024
	resp, fail, elapsed, ok := loopback_exchange(&p, .PUT, "/big", nil, body, lim)
	defer peer_free(&p)
	defer response_destroy(&resp)
	testing.expect(t, ok)
	testing.expect_value(t, fail.err, Error.Timeout)
	testing.expect_value(t, fail.phase, Phase.Send)
	testing.expect(t, elapsed < 3 * time.Second)
}

@(private = "file")
HEAD_TRICKLE_WIRE :: "HTTP/1.1 200 OK\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n"

@(test)
test_loopback_head_trickle_is_bounded_by_request_deadline :: proc(t: ^testing.T) {
	// One byte every 30 ms never trips a socket timeout, only the deadline.
	wire := HEAD_TRICKLE_WIRE
	p := Peer{mode = .Trickle, response = transmute([]u8)wire}
	resp, fail, elapsed, ok := loopback_exchange(&p, .GET, "/o", nil, nil, loop_limits(300 * time.Millisecond, 0))
	defer peer_free(&p)
	defer response_destroy(&resp)
	testing.expect(t, ok, fmt.tprintf("peer stage=%s terminal=%s sent=%d paced=%d closure_reads=%d",
		p.stage, p.terminal, p.sent, p.paced, p.closure_reads))
	testing.expect(t, p.client_closed, "head trickle peer did not observe timely EOF or reset")
	testing.expect_value(t, fail.err, Error.Timeout)
	testing.expect_value(t, fail.phase, Phase.Head)
	testing.expect(t, elapsed >= 250 * time.Millisecond && elapsed < 2 * time.Second)
	// The first byte is immediate; require two further paced sends.
	testing.expect(t, p.paced >= 2 && p.sent < len(wire))
	testing.expect_value(t, fail, Failure{err = .Timeout, phase = .Head})
	testing.expect_value(t, resp.count, u64(0))
	testing.expect(t, resp.body == nil)
}

@(test)
test_loopback_peer_resets_do_not_kill_the_process :: proc(t: ^testing.T) {
	// A write to a reset peer must surface as an error, never SIGPIPE.
	for _ in 0 ..< 12 {
		p := Peer{mode = .Reset}
		resp, fail, _, ok := loopback_exchange(&p, .GET, "/o", nil, nil, loop_limits(5 * time.Second, 0))
		testing.expect(t, ok)
		testing.expect(t, p.reset_armed)
		testing.expect(t, peer_accepts(&p, fail, .Head), fmt.tprintf("got %v", fail))
		testing.expect_value(t, resp.count, u64(0))
		testing.expect(t, resp.body == nil)
		testing.expect_value(t, resp.head.status, 0)
		response_destroy(&resp)
		peer_free(&p)
	}
	body := make([]u8, 3 * 1024 * 1024)
	defer delete(body)
	for _ in 0 ..< 4 {
		p := Peer{mode = .Reset}
		resp, fail, _, ok := loopback_exchange(&p, .PUT, "/big", nil, body, loop_limits(5 * time.Second, 0))
		testing.expect(t, ok)
		testing.expect(t, p.reset_armed)
		testing.expect(t, strings.has_prefix(string(peer_request(&p)), "PUT /big "))
		testing.expect_value(t, request_content_length(string(peer_request(&p))), len(body))
		testing.expect(t, peer_accepts(&p, fail, .Head), fmt.tprintf("got %v", fail))
		testing.expect_value(t, resp.count, u64(0))
		testing.expect(t, resp.body == nil)
		testing.expect_value(t, resp.head.status, 0)
		response_destroy(&resp)
		peer_free(&p)
	}
}

@(test)
test_loopback_connect_refused_is_a_connect_error :: proc(t: ^testing.T) {
	lsock, lerr := net.listen_tcp(net.Endpoint{address = net.IP4_Loopback, port = 0})
	testing.expect(t, lerr == nil)
	if lerr != nil { return }
	ep, _ := net.bound_endpoint(lsock)
	net.close(lsock) // nothing listens on the port any more
	authority := fmt.tprintf("127.0.0.1:%d", ep.port)
	req := Request{
		method      = .GET,
		uri         = fmt.tprintf("http://%s/o", authority),
		headers     = []Field{{"Host", authority}},
		allow_plain = true,
		limits      = default_limits(),
	}
	resp, fail := perform(req)
	defer response_destroy(&resp)
	testing.expect_value(t, fail.err, Error.Connect)
	testing.expect_value(t, fail.phase, Phase.Dial)
}

@(test)
test_dial_refuses_plaintext_dns_and_non_loopback :: proc(t: ^testing.T) {
	dns := Target{tls = false, kind = .Dns, loopback = true, host = "localhost", port = 80}
	_, e1, _ := net_dial(nil, &dns, default_limits())
	testing.expect_value(t, e1, Error.Policy_Denied)
	remote := Target{tls = false, kind = .Ip4, ip4 = {8, 8, 8, 8}, loopback = false, host = "8.8.8.8", port = 80}
	_, e2, _ := net_dial(nil, &remote, default_limits())
	testing.expect_value(t, e2, Error.Policy_Denied)
}

// ------------------------------------------------- deadline guard lifecycle --

@(private = "file")
connected_pair :: proc(t: ^testing.T) -> (client, server, listener: net.TCP_Socket, ok: bool) {
	lsock, lerr := net.listen_tcp(net.Endpoint{address = net.IP4_Loopback, port = 0})
	if lerr != nil { return }
	ep, _ := net.bound_endpoint(lsock)
	c, derr := net.dial_tcp_from_endpoint(net.Endpoint{address = net.IP4_Loopback, port = ep.port})
	if derr != nil {
		net.close(lsock)
		return
	}
	s, _, aerr := net.accept_tcp(lsock)
	if aerr != nil {
		net.close(c)
		net.close(lsock)
		return
	}
	return c, s, lsock, true
}

@(test)
test_guard_shutdown_interrupts_blocked_recv :: proc(t: ^testing.T) {
	c, s, l, ok := connected_pair(t)
	testing.expect(t, ok)
	if !ok { return }
	defer net.close(l)
	defer net.close(s)
	defer net.close(c)
	// Bound the receive even if the watcher cannot be created or fails to fire.
	conn := Tcp_Conn{sock = c}
	timeout_ok := tcp_set_timeout(&conn, 2 * time.Second)
	testing.expect(t, timeout_ok)
	if !timeout_ok { return }
	g: Guard
	started := time.tick_now()
	guard_start(&g, c, time.tick_now()._nsec + i64(150 * time.Millisecond))
	testing.expect(t, g.th != nil)
	if g.th == nil { return }
	buf: [16]u8
	n, recv_err := net.recv_tcp(c, buf[:]) // the peer is silent; only the guard can end this
	elapsed := time.tick_since(started)
	testing.expect_value(t, n, 0)
	testing.expect(t, recv_err == .None || recv_err == .Connection_Closed)
	testing.expect(t, elapsed >= 100 * time.Millisecond && elapsed < time.Second)
	testing.expect(t, guard_fired(&g))
	guard_stop(&g)
	testing.expect(t, g.th == nil)
}

@(test)
test_guard_cancel_and_join_before_close :: proc(t: ^testing.T) {
	c, s, l, ok := connected_pair(t)
	testing.expect(t, ok)
	if !ok { return }
	defer net.close(l)
	defer net.close(s)
	defer net.close(c)
	// Many start/cancel cycles: none fires, each joins promptly, and a second
	// stop is a no-op, so no helper thread can touch a recycled descriptor.
	started := time.tick_now()
	for _ in 0 ..< 25 {
		g: Guard
		guard_start(&g, c, time.tick_now()._nsec + i64(30 * time.Second))
		testing.expect(t, g.th != nil)
		if g.th == nil { return }
		guard_stop(&g)
		testing.expect(t, g.th == nil)
		testing.expect(t, !guard_fired(&g))
		guard_stop(&g)
	}
	testing.expect(t, time.tick_since(started) < 5 * time.Second)
	// The socket is still usable: nothing shut it down.
	_, serr := net.send_tcp(c, []u8{1})
	testing.expect(t, serr == .None)
}

@(test)
test_tiny_timeout_is_not_zero :: proc(t: ^testing.T) {
	c, s, l, ok := connected_pair(t)
	testing.expect(t, ok)
	if !ok { return }
	defer net.close(l)
	defer net.close(s)
	// A positive sub-microsecond budget must not disable the timeout.
	conn := Tcp_Conn{sock = c, allocator = context.allocator}
	defer net.close(c)
	timeout_ok := tcp_set_timeout(&conn, 500 * time.Nanosecond)
	testing.expect(t, timeout_ok)
	if !timeout_ok { return }
	guard_start(&conn.guard, c, time.tick_now()._nsec + i64(2 * time.Second)) // safety net
	testing.expect(t, conn.guard.th != nil)
	if conn.guard.th == nil { return }
	buf: [8]u8
	n, st := tcp_read(&conn, buf[:])
	guarded := guard_fired(&conn.guard)
	guard_stop(&conn.guard)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, st, Io_Status.Timeout)
	testing.expect(t, !guarded)
	testing.expect(t, !tcp_set_timeout(&conn, 0))
	testing.expect(t, !tcp_set_timeout(&conn, -1))
}

@(test)
test_peer_trickle_terminal_send_and_pacing :: proc(t: ^testing.T) {
	Script :: struct {
		t: ^testing.T,
		tick: i64,
		writes, reads, sleeps: int,
		fail_at: int,
		send_error: posix.Errno,
		late: bool,
	}
	for send_error in ([]posix.Errno{.EPIPE, .ECONNRESET, .ETIMEDOUT}) {
		for fail_at in ([]int{1, 2, 3}) {
			for late in ([]bool{false, true}) {
				s := Script{t = t, fail_at = fail_at, send_error = send_error, late = late}
				wire := "HTTP/"
				p := Peer{mode = .Trickle, response = transmute([]u8)wire, chunk = 5,
					prompt = 1, required = 3, cutoff = i64(250 * time.Millisecond)}
				peer_response(&p, {
					user = &s,
					now = proc(user: rawptr) -> i64 { return (^Script)(user).tick },
					sleep = proc(user: rawptr, delay: time.Duration) {
						s := (^Script)(user)
						s.sleeps += 1
						// Return early on the first pacing wake.
						if s.sleeps == 1 {
							testing.expect_value(s.t, delay, 30 * time.Millisecond)
							s.tick += i64(29 * time.Millisecond)
						} else {
							if s.sleeps == 2 { testing.expect_value(s.t, delay, time.Millisecond) }
							s.tick += i64(delay)
						}
					},
					send = proc(user: rawptr, buf: []u8, cutoff: i64) -> (int, posix.Errno) {
						s := (^Script)(user)
						testing.expect_value(s.t, s.tick, i64(s.writes) * i64(30 * time.Millisecond))
						testing.expect_value(s.t, len(buf), 1)
						wire := "HTTP/"
						testing.expect_value(s.t, buf[0], wire[s.writes])
						terminal := s.writes == s.fail_at
						s.writes += 1
						if terminal {
							if s.late { s.tick = cutoff }
							return -1, s.send_error
						}
						return 1, posix.Errno(0)
					},
					recv = proc(user: rawptr, _: []u8, _: i64) -> (int, posix.Errno) {
						s := (^Script)(user)
						s.reads += 1
						if s.reads == 1 { return -1, .EAGAIN }
						return 0, posix.Errno(0)
					},
				})
				optional := fail_at == 3 && !late
				testing.expect_value(t, p.sent, fail_at)
				testing.expect_value(t, p.paced, fail_at - 1)
				testing.expect_value(t, s.writes, fail_at + 1)
				testing.expect_value(t, s.reads, optional && send_error == .EPIPE ? 2 : 0)
				testing.expect_value(t, p.client_closed, optional && send_error != .ETIMEDOUT)
			}
		}
	}
}

@(private = "file")
Peer_Prefix :: struct {
	data: [8]u8,
	count: int,
}

@(private = "file")
peer_stream_decide :: proc(_: rawptr, _: ^Head) -> Decision {
	return {
		action = .Stream, limit = 8,
		stream = proc(user: rawptr, data: []u8) -> Stream_Action {
			prefix := (^Peer_Prefix)(user)
			prefix.count += copy(prefix.data[prefix.count:], data)
			return .Continue
		},
	}
}

@(test)
test_loopback_orderly_cuts_preserve_stream_prefix :: proc(t: ^testing.T) {
	fixed := "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nA"
	chunked := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	framing := "2\r\nAB\r\n0\r\nX: ok\r\n\r\n"
	for chunk in ([]int{1, 4096}) {
		for cut in -1 ..< len(framing) {
			wire, want := fixed, "A"
			if cut >= 0 {
				wire = fmt.tprintf("%s%s", chunked, framing[:cut])
				payload := "AB"
				want = payload[:clamp(cut - 3, 0, 2)]
			}
			prefix: Peer_Prefix
			p := Peer{mode = .Half_Close, response = transmute([]u8)wire, chunk = chunk,
				decide = peer_stream_decide, user = &prefix}
			resp, fail, _, ok := loopback_exchange(&p, .GET, "/o", nil, nil, loop_limits(5 * time.Second, 0))
			testing.expect(t, ok)
			testing.expect_value(t, fail, Failure{err = .Truncated, phase = .Body, status = 200, committed = u64(len(want))})
			testing.expect_value(t, string(prefix.data[:prefix.count]), want)
			testing.expect(t, resp.body == nil && resp.count == 0)
			response_destroy(&resp)
			peer_free(&p)
			if !ok { return }
		}
	}
}

@(test)
test_loopback_chunk_completion_and_decisive_errors :: proc(t: ^testing.T) {
	head := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	complete := "2\r\nAB\r\n0\r\nX: ok\r\n\r\n"
	for chunk in ([]int{1, 4096}) {
		// End each malformed wire at the deciding byte. Follow failures with
		// a fresh exchange whose first optional byte is beyond the final LF.
		for body in ([]string{"2\r\nAB!", "2\r\nAB\r\n0\r\nHost: x\r\n", fmt.tprintf("%sEXTRA", complete)}) {
			wire := fmt.tprintf("%s%s", head, body)
			success := strings.has_prefix(body, complete)
			required := len(wire)
			if success { required = len(head) + len(complete) }
			prefix: Peer_Prefix
			p := Peer{mode = .Reply, response = transmute([]u8)wire, chunk = chunk,
				required = required, decide = peer_stream_decide, user = &prefix}
			resp, fail, _, ok := loopback_exchange(&p, .GET, "/o", nil, nil, loop_limits(5 * time.Second, 0))
			testing.expect(t, ok)
			testing.expect(t, p.sent >= required && p.client_closed)
			testing.expect_value(t, string(prefix.data[:prefix.count]), "AB")
			if success {
				testing.expect_value(t, fail.err, Error.None)
				testing.expect_value(t, resp.head.status, 200)
				testing.expect_value(t, resp.count, u64(2))
			} else {
				testing.expect_value(t, fail, Failure{err = .Invalid_Framing, phase = .Body, status = 200, committed = 2})
				testing.expect(t, resp.body == nil && resp.count == 0 && resp.head.status == 0)
			}
			response_destroy(&resp)
			peer_free(&p)
			if !ok { return }
		}
	}
}

@(test)
test_loopback_paced_trailer_does_not_renew_idle :: proc(t: ^testing.T) {
	prompt := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\n"
	wire := fmt.tprintf("%sX-Slow: %0128d", prompt, 0)
	prefix: Peer_Prefix
	p := Peer{mode = .Trickle, response = transmute([]u8)wire, prompt = len(prompt),
		decide = peer_stream_decide, user = &prefix}
	resp, fail, elapsed, ok := loopback_exchange(&p, .GET, "/o", nil, nil, loop_limits(5 * time.Second, 200 * time.Millisecond))
	defer response_destroy(&resp)
	defer peer_free(&p)
	testing.expect(t, ok)
	testing.expect(t, p.paced >= 2)
	testing.expect(t, elapsed >= 150 * time.Millisecond && elapsed < 2 * time.Second)
	testing.expect_value(t, fail, Failure{err = .Timeout, phase = .Body, status = 200, committed = 1})
	testing.expect_value(t, string(prefix.data[:prefix.count]), "A")
	testing.expect(t, resp.body == nil && resp.count == 0)
}

@(test)
test_dial_handoff_rechecks_original_cutoff :: proc(t: ^testing.T) {
	Handoff :: struct {
		g: Guard,
		tick, after: i64,
		arms, closes: int,
		claim: bool,
	}
	for phase in ([]Phase{.Dial, .Handshake}) {
		for tick in 9 ..= 11 {
			for claim in ([]bool{false, true}) {
				s := Handoff{tick = 9, after = i64(tick), claim = claim}
				s.g.clock = {user = &s, now = proc(user: rawptr) -> i64 { return (^Handoff)(user).tick }}
				sync.atomic_store(&s.g.deadline, 10)
				candidate := Conn{
					user = &s,
					now = proc(user: rawptr) -> i64 { return request_tick((^Handoff)(user).g.clock) },
					fired = proc(user: rawptr) -> bool { return guard_fired(&(^Handoff)(user).g) },
					set_deadline = proc(user: rawptr, deadline: i64) {
						s := (^Handoff)(user)
						s.arms += 1
						s.tick = s.after
						if s.claim { guard_cas(&s.g, 10, -1) }
						guard_set_deadline(&s.g, deadline)
					},
					close = proc(user: rawptr) { (^Handoff)(user).closes += 1 },
				}
				conn, err, got_phase := dial_handoff(candidate, 1, 10, 20, phase)
				testing.expect_value(t, s.arms, 1)
				testing.expect_value(t, sync.atomic_load(&s.g.deadline), claim ? i64(-1) : i64(20))
				testing.expect_value(t, got_phase, phase)
				if tick < 10 && !claim {
					testing.expect_value(t, err, Error.None)
					start, valid := conn.start.?
					testing.expect(t, valid && start == 1)
					testing.expect_value(t, s.closes, 0)
					conn.close(conn.user)
				} else {
					testing.expect_value(t, err, Error.Timeout)
					testing.expect(t, conn.user == nil && conn.close == nil)
				}
				testing.expect_value(t, s.closes, 1)
			}
		}
	}
}

@(private = "file")
Fixture_Case :: struct {
	name, schedule, stage, terminal: string,
	peer_ok, accepted: bool,
}

@(private = "file")
FIXTURE_CASES := [?]Fixture_Case{
	{"exhaustedWireTest", "init start pacingWake matchingWritePoll send pacingWake matchingWritePoll send client closureRecv", "receive", "eof", true, true},
	{"headFirstByteOnlyTest", "init start pacingWake matchingWritePoll send client", "send", "failed", false, false},
	{"headHoldTest", "init start client wake wake", "hold", "held", true, true},
	{"headOnePacedByteTest", "init start pacingWake matchingWritePoll send pacingWake matchingWritePoll send client", "send", "failed", false, false},
	{"headPacedTest", "init start pacingWake matchingWritePoll send matchingWritePoll send pacingWake matchingWritePoll send client pacingWake matchingWritePoll send closureRecv closureRecv", "receive", "eof", true, true},
	{"headRetrySuccessTest", "init start pacingWake matchingWritePoll send matchingWritePoll send matchingWritePoll send pacingWake matchingWritePoll send client pacingWake matchingWritePoll send closureRecv", "receive", "eof", true, true},
	{"lateBrokenPipeTest", "init start pacingWake matchingWritePoll send pacingWake matchingWritePoll send pacingWake matchingWritePoll send client", "send", "failed", false, false},
	{"lateEOFTest", "init start pacingWake matchingWritePoll send pacingWake matchingWritePoll send closureRecv client", "receive", "failed", false, false},
	{"lateHeadHoldTest", "init start wake client", "hold", "failed", false, false},
	{"latePacedByteTest", "init start matchingWritePoll send pacingWake matchingWritePoll send pacingWake matchingWritePoll send", "send", "failed", false, false},
	{"lateUploadHoldTest", "init start wake client", "hold", "failed", false, false},
	{"optionalResetTest", "init start pacingWake matchingWritePoll send pacingWake matchingWritePoll send pacingWake matchingWritePoll send client", "send", "reset", true, true},
	{"pacingCutoffEqualityTest", "init start pacingWake pacingWake", "send", "failed", false, false},
	{"shortPacingWakeTest", "init start pacingWake pacingWake matchingWritePoll send", "send", "", false, false},
	{"trailerAOnlyTest", "init start matchingWritePoll send client", "send", "failed", false, false},
	{"trailerOnePacedByteTest", "init start matchingWritePoll send pacingWake matchingWritePoll send pacingWake matchingWritePoll send client", "send", "failed", false, false},
	{"trailerPacedTest", "init start matchingWritePoll send pacingWake matchingWritePoll send pacingWake matchingWritePoll send client pacingWake matchingWritePoll send closureRecv", "receive", "eof", true, true},
	{"trailerRetrySuccessTest", "init start matchingWritePoll send pacingWake matchingWritePoll send matchingWritePoll send matchingWritePoll send pacingWake matchingWritePoll send client pacingWake matchingWritePoll send closureRecv", "receive", "eof", true, true},
	{"trailerZeroOnlyTest", "init start matchingWritePoll send pacingWake matchingWritePoll send client", "send", "failed", false, false},
	{"uploadHoldTest", "init start wake client", "hold", "held", true, true},
	{"wrongHeadPhaseTest", "init start wake client", "hold", "held", true, false},
	{"wrongUploadPhaseTest", "init start wake client", "hold", "held", true, false},
}

@(private = "file")
Fixture_Replay :: struct {
	t: ^testing.T,
	c: Fixture_Case,
	rows: []json.Object,
	index: int,
	p: Peer,
	wire_data: [160]u8,
	mode, phase, result: string,
	tick, dispatch, sleep_budget: i64,
	offset, count: int,
	bad, unwound: bool,
}

@(private = "file")
fixture_text :: proc(row: json.Object, key: string) -> string {
	s, ok := row[key].(json.String)
	return ok ? string(s) : "<invalid>"
}

@(private = "file")
fixture_number :: proc(row: json.Object, key: string) -> i64 {
	if _, is_float := row[key].(json.Float); is_float { return min(i64) }
	n, ok := itf_int(row[key])
	return ok ? i64(n) : min(i64)
}

@(private = "file")
fixture_compare :: proc(r: ^Fixture_Replay) {
	i := r.index
	row := r.rows[i]
	p := &r.p
	for entry in ([?]struct{key: string, value: i64}{
		{"tick", r.tick}, {"cutoff", p.cutoff / i64(time.Millisecond)},
		{"due", p.due / i64(time.Millisecond)}, {"wire", i64(len(p.response))},
		{"prompt", i64(p.prompt)}, {"sent", i64(p.sent)}, {"paced", i64(p.paced)},
		{"dispatch", r.dispatch}, {"offset", i64(r.offset)}, {"count", i64(r.count)},
		{"sleepBudget", r.sleep_budget}, {"writePolls", i64(p.write_polls)},
		{"sendCalls", i64(p.send_calls)}, {"closureReads", i64(p.closure_reads)},
	}) {
		exp := fixture_number(row, entry.key)
		if exp != entry.value {
			testing.expectf(r.t, false, "%s.itf.json row %d %s: expected %d, observed %d",
				r.c.name, i, entry.key, exp, entry.value)
			r.bad = true
			return
		}
	}
	for entry in ([?]struct{key, value: string}{
		{"mode", r.mode}, {"phase", r.phase}, {"result", r.result},
		{"stage", p.stage}, {"terminal", p.terminal},
	}) {
		exp := fixture_text(row, entry.key)
		if exp != entry.value {
			testing.expectf(r.t, false, "%s.itf.json row %d %s: expected %q, observed %q",
				r.c.name, i, entry.key, exp, entry.value)
			r.bad = true
			return
		}
	}
	ready, ready_ok := itf_bool(row["writeReady"])
	if !ready_ok || ready != p.write_ready {
		testing.expectf(r.t, false, "%s.itf.json row %d writeReady diverged", r.c.name, i)
		r.bad = true
	}
}

@(private = "file")
fixture_client :: proc(r: ^Fixture_Replay) {
	for !r.bad && r.index + 1 < len(r.rows) && fixture_text(r.rows[r.index + 1], "op") == "client" {
		r.index += 1
		r.phase = fixture_text(r.rows[r.index], "phase")
		if r.phase != "Head" && r.phase != "Body" && r.phase != "Send" {
			r.bad = true
			testing.expectf(r.t, false, "%s.itf.json row %d invalid client phase", r.c.name, r.index)
			return
		}
		fixture_compare(r)
	}
}

@(private = "file")
fixture_next :: proc(r: ^Fixture_Replay, op: string) -> (json.Object, bool) {
	if !r.bad { fixture_compare(r) }
	fixture_client(r)
	if r.bad { return nil, false }
	if r.index + 1 == len(r.rows) && op == "pacingWake" &&
	   r.c.name == "shortPacingWakeTest" {
		r.unwound = true
		return nil, false
	}
	if r.index + 1 >= len(r.rows) || fixture_text(r.rows[r.index + 1], "op") != op {
		testing.expectf(r.t, false, "%s.itf.json row %d unexpected native %s", r.c.name, r.index + 1, op)
		r.bad = true
		return nil, false
	}
	r.index += 1
	return r.rows[r.index], true
}

@(private = "file")
fixture_tick :: proc(r: ^Fixture_Replay, row: json.Object, key: string) -> i64 {
	tick := fixture_number(row, key)
	if tick < r.tick || tick > 5000 {
		testing.expectf(r.t, false, "%s.itf.json row %d invalid %s", r.c.name, r.index, key)
		r.bad = true
		return r.p.cutoff / i64(time.Millisecond)
	}
	return tick
}

@(private = "file")
fixture_errno :: proc(result: string) -> posix.Errno {
	switch result {
	case "eintr": return .EINTR
	case "again": return .EAGAIN
	case "epipe": return .EPIPE
	case "reset": return .ECONNRESET
	case "error": return .EIO
	}
	return posix.Errno(0)
}

@(private = "file")
fixture_ops :: proc(r: ^Fixture_Replay) -> Peer_Wire_Ops {
	return {
		user = r,
		now = proc(user: rawptr) -> i64 { return (^Fixture_Replay)(user).tick * i64(time.Millisecond) },
		sleep = proc(user: rawptr, delay: time.Duration) {
			r := (^Fixture_Replay)(user)
			op := r.p.mode == .Stall ? "wake" : "pacingWake"
			row, ok := fixture_next(r, op)
			if !ok {
				r.tick = r.p.cutoff / i64(time.Millisecond)
				return
			}
			if r.p.mode != .Stall { r.sleep_budget = i64(delay / time.Millisecond) }
			r.tick = fixture_tick(r, row, "tick")
		},
		wait_write = proc(user: rawptr, _: i64) -> bool {
			r := (^Fixture_Replay)(user)
			row, ok := fixture_next(r, "matchingWritePoll")
			if !ok { return false }
			r.tick = fixture_tick(r, row, "tick")
			return !r.bad
		},
		send = proc(user: rawptr, buf: []u8, _: i64) -> (int, posix.Errno) {
			r := (^Fixture_Replay)(user)
			row, ok := fixture_next(r, "send")
			if !ok { return -1, .EIO }
			r.dispatch = fixture_tick(r, row, "dispatch")
			r.tick = r.dispatch
			r.tick = fixture_tick(r, row, "tick")
			r.offset = int(uintptr(raw_data(buf)) - uintptr(&r.wire_data[0]))
			r.result = fixture_text(row, "result")
			count := fixture_number(row, "count")
			if count < 0 || count > i64(len(buf)) || (count == 0) == (r.result == "data") {
				testing.expectf(r.t, false, "%s.itf.json row %d invalid send count", r.c.name, r.index)
				r.bad = true
				return -1, .EIO
			}
			r.count = int(count)
			err := fixture_errno(r.result)
			if err != posix.Errno(0) { return -1, err }
			if r.result != "data" && r.result != "zero" {
				testing.expectf(r.t, false, "%s.itf.json row %d invalid send result", r.c.name, r.index)
				r.bad = true
				return -1, .EIO
			}
			return r.count, err
		},
		recv = proc(user: rawptr, _: []u8, _: i64) -> (int, posix.Errno) {
			r := (^Fixture_Replay)(user)
			row, ok := fixture_next(r, "closureRecv")
			if !ok { return -1, .EIO }
			r.dispatch = fixture_tick(r, row, "dispatch")
			r.tick = r.dispatch
			r.tick = fixture_tick(r, row, "tick")
			r.result = fixture_text(row, "result")
			err := fixture_errno(r.result)
			if err != posix.Errno(0) { return -1, err }
			if r.result == "eof" { return 0, err }
			if r.result == "data" { return 1, err }
			testing.expectf(r.t, false, "%s.itf.json row %d invalid closure result", r.c.name, r.index)
			r.bad = true
			return -1, .EIO
		},
	}
}

@(private = "file")
fixture_replay :: proc(t: ^testing.T, directory: string, c: Fixture_Case) -> bool {
	path := fmt.tprintf("%s/%s.itf.json", directory, c.name)
	data, read_error := os.read_entire_file(path, context.allocator)
	if !testing.expectf(t, read_error == nil, "cannot read %s.itf.json", c.name) { return false }
	defer delete(data)
	doc, parse_error := json.parse(data)
	if !testing.expectf(t, parse_error == nil, "invalid JSON in %s.itf.json", c.name) { return false }
	defer json.destroy_value(doc)
	root, root_ok := doc.(json.Object)
	states, states_ok := root["states"].(json.Array)
	if !testing.expectf(t, root_ok && states_ok, "invalid state array in %s.itf.json", c.name) { return false }
	schedule := strings.split(c.schedule, " ", context.temp_allocator)
	rows := make([]json.Object, len(states), context.temp_allocator)
	for i in 0 ..< min(len(schedule), len(states)) {
		object, object_ok := states[i].(json.Object)
		row, row_ok := object["p"].(json.Object)
		if !testing.expectf(t, object_ok && row_ok && fixture_text(row, "op") == schedule[i],
			"%s.itf.json row %d expected %s", c.name, i, schedule[i]) { return false }
		rows[i] = row
	}
	if len(states) < len(schedule) {
		testing.expectf(t, false, "%s.itf.json incomplete schedule: %d rows supplied, %d required, missing %s at row %d",
			c.name, len(states), len(schedule), schedule[len(states)], len(states))
		return false
	}
	if !testing.expectf(t, len(states) == len(schedule), "%s.itf.json extra operation at row %d", c.name, len(schedule)) {
		return false
	}
	r := Fixture_Replay{t = t, c = c, rows = rows}
	fixture_compare(&r)
	if r.bad { return false }
	r.index = 1
	start := rows[1]
	r.mode = fixture_text(start, "mode")
	cutoff := fixture_number(start, "cutoff")
	wire := fixture_number(start, "wire")
	if !testing.expectf(t, cutoff > 0 && cutoff <= 5000 && wire >= 0 && wire <= i64(len(r.wire_data)),
		"%s.itf.json invalid start arguments", c.name) { return false }
	r.p.cutoff = cutoff * i64(time.Millisecond)
	r.p.response = r.wire_data[:int(wire)]
	r.p.chunk = max(int(wire), 1)
	want: Phase = .Head
	switch r.mode {
	case "headStall", "uploadStall":
		r.p.mode = .Stall
		r.p.due = i64(800 * time.Millisecond)
		if r.mode == "uploadStall" {
			r.p.due = i64(1500 * time.Millisecond)
			want = .Send
		}
		peer_hold(&r.p, fixture_ops(&r))
	case "head", "trailer":
		r.p.mode = .Trickle
		r.p.prompt, r.p.sent = 1, 1
		r.p.due = i64(30 * time.Millisecond)
		if r.mode == "trailer" {
			r.p.prompt, r.p.sent = 56, 51
			r.p.due = 0
			want = .Body
		}
		r.p.required = r.p.prompt + 2
		if !testing.expectf(t, len(r.p.response) >= r.p.required, "%s.itf.json short wire", c.name) { return false }
		peer_response(&r.p, fixture_ops(&r))
	case:
		testing.expectf(t, false, "%s.itf.json invalid mode", c.name)
		return false
	}
	if r.bad { return false }
	if !r.unwound {
		fixture_compare(&r)
		fixture_client(&r)
	}
	got := Failure{err = .Timeout}
	switch r.phase {
	case "Head": got.phase = .Head
	case "Body": got.phase = .Body; got.committed = 1
	case "Send": got.phase = .Send
	case: got.err = .None
	}
	peer_ok := r.p.held || r.p.client_closed
	accepted := peer_accepts(&r.p, got, want)
	terminal := r.p.stage == c.stage && r.p.terminal == c.terminal
	if c.name == "shortPacingWakeTest" {
		terminal = r.unwound && r.p.sent == 2 && r.p.paced == 1 && r.p.due == i64(60 * time.Millisecond) &&
			r.p.write_polls == 1 && r.p.send_calls == 1 && r.p.closure_reads == 0
	}
	if c.name == "headPacedTest" { terminal = terminal && r.p.closure_reads == 2 }
	return !r.bad && testing.expectf(t, r.index == len(rows) - 1 && terminal &&
		peer_ok == c.peer_ok && accepted == c.accepted, "%s.itf.json incomplete or divergent endpoint", c.name)
}

@(private = "file")
fixture_replay_all :: proc(t: ^testing.T) {
	directory, set := os.lookup_env("HTTP_FIXTURE_ITF_DIR", context.temp_allocator)
	if !testing.expect(t, set && directory != "") { return }
	for c in FIXTURE_CASES {
		if !fixture_replay(t, directory, c) { return }
		fmt.println("fixture replay complete", c.name)
	}
}

when #config(HTTP_FIXTURE_ITF, false) {
	@(test)
	test_fixture_verdict_itf :: proc(t: ^testing.T) { fixture_replay_all(t) }
}

@(private = "file")
ARBITRATION_CASES := [?]struct{name, schedule: string}{
	{"renewalWinsTest", "init snapshot beginArm armCAS advance sampleDue claimCAS snapshot advance sampleDue claimCAS"},
	{"dueThenRenewalTest", "init snapshot beginArm advance sampleDue armCAS claimCAS"},
	{"claimWinsTest", "init snapshot beginArm advance sampleDue claimCAS armCAS beginArm armCAS publish shutdown"},
	{"claimBeforeObservationTest", "init snapshot sampleAdmission advance sampleDue claimCAS observeClaim"},
	{"equalArmTest", "init snapshot beginArm armCAS advance sampleDue claimCAS"},
	{"timelyAdmissionTest", "init sampleAdmission observeClaim"},
	{"equalityAdmissionTest", "init advance sampleAdmission observeClaim"},
	{"plainEqualityTest", "init startHandoff sampleAdmission observeClaim beginArm advance armCAS sampleAdmission observeClaim"},
	{"plainLateTest", "init startHandoff sampleAdmission observeClaim beginArm advance armCAS sampleAdmission observeClaim"},
	{"tlsEqualityTest", "init startHandoff sampleAdmission observeClaim beginArm advance armCAS sampleAdmission observeClaim"},
	{"tlsLateTest", "init startHandoff sampleAdmission observeClaim beginArm advance armCAS sampleAdmission observeClaim"},
	{"plainTimelyTest", "init startHandoff sampleAdmission observeClaim beginArm armCAS sampleAdmission observeClaim httpDispatch"},
	{"tlsTimelyTest", "init startHandoff sampleAdmission observeClaim beginArm armCAS sampleAdmission observeClaim httpDispatch"},
	{"staleConnectClaimTest", "init startHandoff snapshot sampleAdmission observeClaim beginArm advance sampleDue armCAS claimCAS sampleAdmission observeClaim"},
	{"postArmClaimTest", "init startHandoff sampleAdmission observeClaim beginArm armCAS sampleAdmission snapshot advance sampleDue claimCAS observeClaim"},
}

@(private = "file")
Arbitration_Replay :: struct {
	t: ^testing.T,
	name: string,
	rows: []json.Object,
	i: int,
	g: Guard,
	tick, watch, saved, requested, limit, sampled, compared: i64,
	claims, shutdowns, stage, cleanups, http: int,
	due, pending, admitted, won, bad: bool,
	handoff, timeout_phase: string,
	conn: Conn,
}

@(private = "file")
arbitration_compare :: proc(r: ^Arbitration_Replay) {
	row := r.rows[r.i]
	for field in ([?]struct{key: string, value: i64}{
		{"tick", r.tick}, {"active", guard_snapshot(&r.g)}, {"watch", r.watch}, {"saved", r.saved},
		{"requested", r.requested}, {"limit", r.limit}, {"sampled", r.sampled}, {"compared", r.compared},
		{"claims", i64(r.claims)}, {"shutdowns", i64(r.shutdowns)}, {"stage", i64(r.stage)},
		{"cleanups", i64(r.cleanups)}, {"http", i64(r.http)},
	}) {
		want := fixture_number(row, field.key)
		if want != field.value {
			testing.expectf(r.t, false, "%s.itf.json row %d %s: expected %d, observed %d",
				r.name, r.i, field.key, want, field.value)
			r.bad = true
			return
		}
	}
	for field in ([?]struct{key: string, value: bool}{
		{"due", r.due}, {"pending", r.pending}, {"admitted", r.admitted}, {"won", r.won},
		{"published", sync.atomic_load(&r.g.fired) != 0},
	}) {
		want, ok := itf_bool(row[field.key])
		if !ok || want != field.value {
			testing.expectf(r.t, false, "%s.itf.json row %d %s: expected %v, observed %v",
				r.name, r.i, field.key, want, field.value)
			r.bad = true
			return
		}
	}
	for field in ([?]struct{key, value: string}{{"handoff", r.handoff}, {"timeoutPhase", r.timeout_phase}}) {
		if fixture_text(row, field.key) != field.value {
			testing.expectf(r.t, false, "%s.itf.json row %d %s diverged", r.name, r.i, field.key)
			r.bad = true
			return
		}
	}
}

@(private = "file")
arbitration_op :: proc(r: ^Arbitration_Replay) -> string {
	if r.i + 1 >= len(r.rows) { return "" }
	return fixture_text(r.rows[r.i + 1], "op")
}

@(private = "file")
arbitration_take :: proc(r: ^Arbitration_Replay, op: string) -> bool {
	if r.bad { return false }
	if arbitration_op(r) != op {
		testing.expectf(r.t, false, "%s.itf.json row %d expected native %s, got %s",
			r.name, r.i + 1, op, arbitration_op(r))
		r.bad = true
		return false
	}
	r.i += 1
	return true
}

@(private = "file")
arbitration_aux :: proc(r: ^Arbitration_Replay) -> bool {
	op := arbitration_op(r)
	switch op {
	case "advance", "snapshot", "sampleDue", "claimCAS", "publish", "shutdown":
	case: return false
	}
	if !arbitration_take(r, op) { return false }
	switch op {
	case "advance":
		tick := fixture_number(r.rows[r.i], "tick")
		if tick <= r.tick {
			testing.expectf(r.t, false, "%s.itf.json row %d invalid advance", r.name, r.i)
			r.bad = true
			return false
		}
		r.tick = tick
	case "snapshot":
		r.watch = guard_snapshot(&r.g)
	case "sampleDue":
		r.due = guard_due(r.watch, r.tick)
	case "claimCAS":
		if !r.due {
			testing.expectf(r.t, false, "%s.itf.json row %d claim without due sample", r.name, r.i)
			r.bad = true
			return false
		}
		r.compared, r.won = guard_compare(&r.g, r.watch, -1)
		if r.won { r.claims += 1 }
		r.due = false
	case "publish":
		guard_publish(&r.g)
	case "shutdown":
		guard_shutdown(&r.g, r, proc(user: rawptr, _: net.TCP_Socket) {
			(^Arbitration_Replay)(user).shutdowns += 1
		})
	}
	arbitration_compare(r)
	return !r.bad
}

@(private = "file")
arbitration_arm :: proc(r: ^Arbitration_Replay, deadline: i64) {
	if !arbitration_take(r, "beginArm") { return }
	r.saved = guard_snapshot(&r.g)
	r.requested = deadline
	arbitration_compare(r)
	for arbitration_aux(r) {}
	if !arbitration_take(r, "armCAS") { return }
	r.compared, r.won = guard_compare(&r.g, r.saved, deadline)
	r.requested = -1
	if r.stage == 2 { r.stage = 3 }
	arbitration_compare(r)
}

@(private = "file")
arbitration_admit :: proc(r: ^Arbitration_Replay, conn: ^Conn, deadline: i64) -> bool {
	for arbitration_aux(r) {}
	if !arbitration_take(r, "sampleAdmission") { return false }
	r.sampled = conn_now(conn)
	r.limit = deadline
	r.pending = true
	arbitration_compare(r)
	for arbitration_aux(r) {}
	if !arbitration_take(r, "observeClaim") { return false }
	r.admitted = !expired_at(conn, r.sampled, deadline)
	r.pending = false
	return r.admitted
}

@(private = "file")
arbitration_handoff :: proc(r: ^Arbitration_Replay) {
	if !arbitration_take(r, "startHandoff") { return }
	r.handoff = fixture_text(r.rows[r.i], "handoff")
	phase: Phase = .Dial
	switch r.handoff {
	case "Dial":
	case "Handshake": phase = .Handshake
	case:
		testing.expectf(r.t, false, "%s.itf.json row %d invalid handoff phase", r.name, r.i)
		r.bad = true
		return
	}
	r.stage = 1
	arbitration_compare(r)
	conn, err, got_phase := dial_handoff(r.conn, 0, 10, 19, phase, proc(conn: ^Conn, cutoff: i64) -> bool {
		r := (^Arbitration_Replay)(conn.user)
		return !arbitration_admit(r, conn, cutoff)
	})
	if r.bad { return }
	if err == .Timeout && conn.user == nil {
		r.stage = 5
		r.timeout_phase = fmt.tprintf("%v", got_phase)
	} else if err == .None && conn.user != nil {
		r.stage = 4
		r.conn = conn
	} else {
		testing.expectf(r.t, false, "%s.itf.json unexpected native handoff result", r.name)
		r.bad = true
		return
	}
	arbitration_compare(r)
	if arbitration_op(r) == "httpDispatch" && arbitration_take(r, "httpDispatch") {
		if !testing.expect_value(r.t, write_all(&r.conn, transmute([]u8)string("G"), 19), Error.None) {
			r.bad = true
			return
		}
		arbitration_compare(r)
	}
	if r.stage == 4 { r.conn.close(r.conn.user) }
}

@(private = "file")
arbitration_replay :: proc(t: ^testing.T, directory, name, schedule: string) -> bool {
	data, read_error := os.read_entire_file(fmt.tprintf("%s/%s.itf.json", directory, name), context.allocator)
	if !testing.expectf(t, read_error == nil, "cannot read %s.itf.json", name) { return false }
	defer delete(data)
	doc, parse_error := json.parse(data, parse_integers = true)
	if !testing.expectf(t, parse_error == nil, "invalid JSON in %s.itf.json", name) { return false }
	defer json.destroy_value(doc)
	root, root_ok := doc.(json.Object)
	states, states_ok := root["states"].(json.Array)
	ops := strings.split(schedule, " ", context.temp_allocator)
	if !testing.expectf(t, root_ok && states_ok && len(states) == len(ops),
		"%s.itf.json incomplete or oversized schedule", name) { return false }
	rows := make([]json.Object, len(states), context.temp_allocator)
	for i in 0 ..< len(ops) {
		object, object_ok := states[i].(json.Object)
		row, row_ok := object["g"].(json.Object)
		if !testing.expectf(t, object_ok && row_ok && fixture_text(row, "op") == ops[i],
			"%s.itf.json row %d expected %s", name, i, ops[i]) { return false }
		rows[i] = row
	}
	r := Arbitration_Replay{t = t, name = name, rows = rows, tick = 9,
		watch = -1, saved = -1, requested = -1, compared = -1}
	sync.atomic_store(&r.g.deadline, 10)
	r.conn = {
		user = &r,
		now = proc(user: rawptr) -> i64 { return (^Arbitration_Replay)(user).tick },
		fired = proc(user: rawptr) -> bool { return guard_fired(&(^Arbitration_Replay)(user).g) },
		set_deadline = proc(user: rawptr, deadline: i64) {
			r := (^Arbitration_Replay)(user)
			if r.stage == 4 {
				guard_set_deadline(&r.g, deadline)
				return
			}
			r.stage = 2
			arbitration_compare(r)
			for arbitration_aux(r) {}
			arbitration_arm(r, deadline)
		},
		close = proc(user: rawptr) { (^Arbitration_Replay)(user).cleanups += 1 },
		write = proc(user: rawptr, buf: []u8) -> (int, Io_Status) {
			(^Arbitration_Replay)(user).http += 1
			return len(buf), .Ok
		},
	}
	arbitration_compare(&r)
	for !r.bad && r.i + 1 < len(r.rows) {
		if arbitration_aux(&r) { continue }
		if r.bad { break }
		next := r.rows[r.i + 1]
		switch arbitration_op(&r) {
		case "startHandoff":
			arbitration_handoff(&r)
		case "sampleAdmission":
			arbitration_admit(&r, &r.conn, fixture_number(next, "limit"))
			if !r.bad { arbitration_compare(&r) }
		case "beginArm":
			arbitration_arm(&r, fixture_number(next, "requested"))
		case:
			testing.expectf(t, false, "%s.itf.json row %d not consumed", name, r.i + 1)
			return false
		}
	}
	return !r.bad
}

@(private = "file")
arbitration_replay_all :: proc(t: ^testing.T) {
	directory, set := os.lookup_env("HTTP_ARBITRATION_ITF_DIR", context.temp_allocator)
	if !testing.expect(t, set && directory != "") { return }
	for c in ARBITRATION_CASES {
		if !arbitration_replay(t, directory, c.name, c.schedule) { return }
		fmt.println("arbitration replay complete", c.name)
	}
}

when #config(HTTP_ARBITRATION_ITF, false) {
	@(test)
	test_deadline_arbitration_itf :: proc(t: ^testing.T) { arbitration_replay_all(t) }
}

@(test)
test_dial_dns_and_setup_respect_the_same_cutoff :: proc(t: ^testing.T) {
	Script :: struct {
		t: ^testing.T,
		tick: i64,
		v4_tick, v6_tick, setup_tick: i64,
		calls4, calls6, connects, setups, spawns, closes: int,
		v4_ok, v6_ok, setup_ok: bool,
	}
	Cases :: struct {
		script: Script,
		err: Error,
		calls4, calls6, connects, setups, spawns: int,
	}
	for c in ([?]Cases{
        {{v4_tick = 11, v4_ok = true}, .Timeout, 1, 0, 0, 0, 0},
        {{v4_tick = 11}, .Timeout, 1, 0, 0, 0, 0},
        {{v4_tick = 9, v6_tick = 10, v6_ok = true}, .Timeout, 1, 1, 0, 0, 0},
        {{v4_tick = 9, v6_tick = 11}, .Timeout, 1, 1, 0, 0, 0},
		{{v4_tick = 10, v4_ok = true}, .Timeout, 1, 0, 0, 0, 0},
		{{v4_tick = 10}, .Timeout, 1, 0, 0, 0, 0},
		{{v4_tick = 9, v6_tick = 11, v6_ok = true}, .Timeout, 1, 1, 0, 0, 0},
		{{v4_tick = 9, v6_tick = 10}, .Timeout, 1, 1, 0, 0, 0},
		{{v4_tick = 9, v6_tick = 9}, .Resolution, 1, 1, 0, 0, 0},
		{{v4_tick = 8, v4_ok = true, setup_tick = 9}, .Connect, 1, 0, 1, 1, 0},
		{{v4_tick = 8, v4_ok = true, setup_tick = 10}, .Timeout, 1, 0, 1, 1, 0},
		{{v4_tick = 8, v4_ok = true, setup_tick = 11, setup_ok = true}, .Timeout, 1, 0, 1, 1, 0},
		{{v4_tick = 8, v4_ok = true, setup_tick = 9, setup_ok = true}, .Connect, 1, 0, 1, 1, 1},
		{{v4_tick = 8, v6_tick = 8, v6_ok = true, setup_tick = 9, setup_ok = true}, .Connect, 1, 1, 1, 1, 1},
	}) {
		s := c.script
		s.t = t
		req := new_request(.GET, "https://example.test/")
		req.limits.connect = 10
		req.limits.request = 20
		clock := Request_Clock{user = &s, now = proc(user: rawptr) -> i64 { return (^Script)(user).tick }}
		hooks := Dial_Hooks{
			user = &s,
			resolve4 = proc(user: rawptr, host: string) -> (net.Endpoint, net.Network_Error) {
				s := (^Script)(user)
				s.calls4 += 1
				s.tick = s.v4_tick
				testing.expect_value(s.t, host, "example.test")
				if s.v4_ok { return {address = net.IP4_Loopback}, nil }
				return {}, net.Resolve_Error.Unable_To_Resolve
			},
			resolve6 = proc(user: rawptr, host: string) -> (net.Endpoint, net.Network_Error) {
				s := (^Script)(user)
				s.calls6 += 1
				s.tick = s.v6_tick
				testing.expect_value(s.t, host, "example.test")
				testing.expect_value(s.t, s.calls4, 1)
				if s.v6_ok { return {address = net.IP6_Loopback}, nil }
				return {}, net.Resolve_Error.Unable_To_Resolve
			},
			connect = proc(user: rawptr, ep: net.Endpoint, cutoff: i64) -> (net.TCP_Socket, Error) {
				s := (^Script)(user)
				s.connects += 1
				testing.expect_value(s.t, int(ep.port), 443)
				testing.expect_value(s.t, cutoff, i64(10))
				testing.expect(s.t, ep.address == (s.v4_ok ? net.Address(net.IP4_Loopback) : net.Address(net.IP6_Loopback)))
				return net.TCP_Socket(123), .None
			},
			initial_timeout = proc(user: rawptr, c: ^Tcp_Conn, duration: time.Duration) -> bool {
				s := (^Script)(user)
				s.setups += 1
				testing.expect_value(s.t, int(c.sock), 123)
				testing.expect_value(s.t, duration, 2 * time.Nanosecond)
				s.tick = s.setup_tick
				return s.setup_ok
			},
			start_thread = proc(user: rawptr, g: ^Guard) -> ^thread.Thread {
				s := (^Script)(user)
				s.spawns += 1
				testing.expect(s.t, g.th == nil && !guard_fired(g))
				return nil
			},
			raw_close = proc(user: rawptr, c: ^Tcp_Conn) {
				s := (^Script)(user)
				s.closes += 1
				testing.expect(s.t, c.guard.th == nil && !guard_fired(&c.guard))
				testing.expect_value(s.t, int(c.sock), 123)
			},
		}
		resp, err := perform_at(req, net_dialer(), context.allocator, clock, {}, hooks)
		defer response_destroy(&resp)
		testing.expect_value(t, err, Failure{err = c.err, phase = .Dial})
		testing.expect(t, resp.body == nil && resp.count == 0)
		testing.expect(t, s.calls4 == c.calls4 && s.calls6 == c.calls6)
		testing.expect(t, s.connects == c.connects && s.setups == c.setups && s.spawns == c.spawns)
		testing.expect_value(t, s.closes, c.connects)
	}
	testing.expect_value(t, int(connect_poll_ms(0)), 0)
	testing.expect_value(t, int(connect_poll_ms(1)), 1)
	testing.expect_value(t, int(connect_poll_ms(1_000_000)), 1)
	testing.expect_value(t, int(connect_poll_ms(1_000_001)), 2)
	testing.expect_value(t, int(connect_poll_ms(100_000_000)), 100)
	testing.expect_value(t, int(connect_poll_ms(max(i64))), 100)
}

@(test)
test_dns_expiry_before_resolver_dispatch :: proc(t: ^testing.T) {
 Script :: struct { ticks: [3]i64, samples, calls4, calls6, connects: int }
 for ticks in ([?][3]i64{{10, 10, 10}, {11, 11, 11}, {9, 9, 10}}) {
  s := Script{ticks = ticks}
  target, err := parse_uri("https://example.test/", false)
  testing.expect_value(t, err, Error.None)
  _, result := dial_tcp(&target, 10, {user = &s, now = proc(u: rawptr) -> i64 {
   s := (^Script)(u)
   i := min(s.samples, 2)
   s.samples += 1
   return s.ticks[i]
  }}, {
   user = &s,
   resolve4 = proc(u: rawptr, _: string) -> (net.Endpoint, net.Network_Error) {
    (^Script)(u).calls4 += 1
    return {}, net.Resolve_Error.Unable_To_Resolve
   },
   resolve6 = proc(u: rawptr, _: string) -> (net.Endpoint, net.Network_Error) {
    (^Script)(u).calls6 += 1
    return {}, net.Resolve_Error.Unable_To_Resolve
   },
   connect = proc(u: rawptr, _: net.Endpoint, _: i64) -> (net.TCP_Socket, Error) {
    (^Script)(u).connects += 1
    return {}, .Connect
   },
  })
  testing.expect_value(t, result, Error.Timeout)
  testing.expect_value(t, s.calls4, ticks[0] < 10 ? 1 : 0)
  testing.expect(t, s.calls6 == 0 && s.connects == 0)
 }
}

@(test)
test_peer_wait_rejects_stale_socketpair_budget :: proc(t: ^testing.T) {
	fds: [2]posix.FD
	ok := posix.socketpair(.UNIX, .STREAM, posix.Protocol(0), &fds) == .OK
	testing.expect(t, ok)
	if !ok { return }
	defer posix.close(fds[0])
	defer posix.close(fds[1])
	ok = net.set_blocking(net.TCP_Socket(fds[0]), false) == nil
	testing.expect(t, ok)
	if !ok { return }
	// The writable endpoint must not bypass an already exhausted budget.
	cutoff := time.tick_now()._nsec
	testing.expect(t, !peer_wait(fds[0], {.OUT}, cutoff, true))
	buf: [1]u8
	n, err := peer_recv(fds[0], buf[:], cutoff)
	testing.expect_value(t, n, -1)
	testing.expect_value(t, err, posix.Errno.ETIMEDOUT)
	// A silent receive gets only the remaining portion of the shared cutoff.
	cutoff = time.tick_now()._nsec + i64(250 * time.Millisecond)
	time.sleep(225 * time.Millisecond)
	started := time.tick_now()
	n, err = peer_recv(fds[0], buf[:], cutoff)
	elapsed := time.tick_since(started)
	testing.expect_value(t, n, -1)
	testing.expect_value(t, err, posix.Errno.ETIMEDOUT)
	testing.expect(t, elapsed < 150 * time.Millisecond)

	// Fill the outgoing queue while the other endpoint stays open and idle.
	fill: [65536]u8
	saturated := false
	for _ in 0 ..< 128 {
		count := posix.send(fds[0], &fill[0], uint(len(fill)), {.NOSIGNAL})
		if count < 0 {
			err = posix.errno()
			saturated = err == .EAGAIN || err == .EWOULDBLOCK
			break
		}
	}
	testing.expect(t, saturated)
	if !saturated { return }
	cutoff = time.tick_now()._nsec + i64(250 * time.Millisecond)
	time.sleep(225 * time.Millisecond)
	started = time.tick_now()
	testing.expect(t, !peer_wait(fds[0], {.OUT}, cutoff, true))
	testing.expect(t, time.tick_since(started) < 150 * time.Millisecond)
}

@(test)
test_peer_trickle_verdict_requires_closure_and_pacing :: proc(t: ^testing.T) {
	p := Peer{mode = .Trickle, paced = 2, client_closed = true}
	failure := Failure{err = .Timeout, phase = .Head}
	testing.expect(t, peer_accepts(&p, failure, .Head))
	p.client_closed = false
	testing.expect(t, !peer_accepts(&p, failure, .Head))
	p.client_closed = true
	p.paced = 1
	testing.expect(t, !peer_accepts(&p, failure, .Head))
	p.paced = 2
	testing.expect(t, !peer_accepts(&p, Failure{err = .Socket_Io, phase = .Head}, .Head))
	testing.expect(t, !peer_accepts(&p, failure, .Body))
	trailer := Failure{err = .Timeout, phase = .Body, committed = 1}
	testing.expect(t, peer_accepts(&p, trailer, .Body))
	trailer.committed = 0
	testing.expect(t, !peer_accepts(&p, trailer, .Body))
}

@(test)
test_peer_wait_resamples_after_empty_and_interrupted_polls :: proc(t: ^testing.T) {
	Script :: struct {
		t: ^testing.T,
		tick: i64,
		calls: int,
		events: posix.Poll_Event,
	}
	for events in ([]posix.Poll_Event{{.IN}, {.OUT}}) {
		s := Script{t = t, tick = 225_000_000, events = events}
		clock := Request_Clock{user = &s, now = proc(user: rawptr) -> i64 { return (^Script)(user).tick }}
		testing.expect(t, !peer_wait(17, events, 250_000_000, true, clock,
			proc(user: rawptr, pfd: ^posix.pollfd, ms: libc.int) -> (libc.int, posix.Errno) {
				s := (^Script)(user)
				i := s.calls
				s.calls += 1
				testing.expect_value(s.t, pfd.events, s.events)
				switch i {
				case 0:
					testing.expect_value(s.t, int(ms), 25)
					s.tick = 240_000_000
					return -1, .EINTR
				case 1:
					testing.expect_value(s.t, int(ms), 10)
					s.tick = 249_000_001
					return 0, posix.Errno(0)
				case 2:
					testing.expect_value(s.t, int(ms), 0)
					s.tick = 250_000_000
					pfd.revents = s.events
					return 1, posix.Errno(0)
				}
				testing.expect(s.t, false, "polled after cutoff")
				return -1, .EINVAL
			}))
		testing.expect_value(t, s.calls, 3)
	}
}

@(test)
test_literal_connect_checks_cutoff_after_socket_setup :: proc(t: ^testing.T) {
	Script :: struct {
		tick, setup_tick: i64,
		pending: bool,
		setup_calls, connects, polls, closes: int,
	}
	for authority in ([]string{"127.0.0.1:9", "[::1]:9"}) {
		target, parse_err := parse_uri(fmt.tprintf("https://%s/a", authority), false)
		testing.expect_value(t, parse_err, Error.None)
		for setup_tick in 9 ..= 11 {
			for pending in ([]bool{false, true}) {
				s := Script{setup_tick = i64(setup_tick), pending = pending}
				clock := Request_Clock{user = &s, now = proc(user: rawptr) -> i64 { return (^Script)(user).tick }}
				hooks := Dial_Hooks{
					user = &s,
					connect_ops = {
						setup = proc(user: rawptr, _: net.TCP_Socket) -> bool {
							s := (^Script)(user)
							s.setup_calls += 1
							s.tick = s.setup_tick
							return true
						},
						dispatch = proc(user: rawptr, _: posix.FD, _: ^posix.sockaddr_storage) -> posix.Errno {
							s := (^Script)(user)
							s.connects += 1
							if s.pending {
								s.tick = 10
								return .EINPROGRESS
							}
							return posix.Errno(0)
						},
						poll = proc(user: rawptr, _: ^posix.pollfd, _: libc.int) -> libc.int {
							(^Script)(user).polls += 1
							return -1
						},
						close = proc(user: rawptr, sock: net.TCP_Socket) {
							(^Script)(user).closes += 1
							net.close(sock)
						},
					},
				}
				sock, err := dial_tcp(&target, 10, clock, hooks)
				testing.expect_value(t, s.setup_calls, 1)
				testing.expect_value(t, s.connects, setup_tick == 9 ? 1 : 0)
				testing.expect_value(t, s.polls, 0)
				if setup_tick == 9 && !pending {
					testing.expect_value(t, err, Error.None)
					testing.expect_value(t, s.closes, 0)
					if err == .None { net.close(sock) }
				} else {
					testing.expect_value(t, err, Error.Timeout)
					testing.expect_value(t, int(sock), 0)
					testing.expect_value(t, s.closes, 1)
					if err == .None { net.close(sock) }
				}
			}
		}
	}
}

@(test)
test_failed_handshake_arbitrates_after_return :: proc(t: ^testing.T) {
	Case :: struct {
		tick: i64,
		claim, certificate: bool,
		want: Error,
	}
	Script :: struct {
		t: ^testing.T,
		c: Case,
		sock: net.TCP_Socket,
		tick: i64,
		handshakes, closes: int,
	}
	for c in ([]Case{
		{9, false, false, .Socket_Io}, {10, false, false, .Timeout},
		{11, false, false, .Timeout}, {9, true, false, .Timeout},
		{9, false, true, .Tls_Validation}, {10, false, true, .Tls_Validation},
	}) {
		fds: [2]posix.FD
		ok := posix.socketpair(.UNIX, .STREAM, posix.Protocol(0), &fds) == .OK
		testing.expect(t, ok)
		if !ok { return }
		defer posix.close(fds[1])
		s := Script{t = t, c = c, sock = net.TCP_Socket(fds[0])}
		clock := Request_Clock{user = &s, now = proc(user: rawptr) -> i64 { return (^Script)(user).tick }}
		req := plain_req()
		req.uri = "https://127.0.0.1:9/obj"
		req.limits.connect = 10 * time.Nanosecond
		hooks := Dial_Hooks{
			user = &s,
			connect = proc(user: rawptr, _: net.Endpoint, _: i64) -> (net.TCP_Socket, Error) {
				return (^Script)(user).sock, .None
			},
			initial_timeout = proc(_: rawptr, _: ^Tcp_Conn, _: time.Duration) -> bool { return true },
			start_thread = proc(_: rawptr, g: ^Guard) -> ^thread.Thread {
				return thread.create_and_start_with_data(g, proc(data: rawptr) {
					g := (^Guard)(data)
					for sync.atomic_load(&g.stop) == 0 { time.sleep(100 * time.Microsecond) }
				})
			},
			handshake = proc(user: rawptr, tc: ^Tls_Conn, _: ^Target, _: ^cert_store.Store) -> tls.Error {
				s := (^Script)(user)
				s.handshakes += 1
				s.tick = s.c.tick
				if s.c.claim { testing.expect(s.t, guard_cas(&tc.tcp.guard, 10, -1)) }
				if s.c.certificate { return tls.Protocol_Error.Bad_Certificate }
				return net.TCP_Recv_Error.Connection_Closed
			},
			raw_close = proc(user: rawptr, tcp: ^Tcp_Conn) {
				s := (^Script)(user)
				s.closes += 1
				testing.expect(s.t, tcp.guard.th == nil && sync.atomic_load(&tcp.guard.stop) == 1)
				testing.expect_value(s.t, tcp.guard.fired, u32(0))
				testing.expect(s.t, posix.close(posix.FD(tcp.sock)) == .OK)
			},
		}
		resp, fail := perform_at(req, net_dialer(), context.allocator, clock, {}, hooks)
		defer response_destroy(&resp)
		testing.expect_value(t, s.handshakes, 1)
		testing.expect_value(t, s.closes, 1)
		if s.closes == 0 { posix.close(fds[0]) }
		testing.expect_value(t, fail, Failure{err = c.want, phase = .Handshake})
		testing.expect(t, resp.body == nil && resp.head.status == 0 && resp.count == 0)
	}
}

@(test)
test_head_trickle_optional_epipe_requires_timely_closure :: proc(t: ^testing.T) {
	Script :: struct { reads: int, tick: i64, late: bool, result: posix.Errno, extra: bool }
	cutoff :: 500 * i64(time.Millisecond)
	for result in ([]posix.Errno{posix.Errno(0), .ECONNRESET, .ETIMEDOUT, .EINVAL}) {
		for late in ([]bool{false, true}) {
			s := Script{late = late, result = result, extra = result == .EINVAL}
			p := Peer{mode = .Trickle, response = transmute([]u8)string(HEAD_TRICKLE_WIRE),
				chunk = 1, prompt = 1, required = 3, cutoff = cutoff}
			peer_response(&p, {
				user = &s,
				now = proc(user: rawptr) -> i64 { return (^Script)(user).tick },
				sleep = proc(user: rawptr, d: time.Duration) { (^Script)(user).tick += i64(d) },
				send = proc(user: rawptr, _: []u8, _: i64) -> (int, posix.Errno) {
					if (^Script)(user).tick == 300 * i64(time.Millisecond) { return -1, .EPIPE }
					return 1, posix.Errno(0)
				},
				recv = proc(user: rawptr, _: []u8, deadline: i64) -> (int, posix.Errno) {
					s := (^Script)(user)
					s.reads += 1
					if s.extra { return 1, posix.Errno(0) }
					if s.reads == 1 { return -1, .EAGAIN }
					if s.late { s.tick = deadline }
					return s.result == posix.Errno(0) ? 0 : -1, s.result
				},
			})
			testing.expect_value(t, p.sent, 10)
			testing.expect_value(t, p.paced, 9)
			testing.expect_value(t, p.send_calls, 11)
			testing.expect_value(t, p.closure_reads, s.extra ? 1 : 2)
			want := !late && (result == posix.Errno(0) || result == .ECONNRESET)
			testing.expect_value(t, p.client_closed, want)
			testing.expect_value(t, peer_accepts(&p, {err = .Timeout, phase = .Head}, .Head), want)
		}
	}
}

@(test)
test_head_trickle_write_poll_failure_does_not_admit_receive :: proc(t: ^testing.T) {
	Script :: struct { tick: i64, polls: int, reads: int, closed: bool }
	for closed in ([]bool{true, false}) {
		s := Script{closed = closed}
		p := Peer{mode = .Trickle, response = transmute([]u8)string(HEAD_TRICKLE_WIRE),
			chunk = 1, prompt = 1, required = 3, cutoff = 500 * i64(time.Millisecond)}
		peer_response(&p, {
			user = &s,
			now = proc(user: rawptr) -> i64 { return (^Script)(user).tick },
			sleep = proc(user: rawptr, d: time.Duration) { (^Script)(user).tick += i64(d) },
			wait_write = proc(user: rawptr, _: i64) -> bool {
				s := (^Script)(user); s.polls += 1; return s.polls <= 3
			},
			send = proc(_: rawptr, _: []u8, _: i64) -> (int, posix.Errno) { return 1, posix.Errno(0) },
			recv = proc(user: rawptr, _: []u8, _: i64) -> (int, posix.Errno) {
				s := (^Script)(user); s.reads += 1
				return s.closed ? 0 : -1, s.closed ? posix.Errno(0) : .ETIMEDOUT
			},
		})
		testing.expect_value(t, s.reads, 0)
		testing.expect(t, !p.client_closed)
	}
}

@(test)
test_peer_abortive_close_keeps_absolute_cutoff :: proc(t: ^testing.T) {
	Script :: struct { tick, linger_tick, close_tick: i64, linger_ok: bool, setups, closes: int }
	for c in ([]struct{start, armed, closed: i64, ok: bool, setups, closes: int, accepted: bool}{
		{9, 9, 9, true, 1, 1, true},
		{10, 10, 10, true, 0, 0, false},
		{9, 10, 10, true, 1, 0, false},
		{9, 9, 9, false, 1, 0, false},
		{9, 9, 10, true, 1, 1, false},
	}) {
		s := Script{tick = c.start, linger_tick = c.armed, close_tick = c.closed, linger_ok = c.ok}
		p := Peer{mode = .Reset, cutoff = 10}
		owned := true
		peer_abort(&p, 17, &owned, {user = &s, now = proc(user: rawptr) -> i64 { return (^Script)(user).tick }},
			proc(user: rawptr, _: posix.FD) -> bool {
				s := (^Script)(user)
				s.setups += 1
				s.tick = s.linger_tick
				return s.linger_ok
			},
			proc(user: rawptr, _: posix.FD) -> bool {
				s := (^Script)(user)
				s.closes += 1
				s.tick = s.close_tick
				return true
			})
		testing.expect_value(t, s.setups, c.setups)
		testing.expect_value(t, s.closes, c.closes)
		testing.expect_value(t, owned, c.closes == 0)
		testing.expect(t, !p.client_closed)
		testing.expect_value(t, p.reset_armed, c.accepted)
	}
}

@(private = "file")
Peer_Retry_Script :: struct {
	t: ^testing.T,
	tick: i64,
	polls, calls: int,
	events: posix.Poll_Event,
}

@(private = "file")
peer_retry_now :: proc(user: rawptr) -> i64 { return (^Peer_Retry_Script)(user).tick }

@(private = "file")
peer_retry_poll :: proc(user: rawptr, pfd: ^posix.pollfd, ms: libc.int) -> (libc.int, posix.Errno) {
	s := (^Peer_Retry_Script)(user)
	s.polls += 1
	testing.expect_value(s.t, pfd.events, s.events)
	switch s.polls {
	case 1:
		testing.expect_value(s.t, int(ms), 25)
		pfd.revents = s.events
		return 1, posix.Errno(0)
	case 2:
		testing.expect_value(s.t, int(ms), 12)
		s.tick = 245_000_000
		return -1, .EINTR
	case 3:
		testing.expect_value(s.t, int(ms), 5)
		s.tick = 250_000_000
		pfd.revents = s.events
		return 1, posix.Errno(0)
	}
	testing.expect(s.t, false, "poll after cutoff")
	return -1, .EINVAL
}

@(private = "file")
peer_retry_would_block :: proc(user: rawptr, _: posix.FD, _: []u8) -> (int, posix.Errno) {
	s := (^Peer_Retry_Script)(user)
	s.calls += 1
	s.tick = 238_000_000
	return -1, .EAGAIN
}

@(test)
test_peer_stale_readiness_repolls_at_remaining_budget :: proc(t: ^testing.T) {
	for events in ([]posix.Poll_Event{{.IN}, {.OUT}}) {
		s := Peer_Retry_Script{t = t, events = events, tick = 225_000_000}
		p := Peer{mode = .Reply, response = transmute([]u8)string("A"), required = 1,
			chunk = 1, cutoff = 250_000_000}
		ops := Peer_Wire_Ops{user = &s, now = peer_retry_now}
		if .IN in events {
			ops.send = proc(_: rawptr, _: []u8, _: i64) -> (int, posix.Errno) { return 1, posix.Errno(0) }
			ops.recv = proc(u: rawptr, b: []u8, cutoff: i64) -> (int, posix.Errno) {
				return peer_recv(17, b, cutoff, {user = u, now = peer_retry_now}, peer_retry_poll, peer_retry_would_block)
			}
		} else {
			ops.wait_write = proc(u: rawptr, cutoff: i64) -> bool {
				return peer_wait(17, {.OUT}, cutoff, true, {user = u, now = peer_retry_now}, peer_retry_poll)
			}
			ops.send = proc(u: rawptr, b: []u8, _: i64) -> (int, posix.Errno) {
				return peer_retry_would_block(u, 17, b)
			}
		}
		peer_response(&p, ops)
		testing.expect_value(t, s.polls, 3)
		testing.expect_value(t, s.calls, 1)
		testing.expect_value(t, p.sent, .IN in events ? 1 : 0)
		testing.expect(t, !p.client_closed)
		testing.expect_value(t, p.terminal, "failed")
	}
}

@(private = "file")
Parked_Watcher :: struct {
	t: ^testing.T,
	sock: posix.FD,
	guard: ^Guard,
	tick: i64,
	parked, release, did_shutdown, missed_gate: u32,
	claim_first: bool,
	starts, closes, joins, handshakes: int,
}

@(private = "file")
await_watcher :: proc(flag: ^u32) -> bool {
	started := time.tick_now()
	for sync.atomic_load(flag) == 0 {
		if time.tick_since(started) >= time.Second { return false }
		time.sleep(time.Millisecond)
	}
	return true
}

@(test)
test_connected_watcher_startup_expiry_and_claim :: proc(t: ^testing.T) {
	for secure in ([]bool{false, true}) {
		for claim_first in ([]bool{false, true}) {
			fds: [2]posix.FD
			if !testing.expect(t, posix.socketpair(.UNIX, .STREAM, posix.Protocol(0), &fds) == .OK) { return }
			defer posix.close(fds[1])
			s := Parked_Watcher{t = t, sock = fds[0], claim_first = claim_first}
			defer if s.closes == 0 { posix.close(fds[0]) }
			clock := Request_Clock{user = &s, now = proc(u: rawptr) -> i64 {
				return sync.atomic_load(&(^Parked_Watcher)(u).tick)
			}}
			req := new_request(.GET, secure ? "https://127.0.0.1/" : "http://127.0.0.1/")
			req.allow_plain = true
			req.limits.connect, req.limits.request = 10, 20
			resp, fail := perform_at(req, net_dialer(), context.allocator, clock, {}, {
				user = &s,
				connect = proc(u: rawptr, _: net.Endpoint, _: i64) -> (net.TCP_Socket, Error) {
					s := (^Parked_Watcher)(u)
					sync.atomic_store(&s.tick, 9)
					return net.TCP_Socket(s.sock), .None
				},
				connected_peer = proc(_: rawptr, _: net.TCP_Socket) -> bool { return true },
				initial_timeout = proc(u: rawptr, _: ^Tcp_Conn, d: time.Duration) -> bool {
					testing.expect_value((^Parked_Watcher)(u).t, d, time.Duration(1))
					return true
				},
				start_thread = proc(u: rawptr, g: ^Guard) -> ^thread.Thread {
					s := (^Parked_Watcher)(u)
					s.starts += 1
					s.guard = g
					th := thread.create_and_start_with_data(s, proc(data: rawptr) {
						s := (^Parked_Watcher)(data)
						sync.atomic_store(&s.parked, 1)
						if !await_watcher(&s.release) {
							sync.atomic_store(&s.missed_gate, 1)
							return
						}
						guard_main(s.guard)
					})
					if th == nil { return nil }
					testing.expect(s.t, await_watcher(&s.parked))
					sync.atomic_store(&s.tick, 10)
					if s.claim_first {
						sync.atomic_store(&s.release, 1)
						testing.expect(s.t, await_watcher(&s.did_shutdown))
					}
					return th
				},
				shutdown = proc(u: rawptr, sock: net.TCP_Socket) {
					net.shutdown(sock, .Both)
					sync.atomic_add(&(^Parked_Watcher)(u).did_shutdown, 1)
				},
				before_join = proc(u: rawptr, g: ^Guard) {
					s := (^Parked_Watcher)(u)
					s.joins += 1
					testing.expect_value(s.t, sync.atomic_load(&g.stop), u32(1))
					testing.expect_value(s.t, guard_fired(g), s.claim_first)
					sync.atomic_store(&s.release, 1)
				},
				raw_close = proc(u: rawptr, c: ^Tcp_Conn) {
					s := (^Parked_Watcher)(u)
					s.closes += 1
					testing.expect(s.t, c.guard.th == nil)
					testing.expect_value(s.t, guard_snapshot(&c.guard), s.claim_first ? i64(-1) : 10)
					net.close(c.sock)
				},
				handshake = proc(u: rawptr, _: ^Tls_Conn, _: ^Target, _: ^cert_store.Store) -> tls.Error {
					(^Parked_Watcher)(u).handshakes += 1
					return tls.Protocol_Error.Bad_Certificate
				},
			})
			defer response_destroy(&resp)
			testing.expect_value(t, fail, Failure{err = .Timeout, phase = .Dial})
			testing.expect(t, resp.body == nil && resp.head.status == 0 && resp.count == 0)
			testing.expect(t, s.starts == 1 && s.joins == 1 && s.closes == 1 && s.handshakes == 0)
			testing.expect_value(t, s.did_shutdown, claim_first ? u32(1) : 0)
			testing.expect_value(t, s.missed_gate, u32(0))
		}
	}
}

@(test)
test_builtin_handoff_transfers_only_timely_transports :: proc(t: ^testing.T) {
	Script :: struct {
		t: ^testing.T,
		tick, finish: i64,
		fd: posix.FD,
		guard: ^Guard,
		claim, claimed: bool,
		starts, wraps, tls_closes, raw_closes, arms, post_arm_samples: int,
	}
	for secure in ([]bool{false, true}) {
		for finish in ([]i64{8, 9, 10, 11, 20}) {
			fds: [2]posix.FD
			if !testing.expect(t, posix.socketpair(.UNIX, .STREAM, posix.Protocol(0), &fds) == .OK) { return }
			defer posix.close(fds[1])
			s := Script{t = t, fd = fds[0], finish = finish, claim = finish == 8}
			defer if s.raw_closes == 0 { posix.close(fds[0]) }
			wire := "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"
			if !testing.expect(t, posix.send(fds[1], raw_data(wire), uint(len(wire)), {.NOSIGNAL}) == len(wire)) { return }
			testing.expect(t, net.set_blocking(net.TCP_Socket(fds[1]), false) == nil)
			req := new_request(.GET, secure ? "https://127.0.0.1/" : "http://127.0.0.1/")
			req.allow_plain = true
			req.limits.connect, req.limits.request, req.limits.idle = 10, 20, 100
			clock := Request_Clock{user = &s, now = proc(u: rawptr) -> i64 {
				s := (^Script)(u)
				if s.claim && !s.claimed && s.arms == 1 {
					sampled := s.tick
					// Advance the watcher after the handoff's clock sample
					// and leave its claim unpublished for the guard check.
					s.claimed = true
					s.tick = 20
					assert(guard_cas(s.guard, 20, -1))
					assert(sync.atomic_load(&s.guard.fired) == 0)
					return sampled
				}
				if s.finish == 20 && s.arms == 1 {
					s.post_arm_samples += 1
					if s.post_arm_samples == 2 { s.tick = 20 }
				}
				return s.tick
			}}
			resp, fail := perform_at(req, net_dialer(), context.allocator, clock, {}, {
				user = &s,
				connect = proc(u: rawptr, _: net.Endpoint, _: i64) -> (net.TCP_Socket, Error) {
					s := (^Script)(u)
					s.tick = 9
					return net.TCP_Socket(s.fd), .None
				},
				connected_peer = proc(_: rawptr, _: net.TCP_Socket) -> bool { return true },
				initial_timeout = proc(_: rawptr, _: ^Tcp_Conn, _: time.Duration) -> bool { return true },
				start_thread = proc(u: rawptr, g: ^Guard) -> ^thread.Thread {
					(^Script)(u).starts += 1
					(^Script)(u).guard = g
					return thread.create_and_start_with_data(nil, proc(_: rawptr) {})
				},
				wrap_tls = proc(c: ^Tcp_Conn, _: ^Target, _: ^cert_store.Store, _: i64) -> (Conn, Error) {
					(^Script)(c.hooks.user).wraps += 1
					candidate := tcp_conn(c)
					candidate.close = proc(u: rawptr) {
						c := (^Tcp_Conn)(u)
						(^Script)(c.hooks.user).tls_closes += 1
						tcp_close(c)
					}
					return candidate, .None
				},
				after_handoff_arm = proc(u: rawptr, candidate: ^Conn) {
					s := (^Script)(u)
					s.arms += 1
					c := (^Tcp_Conn)(candidate.user)
					testing.expect_value(s.t, candidate.start.?, i64(0))
					testing.expect_value(s.t, guard_snapshot(&c.guard), i64(20))
					if !s.claim && s.finish != 20 { s.tick = s.finish }
					if s.finish == 10 {
						// The pending watcher still holds the connect cutoff.
						testing.expect(s.t, !guard_cas(&c.guard, 10, -1))
					}
				},
				raw_close = proc(u: rawptr, c: ^Tcp_Conn) {
					s := (^Script)(u)
					s.raw_closes += 1
					testing.expect(s.t, c.guard.th == nil && guard_fired(&c.guard) == s.claim)
					testing.expect_value(s.t, sync.atomic_load(&c.guard.fired), u32(0))
					net.close(c.sock)
				},
			})
			defer response_destroy(&resp)
			testing.expect(t, s.starts == 1 && s.arms == 1 && s.raw_closes == 1)
			testing.expect_value(t, s.wraps, secure ? 1 : 0)
			testing.expect_value(t, s.tls_closes, secure ? 1 : 0)
			buf: [512]u8
			n := posix.recv(fds[1], raw_data(buf[:]), uint(len(buf)), {})
			if finish == 9 {
				testing.expect_value(t, fail.err, Error.None)
				testing.expect_value(t, string(resp.body), "A")
				if testing.expect(t, n > 0) { testing.expect(t, strings.has_prefix(string(buf[:n]), "GET / HTTP/1.1")) }
			} else {
				testing.expect_value(t, fail, Failure{err = .Timeout, phase = finish == 20 ? .Send : secure ? .Handshake : .Dial})
				testing.expect(t, resp.body == nil && resp.head.status == 0 && resp.count == 0)
				testing.expect(t, n <= 0, "late handoff sent HTTP bytes")
			}
		}
	}
}

@(test)
test_head_trickle_closure_requires_optional_send :: proc(t: ^testing.T) {
	Script :: struct {
		t: ^testing.T,
		tick: i64,
		sends, write_polls, read_polls, reads: int,
		send_error, read_error: posix.Errno,
	}
	for send_error in ([]posix.Errno{.EPIPE, .ECONNRESET}) {
		for read_error in ([]posix.Errno{posix.Errno(0), .ECONNRESET, .EINVAL}) {
			s := Script{t = t, send_error = send_error, read_error = read_error}
			p := Peer{mode = .Trickle, response = transmute([]u8)string(HEAD_TRICKLE_WIRE), chunk = 1, prompt = 1, required = 3, cutoff = 500 * i64(time.Millisecond)}
			peer_response(&p, {
				user = &s,
				now = proc(u: rawptr) -> i64 { return (^Script)(u).tick },
				sleep = proc(u: rawptr, d: time.Duration) { (^Script)(u).tick += i64(d) },
				wait_write = proc(u: rawptr, _: i64) -> bool {
					(^Script)(u).write_polls += 1
					return true
				},
				send = proc(u: rawptr, _: []u8, _: i64) -> (int, posix.Errno) {
					s := (^Script)(u)
					testing.expect_value(s.t, s.write_polls, s.sends + 1)
					s.sends += 1
					if s.sends == 5 { return -1, s.send_error }
					return 1, posix.Errno(0)
				},
				recv = proc(u: rawptr, buf: []u8, cutoff: i64) -> (int, posix.Errno) {
					return peer_recv(17, buf, cutoff, {
						user = u,
						now = proc(u: rawptr) -> i64 { return (^Script)(u).tick },
					}, proc(u: rawptr, fd: ^posix.pollfd, _: libc.int) -> (libc.int, posix.Errno) {
						s := (^Script)(u)
						testing.expect_value(s.t, s.sends, 5)
						testing.expect_value(s.t, fd.events, posix.Poll_Event{.IN})
						s.read_polls += 1
						fd.revents = {.HUP}
						return 1, posix.Errno(0)
					}, proc(u: rawptr, _: posix.FD, _: []u8) -> (int, posix.Errno) {
						s := (^Script)(u)
						testing.expect_value(s.t, s.read_polls, s.reads + 1)
						s.reads += 1
						return s.read_error == posix.Errno(0) ? 0 : -1, s.read_error
					})
				},
			})
			testing.expect_value(t, s.write_polls, 5)
			testing.expect_value(t, s.sends, 5)
			testing.expect_value(t, s.read_polls, send_error == .EPIPE ? 1 : 0)
			testing.expect_value(t, s.reads, send_error == .EPIPE ? 1 : 0)
			testing.expect_value(t, p.closure_reads, s.reads)
			testing.expect_value(t, p.client_closed, send_error == .ECONNRESET || read_error != .EINVAL)
			testing.expect(t, p.sent < len(p.response))
		}
	}
}

@(test)
test_reset_worker_leaves_queued_upload_unread :: proc(t: ^testing.T) {
	Head :: "PUT /big HTTP/1.1\r\nContent-Length: 3145728\r\n\r\n"
	Script :: struct { wire: string, reads, lingers, closes: int }
	for complete in ([]bool{false, true}) {
		s := Script{wire = complete ? Head + "queued upload" : Head[:len(Head) - 1]}
		p := Peer{mode = .Reset, cutoff = 10}
		owned := true
		peer_reset_request(&p, 17, &owned, {user = &s, now = proc(_: rawptr) -> i64 { return 9 }},
			poll = proc(_: rawptr, fd: ^posix.pollfd, _: libc.int) -> (libc.int, posix.Errno) {
				fd.revents = {.IN}
				return 1, posix.Errno(0)
			},
			recv = proc(u: rawptr, _: posix.FD, buf: []u8) -> (int, posix.Errno) {
				s := (^Script)(u)
				assert(s.closes == 0 && len(buf) == 1)
				if s.reads == len(s.wire) { return 0, posix.Errno(0) }
				buf[0] = s.wire[s.reads]
				s.reads += 1
				return 1, posix.Errno(0)
			},
			linger = proc(u: rawptr, _: posix.FD) -> bool {
				(^Script)(u).lingers += 1
				return true
			},
			close = proc(u: rawptr, _: posix.FD) -> bool {
				s := (^Script)(u)
				assert(s.lingers == 1)
				s.closes += 1
				return true
			})
		testing.expect_value(t, string(peer_request(&p)), complete ? Head : s.wire)
		testing.expect_value(t, s.reads, complete ? len(Head) : len(s.wire))
		testing.expect_value(t, s.closes, complete ? 1 : 0)
		testing.expect_value(t, s.lingers, s.closes)
		testing.expect_value(t, p.reset_armed, complete)
		testing.expect_value(t, owned, !complete)
	}
}

@(test)
test_builtin_initial_timeout_setup_matrix :: proc(t: ^testing.T) {
	Script :: struct {
		t: ^testing.T,
		tick, entry, returned: i64,
		ok: bool,
		setups, options, starts, closes: int,
	}
	for secure in ([]bool{false, true}) {
		for outcome in ([?]struct{entry, returned: i64, ok: bool}{
			{8, 9, true}, {8, 9, false},
			{8, 10, true}, {8, 10, false},
			{8, 11, true}, {8, 11, false},
			{10, 10, false}, {11, 11, false},
		}) {
			s := Script{t = t, entry = outcome.entry, returned = outcome.returned, ok = outcome.ok}
			req := new_request(.GET, secure ? "https://127.0.0.1/" : "http://127.0.0.1/")
			req.allow_plain = true
			req.limits.connect, req.limits.request = 10, 20
			resp, fail := perform_at(req, net_dialer(), context.allocator,
				{user = &s, now = proc(u: rawptr) -> i64 { return (^Script)(u).tick }},
				{}, {
					user = &s,
					connect = proc(u: rawptr, _: net.Endpoint, _: i64) -> (net.TCP_Socket, Error) {
						s := (^Script)(u)
						s.tick = s.entry
						return 123, .None
					},
					connected_peer = proc(_: rawptr, _: net.TCP_Socket) -> bool { return true },
					initial_timeout = proc(u: rawptr, c: ^Tcp_Conn, d: time.Duration) -> bool {
						s := (^Script)(u)
						s.setups += 1
						testing.expect_value(s.t, d, 2 * time.Nanosecond)
						return tcp_set_timeout(c, d)
					},
					timeout_option = proc(u: rawptr, sock: net.TCP_Socket, opt: net.Socket_Option, d: time.Duration) -> bool {
						s := (^Script)(u)
						testing.expect_value(s.t, int(sock), 123)
						testing.expect_value(s.t, d, time.Microsecond)
						s.options += 1
						if s.options == 1 {
							testing.expect_value(s.t, opt, net.Socket_Option.Receive_Timeout)
							return true
						}
						testing.expect_value(s.t, opt, net.Socket_Option.Send_Timeout)
						s.tick = s.returned
						return s.ok
					},
					start_thread = proc(u: rawptr, _: ^Guard) -> ^thread.Thread {
						(^Script)(u).starts += 1
						return nil
					},
					raw_close = proc(u: rawptr, c: ^Tcp_Conn) {
						s := (^Script)(u)
						s.closes += 1
						testing.expect(s.t, c.guard.th == nil && !guard_fired(&c.guard))
					},
					wrap_tls = proc(_: ^Tcp_Conn, _: ^Target, _: ^cert_store.Store, _: i64) -> (Conn, Error) {
						panic("TLS wrapping after rejected setup")
					},
				})
			defer response_destroy(&resp)
			testing.expect_value(t, fail, Failure{err = outcome.returned >= 10 ? .Timeout : .Connect, phase = .Dial})
			testing.expect(t, resp.body == nil && resp.count == 0 && resp.head.status == 0)
			testing.expect_value(t, s.setups, outcome.entry < 10 ? 1 : 0)
			testing.expect_value(t, s.options, outcome.entry < 10 ? 2 : 0)
			testing.expect_value(t, s.starts, outcome.returned < 10 && outcome.ok ? 1 : 0)
			testing.expect_value(t, s.closes, 1)
		}
	}
}

@(test)
test_builtin_request_expires_during_head_allocation :: proc(t: ^testing.T) {
	Script :: struct { base: mem.Allocator, tick, expiry: i64, allocations, resolutions: int }
 for expiry in ([]i64{10, 11}) {
	s := Script{base = context.allocator, expiry = expiry}
	allocator := mem.Allocator{data = &s, procedure = proc(
		data: rawptr, mode: mem.Allocator_Mode, size, alignment: int,
		old: rawptr, old_size: int, loc := #caller_location,
	) -> ([]byte, mem.Allocator_Error) {
		s := (^Script)(data)
		if mode == .Alloc || mode == .Alloc_Non_Zeroed {
			s.allocations += 1
			s.tick = s.expiry
		}
		return s.base.procedure(s.base.data, mode, size, alignment, old, old_size, loc)
	}}
	req := new_request(.GET, "https://example.test/")
	req.limits.request = 10
	resp, fail := perform_at(req, net_dialer(), allocator,
		{user = &s, now = proc(u: rawptr) -> i64 { return (^Script)(u).tick }}, {}, {
			user = &s,
			resolve4 = proc(u: rawptr, _: string) -> (net.Endpoint, net.Network_Error) {
				(^Script)(u).resolutions += 1
				return {}, nil
			},
		})
	defer response_destroy(&resp)
	testing.expect(t, s.allocations > 0 && s.resolutions == 0)
	testing.expect_value(t, fail, Failure{err = .Timeout, phase = .Dial})
 }
}

@(test)
test_builtin_partially_spent_request_budget :: proc(t: ^testing.T) {
	Script :: struct { t: ^testing.T, base: mem.Allocator, tick, cutoff: i64, allocations, closes, arms, samples: int, fd: posix.FD }
	for connect in ([]i64{2, 20}) {
		fds: [2]posix.FD
		if !testing.expect(t, posix.socketpair(.UNIX, .STREAM, posix.Protocol(0), &fds) == .OK) { return }
		defer posix.close(fds[1])
		s := Script{t = t, base = context.allocator, tick = 100, fd = fds[0]}
		allocator := mem.Allocator{data = &s, procedure = proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
			s := (^Script)(data)
			if mode == .Alloc || mode == .Alloc_Non_Zeroed { s.allocations += 1; if s.arms == 0 { s.tick = 106 } }
			return s.base.procedure(s.base.data, mode, size, alignment, old, old_size, loc)
		}}
		req := new_request(.GET, "http://127.0.0.1/")
		req.allow_plain = true
		req.limits.connect, req.limits.request, req.limits.idle = time.Duration(connect), 10, 100
		resp, fail := perform_at(req, net_dialer(), allocator, {user = &s, now = proc(u: rawptr) -> i64 { s := (^Script)(u); if s.arms == 1 { s.samples += 1; if s.samples == 2 { s.tick = 110 } }; return s.tick }}, {}, {
			user = &s,
			connect = proc(u: rawptr, _: net.Endpoint, cutoff: i64) -> (net.TCP_Socket, Error) {
				s := (^Script)(u); s.cutoff = cutoff; return net.TCP_Socket(s.fd), .None
			},
			connected_peer = proc(_: rawptr, _: net.TCP_Socket) -> bool { return true },
			initial_timeout = proc(_: rawptr, _: ^Tcp_Conn, _: time.Duration) -> bool { return true },
			start_thread = proc(_: rawptr, _: ^Guard) -> ^thread.Thread { return thread.create_and_start_with_data(nil, proc(_: rawptr) {}) },
			after_handoff_arm = proc(u: rawptr, candidate: ^Conn) {
				s := (^Script)(u); s.arms += 1
				testing.expect_value(s.t, candidate.start.?, i64(100))
				testing.expect_value(s.t, guard_snapshot(&(^Tcp_Conn)(candidate.user).guard), i64(110))
			},
			raw_close = proc(u: rawptr, c: ^Tcp_Conn) { (^Script)(u).closes += 1; net.close(c.sock) },
		})
		defer response_destroy(&resp)
		testing.expect(t, s.allocations > 0 && s.arms == 1 && s.closes == 1)
		testing.expect_value(t, s.cutoff, connect == 2 ? i64(108) : i64(110))
		testing.expect_value(t, fail, Failure{err = .Timeout, phase = .Send})
		testing.expect(t, resp.body == nil && resp.count == 0 && resp.head.status == 0)
		buf: [1]u8
		testing.expect_value(t, posix.recv(fds[1], raw_data(buf[:]), 1, {}), 0)
	}
}

@(test)
test_builtin_validation_precedes_expired_budget :: proc(t: ^testing.T) {
	Script :: struct { base: mem.Allocator, tick: i64, allocations, resolutions, connects: int }
	for bad_header in ([]bool{true, false}) {
		s := Script{base = context.allocator}
		a := mem.Allocator{data = &s, procedure = proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
			s := (^Script)(data)
			if mode == .Alloc || mode == .Alloc_Non_Zeroed { s.allocations += 1; s.tick = 10; return nil, .Out_Of_Memory }
			return s.base.procedure(s.base.data, mode, size, alignment, old, old_size, loc)
		}}
		req := new_request(.GET, "https://example.test/")
		req.limits.request = 10
		if bad_header { req.headers = []Field{{"X", "bad\r\nvalue"}} }
		resp, fail := perform_at(req, net_dialer(), a, {user = &s, now = proc(u: rawptr) -> i64 { return (^Script)(u).tick }}, {}, {
			user = &s,
			resolve4 = proc(u: rawptr, _: string) -> (net.Endpoint, net.Network_Error) { (^Script)(u).resolutions += 1; return {}, nil },
			connect = proc(u: rawptr, _: net.Endpoint, _: i64) -> (net.TCP_Socket, Error) { (^Script)(u).connects += 1; return {}, .Connect },
		}, proc(u: rawptr) { (^Script)(u).tick = 10 })
		defer response_destroy(&resp)
		testing.expect_value(t, fail, Failure{err = bad_header ? .Invalid_Input : .Allocation, phase = .Validate})
		testing.expect_value(t, s.tick, i64(10))
		testing.expect(t, s.resolutions == 0 && s.connects == 0 && (bad_header || s.allocations > 0))
	}
}

@(test)
test_builtin_request_cutoff_overflow :: proc(t: ^testing.T) {
	Script :: struct { base: mem.Allocator, tick, cutoff: i64, resolutions, connects: int }
	for overflow in ([]bool{false, true}) {
		s := Script{base = context.allocator, tick = max(i64) - 10}
		a := mem.Allocator{data = &s, procedure = proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
			s := (^Script)(data)
			if mode == .Alloc || mode == .Alloc_Non_Zeroed { s.tick = max(i64) - 4 }
			return s.base.procedure(s.base.data, mode, size, alignment, old, old_size, loc)
		}}
		req := new_request(.GET, "https://example.test/")
		req.limits.request = overflow ? 11 : 10
		req.limits.connect = time.Duration(max(i64))
		resp, fail := perform_at(req, net_dialer(), a, {user = &s, now = proc(u: rawptr) -> i64 { return (^Script)(u).tick }}, {}, {
			user = &s,
			resolve4 = proc(u: rawptr, _: string) -> (net.Endpoint, net.Network_Error) { s := (^Script)(u); s.resolutions += 1; return {}, nil },
			connect = proc(u: rawptr, _: net.Endpoint, cutoff: i64) -> (net.TCP_Socket, Error) { s := (^Script)(u); s.connects += 1; s.cutoff = cutoff; return {}, .Connect },
		})
		defer response_destroy(&resp)
		testing.expect_value(t, fail, Failure{err = overflow ? .Invalid_Input : .Connect, phase = .Dial})
		testing.expect_value(t, s.resolutions, overflow ? 0 : 1)
		testing.expect_value(t, s.connects, overflow ? 0 : 1)
		if !overflow { testing.expect_value(t, s.cutoff, max(i64)) }
	}
}
