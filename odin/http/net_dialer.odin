package http

import libc "core:c"
import "core:crypto/cert_store"
import "core:mem"
import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:thread"
import "core:time"

@(private)
Request_Clock :: struct {
	now: proc(rawptr) -> i64,
	user: rawptr,
}

@(private)
request_tick :: proc(clock: Request_Clock) -> i64 {
	if clock.now != nil { return clock.now(clock.user) }
	return time.tick_now()._nsec
}

@(private)
Dial_Hooks :: struct {
	user: rawptr,
	resolve4, resolve6: proc(rawptr, string) -> (net.Endpoint, net.Network_Error),
	connect: proc(rawptr, net.Endpoint, i64) -> (net.TCP_Socket, Error),
	connect_ops: Connect_Ops,
	connected_peer: proc(rawptr, net.TCP_Socket) -> bool,
	initial_timeout: proc(rawptr, ^Tcp_Conn, time.Duration) -> bool,
	timeout_option: proc(rawptr, net.TCP_Socket, net.Socket_Option, time.Duration) -> bool,
	start_thread: proc(rawptr, ^Guard) -> ^thread.Thread,
	shutdown: proc(rawptr, net.TCP_Socket),
	before_join: proc(rawptr, ^Guard),
	raw_close: proc(rawptr, ^Tcp_Conn),
	handshake: Tls_Handshake_Proc,
	wrap_tls: proc(^Tcp_Conn, ^Target, ^cert_store.Store, i64) -> (Conn, Error),
	after_handoff_arm: proc(rawptr, ^Conn),
	fixture: Tls_Stall_Hooks,
}

when #config(HTTP_TLS_STALL_FIXTURE, false) {
	@(private)
	Tls_Stall_Hooks :: struct {
		extra_receive_timeout: time.Duration,
		read_end: proc(rawptr, Io_Status, bool),
	}
} else {
	@(private)
	Tls_Stall_Hooks :: struct {}
}

// Per-call deadline guard. A helper thread watches one monotonic deadline and,
// when it passes, calls `shutdown` (never `close`) on the socket so any blocked
// recv/send, including inside the TLS workers, returns. The guard is stopped
// and joined before the descriptor is closed, so it can never touch a reused
// descriptor.
Guard :: struct {
	sock:     net.TCP_Socket,
	deadline: i64, // atomic, monotonic ns
	stop:     u32, // atomic
	fired:    u32, // atomic
	th:       ^thread.Thread,
	clock:    Request_Clock,
	hook_user: rawptr,
	shutdown: proc(rawptr, net.TCP_Socket),
	before_join: proc(rawptr, ^Guard),
}

GUARD_SLICE :: 2 * time.Millisecond

guard_main :: proc(data: rawptr) {
	g := (^Guard)(data)
	for sync.atomic_load(&g.stop) == 0 {
		dl := guard_snapshot(g)
		now := request_tick(g.clock)
		if guard_due(dl, now) {
			// A phase change may have armed a different deadline since our load.
			if !guard_cas(g, dl, -1) {continue}
			// Publish the cause before shutdown wakes the reader.
			guard_publish(g)
			guard_shutdown(g, g.hook_user, g.shutdown)
			return
		}
		time.sleep(time.Duration(min(dl - now, i64(GUARD_SLICE))))
	}
}

guard_start :: proc(g: ^Guard, sock: net.TCP_Socket, deadline: i64, clock: Request_Clock = {}, hooks: Dial_Hooks = {}) -> bool {
	g.clock = clock
	g.sock = sock
	g.hook_user = hooks.user
	g.shutdown = hooks.shutdown
	g.before_join = hooks.before_join
	sync.atomic_store(&g.deadline, deadline)
	sync.atomic_store(&g.stop, 0)
	sync.atomic_store(&g.fired, 0)
	if hooks.start_thread == nil {
		g.th = thread.create_and_start_with_data(g, guard_main)
	} else {
		g.th = hooks.start_thread(hooks.user, g)
	}
	return g.th != nil
}

@(private)
guard_snapshot :: proc(g: ^Guard) -> i64 { return sync.atomic_load(&g.deadline) }

@(private)
guard_due :: proc(snapshot, tick: i64) -> bool { return snapshot >= 0 && tick >= snapshot }

@(private)
guard_publish :: proc(g: ^Guard) { sync.atomic_store(&g.fired, 1) }

@(private)
guard_shutdown :: proc(g: ^Guard, user: rawptr, shutdown: proc(rawptr, net.TCP_Socket)) {
	if shutdown == nil {
		net.shutdown(g.sock, .Both)
	} else {
		shutdown(user, g.sock)
	}
}

@(private)
guard_compare :: proc(g: ^Guard, old, replacement: i64) -> (i64, bool) {
	if old == -1 { return -1, false }
	return sync.atomic_compare_exchange_strong(&g.deadline, old, replacement)
}

@(private)
guard_cas :: proc(g: ^Guard, old, replacement: i64) -> bool {
	_, swapped := guard_compare(g, old, replacement)
	return swapped
}

guard_set_deadline :: proc(g: ^Guard, deadline: i64) {
	// A concurrent claim or rearm wins; do not overwrite it on retry.
	guard_compare(g, guard_snapshot(g), deadline)
}

guard_fired :: proc(g: ^Guard) -> bool {
	return sync.atomic_load(&g.deadline) == -1 || sync.atomic_load(&g.fired) != 0
}

// Cancels and joins the guard. Idempotent. Must precede closing the socket.
guard_stop :: proc(g: ^Guard) {
	if g.th == nil { return }
	sync.atomic_store(&g.stop, 1)
	if g.before_join != nil { g.before_join(g.hook_user, g) }
	thread.join(g.th)
	thread.destroy(g.th)
	g.th = nil
}

// Plain TCP stream over core:net. Used directly for authorized loopback HTTP
// and as the carrier below TLS. Heap allocated so the guard keeps a stable
// address.
Tcp_Conn :: struct {
	sock:      net.TCP_Socket,
	guard:     Guard,
	allocator: mem.Allocator,
	hooks:     Dial_Hooks,
}

// On macOS an expired SO_RCVTIMEO/SO_SNDTIMEO surfaces as EAGAIN, which core:net
// reports as Would_Block. The sockets here are blocking, so Would_Block can
// only mean the timeout expired.
@(private = "file")
recv_status :: proc(err: net.TCP_Recv_Error) -> Io_Status {
	if err == .Timeout || err == .Would_Block { return .Timeout }
	return .Error
}

@(private = "file")
send_status :: proc(err: net.TCP_Send_Error) -> Io_Status {
	if err == .Timeout || err == .Would_Block { return .Timeout }
	return .Error
}

tcp_read :: proc(user: rawptr, buf: []u8) -> (int, Io_Status) {
	c := (^Tcp_Conn)(user)
	n, err := net.recv_tcp(c.sock, buf)
	if err != .None { return 0, recv_status(err) }
	if n == 0 { return 0, .Eof }
	return n, .Ok
}

tcp_write :: proc(user: rawptr, buf: []u8) -> (int, Io_Status) {
	c := (^Tcp_Conn)(user)
	n, err := net.send_tcp(c.sock, buf)
	if err != .None { return 0, send_status(err) }
	return n, .Ok
}

// A zero timeval disables the timeout in POSIX, so any positive budget below
// one microsecond is raised to one microsecond.
tcp_set_timeout :: proc(user: rawptr, d: time.Duration) -> bool {
	c := (^Tcp_Conn)(user)
	if d <= 0 { return false }
	t := max(d, time.Microsecond)
	set_option := c.hooks.timeout_option
	if set_option == nil {
		set_option = proc(_: rawptr, sock: net.TCP_Socket, option: net.Socket_Option, timeout: time.Duration) -> bool {
			return net.set_option(sock, option, timeout) == nil
		}
	}
	return set_option(c.hooks.user, c.sock, .Receive_Timeout, t) &&
	       set_option(c.hooks.user, c.sock, .Send_Timeout, t)
}

tcp_set_deadline :: proc(user: rawptr, deadline: i64) {
	c := (^Tcp_Conn)(user)
	guard_set_deadline(&c.guard, deadline)
}

tcp_close :: proc(user: rawptr) {
	c := (^Tcp_Conn)(user)
	guard_stop(&c.guard)
	if c.hooks.raw_close == nil {
		net.close(c.sock)
	} else {
		c.hooks.raw_close(c.hooks.user, c)
	}
	a := c.allocator
	free(c, a)
}

// A nil store selects OS roots. A custom store is borrowed through perform_with.
net_dialer :: proc(store: ^cert_store.Store = nil) -> Dialer {
	return Dialer{user = store, dial = net_dial}
}

@(private = "file")
peer_is_loopback :: proc(sock: net.TCP_Socket) -> bool {
	ep, err := net.peer_endpoint(sock)
	if err != nil { return false }
	switch a in ep.address {
	case net.IP4_Address: return a[0] == 127
	case net.IP6_Address: return a == net.IP6_Loopback
	}
	return false
}

@(private = "file")
make_sockaddr :: proc(ep: net.Endpoint) -> (sa: posix.sockaddr_storage) {
	switch a in ep.address {
	case net.IP4_Address:
		(^posix.sockaddr_in)(&sa)^ = posix.sockaddr_in {
			sin_port   = u16be(ep.port),
			sin_addr   = transmute(posix.in_addr)a,
			sin_family = .INET,
			sin_len    = size_of(posix.sockaddr_in),
		}
	case net.IP6_Address:
		(^posix.sockaddr_in6)(&sa)^ = posix.sockaddr_in6 {
			sin6_port   = u16be(ep.port),
			sin6_addr   = transmute(posix.in6_addr)a,
			sin6_family = .INET6,
			sin6_len    = size_of(posix.sockaddr_in6),
		}
	}
	return
}

@(private)
connect_poll_ms :: proc(remaining: i64) -> libc.int {
	if remaining <= 0 { return 0 }
	return libc.int((min(remaining, i64(100 * time.Millisecond)) + 999_999) / 1_000_000)
}

@(private)
Connect_Ops :: struct {
	setup: proc(rawptr, net.TCP_Socket) -> bool,
	dispatch: proc(rawptr, posix.FD, ^posix.sockaddr_storage) -> posix.Errno,
	poll: proc(rawptr, ^posix.pollfd, libc.int) -> libc.int,
	close: proc(rawptr, net.TCP_Socket),
}

@(private = "file")
connect_setup :: proc(_: rawptr, sock: net.TCP_Socket) -> bool {
	when ODIN_OS == .Darwin {
		SO_NOSIGPIPE :: 0x1022
		one: libc.int = 1
		if posix.setsockopt(posix.FD(sock), posix.SOL_SOCKET, posix.Sock_Option(SO_NOSIGPIPE), &one, size_of(one)) != .OK {
			return false
		}
	}
	return net.set_blocking(sock, false) == nil
}

@(private = "file")
connect_dispatch :: proc(_: rawptr, fd: posix.FD, sa: ^posix.sockaddr_storage) -> posix.Errno {
	if posix.connect(fd, (^posix.sockaddr)(sa), posix.socklen_t(sa.ss_len)) != .OK { return posix.errno() }
	return posix.Errno(0)
}

// Nonblocking connect bounded by `deadline` (monotonic ns). Waits in poll(2)
// slices, then reads SO_ERROR. Returns a blocking, SIGPIPE-suppressed socket.
@(private = "file")
connect_bounded :: proc(ep: net.Endpoint, deadline: i64, clock: Request_Clock, user: rawptr, ops: Connect_Ops) -> (result: net.TCP_Socket, err: Error) {
	if request_tick(clock) >= deadline { return {}, .Timeout }
	family: net.Address_Family = .IP4
	if _, is6 := ep.address.(net.IP6_Address); is6 { family = .IP6 }
	any_sock, cerr := net.create_socket(family, .TCP)
	if cerr != nil { return {}, .Connect }
	// A local, not the named result: early returns zero the result before the
	// deferred close runs, and that must close this descriptor, not fd 0.
	sock := any_sock.(net.TCP_Socket)
	ok := false
	defer if !ok {
		if ops.close == nil { net.close(sock) } else { ops.close(user, sock) }
	}

	setup := ops.setup == nil ? connect_setup : ops.setup
	configured := setup(user, sock)

	sa := make_sockaddr(ep)
	fd := posix.FD(sock)
	if request_tick(clock) >= deadline { return {}, .Timeout }
	if !configured { return {}, .Connect }
	dispatch := ops.dispatch == nil ? connect_dispatch : ops.dispatch
	if e := dispatch(user, fd, &sa); e != posix.Errno(0) {
		if e != .EINPROGRESS && e != .EINTR {
			if e == .ETIMEDOUT || request_tick(clock) >= deadline { return {}, .Timeout }
			return {}, .Connect
		}
		for {
			rem := deadline - request_tick(clock)
			if rem <= 0 { return {}, .Timeout }
			ms := connect_poll_ms(rem)
			pfd := posix.pollfd{fd = fd, events = {.OUT}}
			r := ops.poll == nil ? posix.poll(&pfd, 1, ms) : ops.poll(user, &pfd, ms)
			if r < 0 {
				if posix.errno() == .EINTR { continue }
				if request_tick(clock) >= deadline { return {}, .Timeout }
				return {}, .Connect
			}
			if r > 0 { break }
		}
		if request_tick(clock) >= deadline { return {}, .Timeout }
		soerr: libc.int
		slen := posix.socklen_t(size_of(soerr))
		if posix.getsockopt(fd, posix.SOL_SOCKET, .ERROR, &soerr, &slen) != .OK {
			if request_tick(clock) >= deadline { return {}, .Timeout }
			return {}, .Connect
		}
		if request_tick(clock) >= deadline { return {}, .Timeout }
		if soerr != 0 {
			if posix.Errno(soerr) == .ETIMEDOUT { return {}, .Timeout }
			return {}, .Connect
		}
	}
	if net.set_blocking(sock, true) != nil {
		if request_tick(clock) >= deadline { return {}, .Timeout }
		return {}, .Connect
	}
	if request_tick(clock) >= deadline { return {}, .Timeout }
	ok = true
	return sock, .None
}

@(private)
dial_tcp :: proc(t: ^Target, deadline: i64, clock: Request_Clock, hooks: Dial_Hooks) -> (sock: net.TCP_Socket, err: Error) {
	ep: net.Endpoint
	switch t.kind {
	case .Ip4:
		ep = net.Endpoint{address = net.IP4_Address(t.ip4), port = int(t.port)}
	case .Ip6:
		a: net.IP6_Address
		for i in 0 ..< 8 { a[i] = u16be(t.ip6[i]) }
		ep = net.Endpoint{address = a, port = int(t.port)}
	case .Dns:
		// DNS names are only reachable here for HTTPS; plaintext was refused.
		// Resolution is a blocking core:net call that cannot be interrupted;
		// the deadline is rechecked as soon as it returns.
		resolve4 := hooks.resolve4
		if resolve4 == nil {
			resolve4 = proc(_: rawptr, host: string) -> (net.Endpoint, net.Network_Error) {
				return net.resolve_ip4(host)
			}
		}
		resolve6 := hooks.resolve6
		if resolve6 == nil {
			resolve6 = proc(_: rawptr, host: string) -> (net.Endpoint, net.Network_Error) {
				return net.resolve_ip6(host)
			}
		}
		if request_tick(clock) >= deadline { return {}, .Timeout }
		e4, rerr4 := resolve4(hooks.user, t.host)
		if request_tick(clock) >= deadline { return {}, .Timeout }
		if rerr4 == nil {
			ep = e4
		} else {
			if request_tick(clock) >= deadline { return {}, .Timeout }
			e6, rerr6 := resolve6(hooks.user, t.host)
			if request_tick(clock) >= deadline { return {}, .Timeout }
			if rerr6 != nil { return {}, .Resolution }
			ep = e6
		}
		ep.port = int(t.port)
		if request_tick(clock) >= deadline { return {}, .Timeout }
	}
	if hooks.connect != nil { return hooks.connect(hooks.user, ep, deadline) }
	return connect_bounded(ep, deadline, clock, hooks.user, hooks.connect_ops)
}

net_dial :: proc(user: rawptr, t: ^Target, l: Limits) -> (Conn, Error, Phase) {
	return net_dial_at(user, t, l, request_tick({}), {})
}

// Admission samples both observations, including when the clock is at the cutoff.
@(private = "package")
deadline_expired_or_claimed :: proc(g: ^Guard, deadline: i64) -> bool {
	now := request_tick(g.clock)
	claimed := guard_fired(g)
	return now >= deadline || claimed
}

@(private = "package")
net_dial_at :: proc(user: rawptr, t: ^Target, l: Limits, start: i64, clock: Request_Clock, hooks: Dial_Hooks = {}) -> (Conn, Error, Phase) {
	// Plaintext requires opt-in (checked in parse_uri) and a literal loopback.
	if !t.tls && (!t.loopback || t.kind == .Dns) { return {}, .Policy_Denied, .Dial }
	request_deadline, valid := deadline_add(start, l.request)
	if !valid {return {}, .Invalid_Input, .Dial}
	now_at_dial := request_tick(clock)
	if now_at_dial < start { return {}, .Invalid_Input, .Dial }
	if now_at_dial >= request_deadline { return {}, .Timeout, .Dial }
	deadline, dok := deadline_add(now_at_dial, min(l.connect, time.Duration(request_deadline - now_at_dial)))
	if !dok { return {}, .Invalid_Input, .Dial }
	sock, derr := dial_tcp(t, deadline, clock, hooks)
	if derr != .None { return {}, derr, .Dial }
	// Recheck the connected peer, not just the URI text.
	if !t.tls {
		local := hooks.connected_peer != nil ? hooks.connected_peer(hooks.user, sock) : peer_is_loopback(sock)
		if !local {
			net.close(sock)
			return {}, .Policy_Denied, .Dial
		}
	}
	c, aerr := new(Tcp_Conn, context.allocator)
	if aerr != nil {
		net.close(sock)
		return {}, .Allocation, .Dial
	}
	c.sock = sock
	c.allocator = context.allocator
	c.hooks = hooks
	if err := start_transport(c, deadline, clock); err != .None {
		tcp_close(c)
		return {}, err, .Dial
	}
	if t.tls {
		wrap := hooks.wrap_tls
		if wrap == nil { wrap = tls_wrap }
		tconn, terr := wrap(c, t, (^cert_store.Store)(user), deadline)
		if terr != .None { return {}, terr, .Handshake }
		return dial_handoff(tconn, start, deadline, request_deadline, .Handshake, hooks = hooks)
	}
	return dial_handoff(tcp_conn(c), start, deadline, request_deadline, .Dial, hooks = hooks)
}

@(private)
tcp_conn :: proc(c: ^Tcp_Conn) -> Conn {
	return {
		user         = c,
		read         = tcp_read,
		write        = tcp_write,
		set_timeout  = tcp_set_timeout,
		set_deadline = tcp_set_deadline,
		close        = tcp_close,
		fired        = tcp_fired,
		now          = proc(user: rawptr) -> i64 { return request_tick((^Tcp_Conn)(user).guard.clock) },
	}
}

// The dialer retains ownership on every setup outcome.
@(private)
start_transport :: proc(c: ^Tcp_Conn, cutoff: i64, clock: Request_Clock) -> Error {
	now := request_tick(clock)
	if now >= cutoff { return .Timeout }
	budget := time.Duration(cutoff - now)
	setup := c.hooks.initial_timeout
	if setup == nil {
		setup = proc(_: rawptr, tcp: ^Tcp_Conn, d: time.Duration) -> bool { return tcp_set_timeout(tcp, d) }
	}
	ok := setup(c.hooks.user, c, budget)
	if request_tick(clock) >= cutoff { return .Timeout }
	if !ok { return .Connect }
	if !guard_start(&c.guard, c.sock, cutoff, clock, c.hooks) { return .Connect }
	return deadline_expired_or_claimed(&c.guard, cutoff) ? .Timeout : .None
}

// The transport is still owned by the dialer until both checks against the
// original connect cutoff succeed. The candidate closes itself on rejection.
@(private)
dial_handoff :: proc(conn: Conn, start, cutoff, request: i64, phase: Phase, check: proc(^Conn, i64) -> bool = expired, hooks: Dial_Hooks = {}) -> (Conn, Error, Phase) {
	candidate := conn
	if check(&candidate, cutoff) {
		candidate.close(candidate.user)
		return {}, .Timeout, phase
	}
	candidate.start = start
	candidate.set_deadline(candidate.user, request)
	if hooks.after_handoff_arm != nil { hooks.after_handoff_arm(hooks.user, &candidate) }
	if check(&candidate, cutoff) {
		candidate.close(candidate.user)
		return {}, .Timeout, phase
	}
	return candidate, .None, phase
}

tcp_fired :: proc(user: rawptr) -> bool {
	c := (^Tcp_Conn)(user)
	return guard_fired(&c.guard)
}

when #config(HTTP_TLS_STALL_FIXTURE, false) {
	// Only the offline TLS client is built with this entry point. Both
	// schedules perform a verified handshake and use the normal exchange.
	perform_tls_stall_fixture :: proc(req: Request, dialer: Dialer, kernel_first: bool) -> (Response, Failure, bool) {
		Observation :: struct {
			count: int,
			status: Io_Status,
			claimed: bool,
		}
		observed: Observation
		hooks := Dial_Hooks{
			user = &observed,
			fixture = {read_end = proc(user: rawptr, status: Io_Status, claimed: bool) {
				obs := (^Observation)(user)
				obs.count += 1
				obs.status = status
				obs.claimed = claimed
			}},
		}
		if kernel_first {
			// Leave the real receive timeout in charge. The owned watcher
			// stays parked until guard_stop releases and joins it.
			hooks.start_thread = proc(_: rawptr, g: ^Guard) -> ^thread.Thread {
				return thread.create_and_start_with_data(g, proc(data: rawptr) {
					g := (^Guard)(data)
					for sync.atomic_load(&g.stop) == 0 { time.sleep(time.Millisecond) }
				})
			}
		} else {
			// Give the watcher time to interrupt the read while the kernel's
			// receive timeout is still pending.
			hooks.fixture.extra_receive_timeout = time.Second
		}
		resp, fail := perform_at(req, dialer, context.allocator, {}, {}, hooks)
		won := observed.count == 1 && observed.claimed == !kernel_first &&
			(observed.status == .Timeout) == kernel_first
		return resp, fail, won
	}
}
