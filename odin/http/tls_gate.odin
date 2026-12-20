package http

import "base:runtime"
import "core:crypto/cert_store"
import tls "../../.raven/tls"
import "core:io"
import "core:mem"
import "core:net"
import "core:time"

Tls_Conn :: struct {
	tcp:       ^Tcp_Conn,
	sock:      tls.Socket, // must stay at a stable address after the handshake
	allocator: mem.Allocator,
}

// Only HTTP/1.1 is offered. core:crypto/tls rejects any other selection.
@(private = "file")
HTTP11_ALPN := [1]tls.Alpn_Protocols{.Http_1_1}

@(private = "file")
is_timeout_recv :: proc(e: net.TCP_Recv_Error) -> bool {
	return e == .Timeout || e == .Would_Block
}

@(private = "file")
is_timeout_send :: proc(e: net.TCP_Send_Error) -> bool {
	return e == .Timeout || e == .Would_Block
}

tls_read :: proc(user: rawptr, buf: []u8) -> (int, Io_Status) {
	c := (^Tls_Conn)(user)
	n, err := tls.recv(&c.sock, buf)
	status := tls_recv_status(n, err)
	when #config(HTTP_TLS_STALL_FIXTURE, false) {
		if n == 0 && c.tcp.hooks.fixture.read_end != nil {
			c.tcp.hooks.fixture.read_end(c.tcp.hooks.user, status, guard_fired(&c.tcp.guard))
		}
	}
	return n, status
}

@(private = "file")
tls_recv_status :: proc(n: int, err: tls.Error) -> Io_Status {
	// Delivered bytes win; a sticky error is reported by the next call.
	if n > 0 { return .Ok }
	if err != nil {
		#partial switch e in err {
		case tls.Protocol_Error:
			// A close_notify is a clean end of stream. The caller decides
			// whether that is a truncation.
			if e == .Close_Notify { return .Eof }
		case net.TCP_Recv_Error:
			if is_timeout_recv(e) { return .Timeout }
		}
		return .Error
	}
	return .Error // nil error with no bytes for a nonempty buffer
}

tls_write :: proc(user: rawptr, buf: []u8) -> (int, Io_Status) {
	c := (^Tls_Conn)(user)
	n, err := tls.send(&c.sock, buf)
	if err != nil {
		#partial switch e in err {
		case net.TCP_Send_Error:
			if is_timeout_send(e) { return 0, .Timeout }
		}
		return 0, .Error
	}
	return n, .Ok
}

tls_set_timeout :: proc(user: rawptr, d: time.Duration) -> bool {
	c := (^Tls_Conn)(user)
	when #config(HTTP_TLS_STALL_FIXTURE, false) {
		margin := c.tcp.hooks.fixture.extra_receive_timeout
		if margin > 0 {
			if !tcp_set_timeout(c.tcp, d) { return false }
			return net.set_option(c.tcp.sock, .Receive_Timeout, d + margin) == nil
		}
	}
	return tcp_set_timeout(c.tcp, d)
}

tls_set_deadline :: proc(user: rawptr, deadline: i64) {
	c := (^Tls_Conn)(user)
	tcp_set_deadline(c.tcp, deadline)
}

tls_fired :: proc(user: rawptr) -> bool {
	c := (^Tls_Conn)(user)
	return guard_fired(&c.tcp.guard)
}

// Cancels and joins the deadline guard first, then tls.close sends
// close_notify, joins the TLS workers and closes the TCP socket exactly once.
tls_close :: proc(user: rawptr) {
	c := (^Tls_Conn)(user)
	guard_stop(&c.tcp.guard)
	tls.close(&c.sock)
	tcp := c.tcp
	free(tcp, tcp.allocator)
	a := c.allocator
	free(c, a)
}

// Maps a TLS-layer failure to a transport error. Only certificate alerts count
// as validation failures; network trouble and malformed records do not.
classify_tls :: proc(e: tls.Error) -> Error {
	#partial switch v in e {
	case runtime.Allocator_Error:
		return .Allocation
	case io.Error:
		return .Socket_Io
	case net.TCP_Send_Error:
		if is_timeout_send(v) { return .Timeout }
		return .Socket_Io
	case net.TCP_Recv_Error:
		if is_timeout_recv(v) { return .Timeout }
		return .Socket_Io
	case tls.General_Error:
		return .Tls_Protocol
	case tls.Protocol_Error:
		#partial switch v {
		case .Unknown_Ca, .Bad_Certificate, .Certificate_Expired, .Certificate_Revoked, .Certificate_Unknown,
		     .Unsupported_Certificate, .Unrecognized_Name:
			return .Tls_Validation
		}
		return .Tls_Protocol
	}
	return .Tls_Protocol
}

@(private)
Tls_Handshake_Proc :: proc(rawptr, ^Tls_Conn, ^Target, ^cert_store.Store) -> tls.Error

@(private = "file")
tls_client_handshake :: proc(_: rawptr, tc: ^Tls_Conn, t: ^Target, store: ^cert_store.Store) -> tls.Error {
	// Workers share this allocator across threads.
	return tls.client_handshake(
		&tc.sock, tc.tcp.sock, t.host, store, HTTP11_ALPN[:], false, nil, runtime.heap_allocator(),
	)
}

// Host verification uses the original host with the OS trust store (nil
// store, verification on, no secret logger). No fallback on failure. On error
// the TCP connection is closed and freed. `deadline` is monotonic ns.
tls_wrap :: proc(c: ^Tcp_Conn, t: ^Target, store: ^cert_store.Store, deadline: i64) -> (Conn, Error) {
	fail :: proc(c: ^Tcp_Conn, tc: ^Tls_Conn, e: Error) -> (Conn, Error) {
		tcp_close(c)
		free(tc, tc.allocator)
		return {}, e
	}
	tc, aerr := new(Tls_Conn, context.allocator)
	if aerr != nil {
		tcp_close(c)
		return {}, .Allocation
	}
	tc.tcp = c
	tc.allocator = context.allocator
	if deadline_expired_or_claimed(&c.guard, deadline) {
		return fail(c, tc, .Timeout)
	}
	handshake := c.hooks.handshake
	if handshake == nil { handshake = tls_client_handshake }
	herr := handshake(c.hooks.user, tc, t, store)
	// Observe both arbitration inputs on every handshake outcome, including
	// validation failures and equality at the deadline.
	handshake_expired := deadline_expired_or_claimed(&c.guard, deadline)
	if herr != nil {
		e := classify_tls(herr)
		if e != .Tls_Validation && e != .Allocation && handshake_expired { e = .Timeout }
		return fail(c, tc, e)
	}
	// The OS trust evaluation cannot be interrupted: recheck on return and
	// fail closed before any application byte is sent.
	expired := handshake_expired
	alpn_bad := tc.sock.alpn_protocol != .None && tc.sock.alpn_protocol != .Http_1_1
	if expired || alpn_bad {
		guard_stop(&c.guard)
		tls.close(&tc.sock)
		free(c, c.allocator)
		a := tc.allocator
		free(tc, a)
		if expired { return {}, Error.Timeout }
		return {}, Error.Tls_Protocol
	}
	conn := Conn{
		user         = tc,
		read         = tls_read,
		write        = tls_write,
		set_timeout  = tls_set_timeout,
		set_deadline = tls_set_deadline,
		close        = tls_close,
		fired        = tls_fired,
		now          = proc(user: rawptr) -> i64 { return request_tick((^Tls_Conn)(user).tcp.guard.clock) },
	}
	return conn, .None
}
