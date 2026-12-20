package http

import tls "../../.raven/tls"
import "core:crypto/cert_store"
import "core:net"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
test_http_outcomes_survive_blocked_tls_close :: proc(t: ^testing.T) {
	Script :: struct {
		t: ^testing.T,
		probe: tls.Close_Probe,
		fd: posix.FD,
		want: Error,
		tick: i64,
		joined: int,
	}
	for want in ([]Error{.Timeout, .Cancelled, .None}) {
		fds := tls.close_probe_pair(.Blocked)
		defer posix.close(fds[1])
		s := Script{t = t, fd = fds[0], want = want}
		req := new_request(.GET, "https://127.0.0.1/")
		req.limits.connect, req.limits.request, req.limits.idle = 10, 20, 30
		req.user = &s
		req.decide = proc(u: rawptr, _: ^Head) -> Decision {
			s := (^Script)(u)
			if s.want == .Cancelled {
				return {action = .Stream, limit = 1, stream = proc(_: rawptr, _: []u8) -> Stream_Action { return .Stop }}
			}
			return {action = .Memory, limit = 1}
		}
		resp, fail := perform_at(req, net_dialer(), context.allocator,
			{user = &s, now = proc(u: rawptr) -> i64 { return (^Script)(u).tick }},
			{}, {
				user = &s,
				connect = proc(u: rawptr, _: net.Endpoint, _: i64) -> (net.TCP_Socket, Error) {
					return net.TCP_Socket((^Script)(u).fd), .None
				},
				initial_timeout = proc(_: rawptr, _: ^Tcp_Conn, _: time.Duration) -> bool { return true },
				start_thread = proc(_: rawptr, _: ^Guard) -> ^thread.Thread {
					return thread.create_and_start_with_data(nil, proc(_: rawptr) {})
				},
				before_join = proc(u: rawptr, g: ^Guard) {
					s := (^Script)(u)
					s.joined += 1
					testing.expect(s.t, !guard_fired(g))
				},
				wrap_tls = proc(c: ^Tcp_Conn, _: ^Target, _: ^cert_store.Store, _: i64) -> (Conn, Error) {
					s := (^Script)(c.hooks.user)
					wrapper := new(Tls_Conn)
					wrapper.tcp, wrapper.allocator = c, context.allocator
					s.probe.user = c
					s.probe.before_shutdown = proc(u: rawptr) {
						c := (^Tcp_Conn)(u)
						assert(c.guard.th == nil && !guard_fired(&c.guard))
					}
					tls.close_probe_start(&s.probe, &wrapper.sock, c.sock)
					return {
						user = wrapper,
						now = proc(u: rawptr) -> i64 { return request_tick((^Tls_Conn)(u).tcp.guard.clock) },
						fired = tls_fired,
						set_deadline = tls_set_deadline,
						write = proc(_: rawptr, b: []u8) -> (int, Io_Status) { return len(b), .Ok },
						read = proc(u: rawptr, b: []u8) -> (int, Io_Status) {
							s := (^Script)((^Tls_Conn)(u).tcp.hooks.user)
							if s.want == .Timeout {
								s.tick = 20
								return 0, .Eof
							}
							wire := "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"
							return copy(b, wire), .Ok
						},
						close = proc(u: rawptr) {
							s := (^Script)((^Tls_Conn)(u).tcp.hooks.user)
							started := time.tick_now()
							tls_close(u)
							tls.close_probe_check(&s.probe, .Blocked, time.tick_since(started), s.fd)
						},
					}, .None
				},
			})
		defer response_destroy(&resp)
		testing.expect_value(t, s.joined, 1)
		testing.expect_value(t, fail.err, want)
		#partial switch want {
		case .Timeout: testing.expect_value(t, fail, Failure{err = want, phase = .Head})
		case .Cancelled: testing.expect_value(t, fail, Failure{err = want, phase = .Body, status = 200, committed = 1})
		case .None: testing.expect_value(t, string(resp.body), "A")
		case: panic("unexpected close probe outcome")
		}
		if want != .None { testing.expect(t, resp.body == nil && resp.head.status == 0 && resp.count == 0) }
	}
}
