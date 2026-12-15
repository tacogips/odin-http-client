package main

import "core:testing"
import http "../../odin/http"

// Two reads suffice. The transport reports success on the second read
// exactly at the idle deadline. Neither a final trailer nor payload can
// retroactively renew that deadline.
Late :: struct {
	last: string,
	now: i64,
	reads, closes: int,
}

late_dial :: proc(user: rawptr, target: ^http.Target, limits: http.Limits) -> (http.Conn, http.Error, http.Phase) {
	return http.Conn{
		user=user,
		write=proc(user: rawptr, buf: []u8) -> (int, http.Io_Status) { return len(buf), .Ok },
		read=proc(user: rawptr, buf: []u8) -> (int, http.Io_Status) {
			p := (^Late)(user)
			p.reads += 1
			if p.reads == 1 {
				return copy(buf, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n"), .Ok
			}
			p.now = 10
			return copy(buf, p.last), .Ok
		},
		now=proc(user: rawptr) -> i64 {return (^Late)(user).now},
		close=proc(user: rawptr) {(^Late)(user).closes += 1},
	}, .None, .Dial
}

@(test)
late_terminal_chunk :: proc(t: ^testing.T) {
	for suffix in ([]string{"0\r\n\r\n", "1\r\nB\r\n0\r\n\r\n"}) {
		p := Late{last=suffix}
		req := http.new_request(.GET, "https://example.test/")
		req.limits.idle = 10
		resp, failure := http.perform_with(req, {user=&p, dial=late_dial})
		defer http.response_destroy(&resp)
		testing.expect_value(t, failure.err, http.Error.Timeout)
		testing.expect_value(t, failure.committed, u64(1))
		testing.expect_value(t, failure.phase, http.Phase.Body)
		testing.expect_value(t, failure.status, 200)
		testing.expect(t, p.reads == 2 && p.closes == 1)
	}
}
