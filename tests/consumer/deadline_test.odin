package main

import "core:mem"
import "core:testing"
import "core:time"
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

@(test)
custom_dialer_keeps_its_clock_and_start :: proc(t: ^testing.T) {
	Recording :: struct {
		t: ^testing.T,
		expect_limits: http.Limits,
		self: rawptr,
		dials, closes, reads, samples, writes: int,
		armed: [8]i64,
		arms: int,
	}
	for connect in ([]int{20, 4}) {
		req := http.new_request(.GET, "https://example.test/")
		req.limits = http.default_limits()
		req.limits.connect = time.Duration(connect)
		req.limits.request = 10
		req.limits.idle = 0
		original := req.limits
		s := Recording{t = t, expect_limits = original}
		s.self = &s
		s.expect_limits.connect = min(original.connect, original.request)
		s.expect_limits.idle = original.request
		resp, fail := http.perform_with(req, {user = &s, dial = proc(
			user: rawptr, target: ^http.Target, limits: http.Limits,
		) -> (http.Conn, http.Error, http.Phase) {
			s := (^Recording)(user)
			s.dials += 1
			testing.expect(s.t, user == s.self && target.host == "example.test" && target.tls)
			testing.expect_value(s.t, limits, s.expect_limits)
			return {
				user = user, start = i64(100),
				now = proc(user: rawptr) -> i64 {
					(^Recording)(user).samples += 1
					return 106
				},
				read = proc(user: rawptr, buf: []u8) -> (int, http.Io_Status) {
					(^Recording)(user).reads += 1
					return copy(buf, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"), .Ok
				},
				write = proc(user: rawptr, buf: []u8) -> (int, http.Io_Status) {
					(^Recording)(user).writes += 1
					return len(buf), .Ok
				},
				set_deadline = proc(user: rawptr, deadline: i64) {
					s := (^Recording)(user)
					if s.arms < len(s.armed) { s.armed[s.arms] = deadline }
					s.arms += 1
				},
				close = proc(user: rawptr) { (^Recording)(user).closes += 1 },
			}, .None, .Dial
		}})
		defer http.response_destroy(&resp)
		testing.expect_value(t, req.limits, original)
		testing.expect_value(t, fail.err, http.Error.None)
		testing.expect_value(t, string(resp.body), "A")
		testing.expect(t, s.dials == 1 && s.closes == 1 && s.reads == 1 && s.writes == 1)
		testing.expect(t, s.samples > 0 && s.arms > 0)
		testing.expect_value(t, s.armed[0], i64(110))
	}
}

@(test)
memory_allocation_respects_acceptance_and_completion_boundaries :: proc(t: ^testing.T) {
	Script :: struct {
		base: mem.Allocator,
		tick, advance_to: i64,
		reads, closes, allocations, arms, arms_at_allocation: int,
		armed, fixed, fail_allocation, claim, fired: bool,
		allocation_index: int,
	}
	for stage in 1 ..= 3 {
		fixed := stage != 1
		final_copy := stage == 3
		for tick in ([]i64{8, 9, 10, 11}) {
			claim := tick == 8
			if claim && stage == 3 { continue }
			for fail_allocation in ([]bool{false, true}) {
				s := Script{base = context.allocator, advance_to = claim ? 9 : tick, fixed = fixed, fail_allocation = fail_allocation,
					claim = claim, allocation_index = final_copy ? 2 : 1}
				allocator := mem.Allocator{data = &s, procedure = proc(
					data: rawptr, mode: mem.Allocator_Mode, size, alignment: int,
					old: rawptr, old_size: int, loc := #caller_location,
				) -> ([]byte, mem.Allocator_Error) {
					s := (^Script)(data)
					#partial switch mode {
					case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
						if s.armed { s.allocations += 1 }
						if s.armed && s.allocations == s.allocation_index {
							s.arms_at_allocation = s.arms
							s.tick = s.advance_to
							s.fired = s.claim
							if s.fail_allocation { return nil, .Out_Of_Memory }
						}
					}
					return s.base.procedure(s.base.data, mode, size, alignment, old, old_size, loc)
				}}
				req := http.new_request(.GET, "https://example.test/")
				req.limits.idle = 10
				req.user = &s
				req.decide = proc(user: rawptr, _: ^http.Head) -> http.Decision {
					(^Script)(user).armed = true
					return {action = .Memory, expected = 1, limit = 1}
				}
				dialer := http.Dialer{user = &s, dial = proc(user: rawptr, _: ^http.Target, _: http.Limits) -> (http.Conn, http.Error, http.Phase) {
					return {
						user = user,
						now = proc(user: rawptr) -> i64 { return (^Script)(user).tick },
						fired = proc(user: rawptr) -> bool { return (^Script)(user).fired },
						set_deadline = proc(user: rawptr, _: i64) { (^Script)(user).arms += 1 },
						close = proc(user: rawptr) { (^Script)(user).closes += 1 },
						write = proc(_: rawptr, buf: []u8) -> (int, http.Io_Status) { return len(buf), .Ok },
						read = proc(user: rawptr, buf: []u8) -> (int, http.Io_Status) {
							s := (^Script)(user)
							s.reads += 1
							if s.reads == 1 {
								if s.fixed {
									return copy(buf, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"), .Ok
								}
								return copy(buf, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n"), .Ok
							}
							return copy(buf, "0\r\n\r\nEXTRA"), .Ok
						},
					}, .None, .Dial
				}}
				resp, fail := http.perform_with(req, dialer, allocator)
				defer http.response_destroy(&resp)
				testing.expect(t, s.allocations >= s.allocation_index && s.closes == 1)
				if !fixed && (claim || tick >= 10) { testing.expect_value(t, s.arms, s.arms_at_allocation) }
				if (tick < 10 || final_copy) && !fail_allocation && !claim {
					testing.expect_value(t, fail.err, http.Error.None)
					testing.expect_value(t, string(resp.body), "A")
					testing.expect_value(t, s.reads, fixed ? 1 : 2)
				} else {
					err: http.Error = fail_allocation ? .Allocation : .Timeout
					phase: http.Phase = fixed && !final_copy ? .Head : .Body
					committed: u64 = final_copy || (!fixed && !fail_allocation) ? 1 : 0
					testing.expect_value(t, fail, http.Failure{err = err, phase = phase, status = 200, committed = committed})
					testing.expect_value(t, s.reads, 1)
					testing.expect(t, resp.body == nil && resp.count == 0)
				}
			}
		}
	}
}
