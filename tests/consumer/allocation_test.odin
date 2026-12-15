package main

import "core:mem"
import "core:testing"
import http "../../odin/http"

// Fail each allocation in turn. A failure must never transfer a partial
// response to the caller or leave the one permitted connection open.
Fault :: struct {
	base: mem.Allocator,
	at, calls, dials, closes: int,
	received: bool,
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

dial :: proc(user: rawptr, target: ^http.Target, limits: http.Limits) -> (http.Conn, http.Error, http.Phase) {
	(^Fault)(user).dials += 1
	return http.Conn{
		user = user,
		write = proc(user: rawptr, buf: []u8) -> (int, http.Io_Status) {return len(buf), .Ok},
		read = proc(user: rawptr, buf: []u8) -> (int, http.Io_Status) {
			f := (^Fault)(user)
			if f.received {return 0, .Eof}
			f.received = true
			return copy(buf, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none"), .Ok
		},
		close = proc(user: rawptr) {(^Fault)(user).closes += 1},
	}, .None, .Dial
}

@(test)
allocation_rollback :: proc(t: ^testing.T) {
	req := http.Request{
		method = .GET, uri = "https://example.test/",
		headers = []http.Field{{"Host", "example.test"}},
		limits = http.default_limits(),
	}
	for i in 1..=64 {
		f := Fault{base=context.allocator, at=i}
		a := mem.Allocator{procedure=fault_alloc, data=&f}
		resp, fail := http.perform_with(req, {user=&f, dial=dial}, a)
		testing.expect(t, f.dials <= 1 && f.closes == f.dials)
		if fail.err == .None {
			defer http.response_destroy(&resp)
			testing.expect(t, f.calls < i && f.dials == 1 && string(resp.body) == "one")
			return
		}
		testing.expectf(t, fail.err == .Allocation, "allocation %d returned %v", i, fail.err)
		testing.expect(t, resp.body == nil && resp.head.fields == nil && resp.count == 0)
	}
	testing.expect(t, false, "did not reach success after allocation sweep")
}

@(test)
stream_allocations :: proc(t: ^testing.T) {
	for i in 1..=64 {
		f := Fault{base=context.allocator, at=i}
		a := mem.Allocator{procedure=fault_alloc, data=&f}
		delivered := 0
		req := http.new_request(.PATCH, "https://example.test/")
		req.user = &delivered
		req.decide = proc(user: rawptr, head: ^http.Head) -> http.Decision {
			return {
				action=.Stream, limit=3,
				stream=proc(user: rawptr, data: []u8) -> http.Stream_Action {
					(^int)(user)^ += len(data)
					return .Continue
				},
			}
		}
		resp, fail := http.perform_with(req, {user=&f, dial=dial}, a)
		testing.expect(t, f.dials <= 1 && f.closes == f.dials)
		testing.expect(t, resp.body == nil)
		if fail.err == .None {
			defer http.response_destroy(&resp)
			testing.expect(t, f.calls < i && f.dials == 1 && resp.count == 3 && delivered == 3)
			return
		}
		testing.expectf(t, fail.err == .Allocation, "allocation %d returned %v", i, fail.err)
		testing.expect(t, resp.head.fields == nil && resp.count == 0 && delivered == 0)
	}
	testing.expect(t, false, "stream allocation sweep never reached success")
}
