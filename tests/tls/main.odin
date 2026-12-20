package main

import "core:crypto/cert_store"
import "core:fmt"
import "core:os"
import "core:time"
import http "../../odin/http"

// Usage: tls-client <authority> <test-ca.pem> <mode>
// Every mode is exercised against a loopback peer started by check.py. The
// process exits nonzero when the observed outcome differs from the contract.
main :: proc() {
	authority := os.args[1]
	mode := os.args[3]
	target := fmt.aprintf("https://%s/%%E6%%9D%%B1?x=%%2B", authority)
	defer delete(target)
	headers := [1]http.Field{{"Host", authority}}
	limits := http.default_limits()
	switch mode {
	case "garbage", "reset", "eof", "stall":
		limits.connect = 500 * time.Millisecond
		limits.request = 3 * time.Second
	case "body-stall", "trailer-stall", "trailer-stall-kernel", "trailer-stall-guard":
		limits.idle = 300 * time.Millisecond
		limits.request = 5 * time.Second
	case "trailer-close":
		limits.idle = 3 * time.Second
	}
	req := http.Request{method = .GET, uri = target, headers = headers[:], limits = limits}
	callbacks := 0
	if mode == "patch-stream" {
		req = http.new_request(.PATCH, target)
		req.user = &callbacks
		req.decide = proc(user: rawptr, h: ^http.Head) -> http.Decision {
			assert(h.status == 200)
			return {
				action=.Stream, limit=1,
				stream=proc(user: rawptr, data: []u8) -> http.Stream_Action {
					assert(string(data) == "A")
					(^int)(user)^ += 1
					return .Stop
				},
			}
		}
	}
	if mode == "trailer-close" || mode == "trailer-stall" || mode == "trailer-stall-kernel" || mode == "trailer-stall-guard" {
		req.user = &callbacks
		req.decide = proc(user: rawptr, h: ^http.Head) -> http.Decision {
			assert(h.status == 200)
			return {
				action = .Stream, limit = 1, expected = 1,
				stream = proc(user: rawptr, data: []u8) -> http.Stream_Action {
					assert(string(data) == "A")
					(^int)(user)^ += 1
					return .Continue
				},
			}
		}
	}

	trust: cert_store.Store
	cert_store.init(&trust)
	defer cert_store.destroy(&trust)
	pem, err := os.read_entire_file(os.args[2], context.allocator)
	if err != nil {panic("cannot open test CA")}
	defer delete(pem)
	if e := cert_store.append_pem(&trust, pem); e != nil {panic("cannot parse test CA")}
	dialer := http.net_dialer()
	// "untrusted" exercises the production nil-store path (OS roots).
	if mode != "untrusted" {dialer = http.net_dialer(&trust)}
	started := time.tick_now()
	response: http.Response
	failure: http.Failure
	schedule_ok := true
	when #config(HTTP_TLS_STALL_FIXTURE, false) {
		if mode == "trailer-stall-kernel" || mode == "trailer-stall-guard" {
			response, failure, schedule_ok = http.perform_tls_stall_fixture(req, dialer, mode == "trailer-stall-kernel")
		} else {
			response, failure = http.perform_with(req, dialer)
		}
	} else {
		response, failure = http.perform_with(req, dialer)
	}
	elapsed := time.tick_since(started)
	defer http.response_destroy(&response)
	fmt.println(mode, failure.err, failure.phase)

	ok := false
	switch mode {
	case "patch-stream":
		ok = failure.err == .Cancelled && failure.committed == 1 && callbacks == 1 && response.body == nil
	case "trusted":
		ok = failure.err == .None && string(response.body) == "日本語"
	case "untrusted", "wrong-host":
		ok = failure.err == .Tls_Validation && failure.phase == .Handshake
	case "garbage", "reset":
		// A malformed record or a reset is never a certificate rejection.
		ok = failure.err != .None && failure.err != .Tls_Validation && failure.phase == .Handshake
	case "eof":
		ok = failure.err == .Socket_Io && failure.phase == .Handshake && elapsed < 5 * time.Second
	case "stall":
		ok = failure.err == .Timeout && failure.phase == .Handshake && elapsed < 5 * time.Second
	case "truncated":
		// close_notify before the declared length is a truncation.
		ok = failure.err == .Truncated && failure.phase == .Body
	case "trailer-close", "trailer-stall", "trailer-stall-kernel", "trailer-stall-guard":
		want: http.Error = mode == "trailer-close" ? .Truncated : .Timeout
		ok = schedule_ok && failure.err == want && failure.phase == .Body && failure.status == 200 &&
			failure.committed == 1 && callbacks == 1 && response.body == nil && response.count == 0 &&
			elapsed < 2 * time.Second && (mode == "trailer-close" || elapsed >= 200 * time.Millisecond)
	case "body-stall":
		ok = failure.err == .Timeout && failure.phase == .Body && elapsed < 5 * time.Second
	}
	if !ok {os.exit(1)}
}
