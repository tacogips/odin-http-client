package main

import "core:fmt"
import "core:os"
import http "../../odin/http"

main :: proc() {
	assert(len(os.args) == 2)
	authority := os.args[1]
	uri := fmt.aprintf("http://%s/bucket/a%%2Fb/%%e6%%9d%%b1?part=2&part=1&x=%%2B", authority)
	defer delete(uri)
	// Synthetic headers in a fixed signed order including duplicate fields.
	payload := []u8{0, 0xff, 0x7f, 10}
	request := http.Request{
		method = .PUT,
		uri = uri,
		headers = []http.Field{
			{"Host", authority}, {"X-Test", "first"}, {"X-Test", "second"},
			{"Authorization", "synthetic-signature"},
		},
		source = payload, limits = http.default_limits(), allow_plain = true,
	}
	resp, fail := http.perform(request)
	assert(fail.err == .None)
	defer http.response_destroy(&resp)
	assert(resp.head.status == 307 && string(resp.body) == "moved")

	request.method = .POST
	request.uri = fmt.aprintf("http://%s/v1/messages", authority)
	defer delete(request.uri)
	request.headers = []http.Field{{"Host", authority}, {"Content-Type", "application/json"}}
	request.source = transmute([]u8)string(`{"prompt":"東京"}`)
	answer, err := http.perform(request)
	assert(err.err == .None)
	defer http.response_destroy(&answer)
	assert(answer.head.status == 200 && string(answer.body) == "東京")
	assert(answer.count == 6 && string(resp.body) == "moved")
	stream_case(authority, true)
	stream_case(authority, false)
}

Probe :: struct {
	stop: bool,
	calls: int,
}

select_stream :: proc(user: rawptr, head: ^http.Head) -> http.Decision {
	assert(head.status == 200)
	return {action=.Stream, limit=64, stream=observe}
}

observe :: proc(user: rawptr, chunk: []u8) -> http.Stream_Action {
	p := (^Probe)(user)
	p.calls += 1
	assert(p.calls == 1 && string(chunk) == "A")
	return p.stop ? .Stop : .Continue
}

stream_case :: proc(authority: string, stop: bool) {
	p := Probe{stop=stop}
	uri := fmt.aprintf("http://%s/v1/messages?x=1&x=2", authority)
	defer delete(uri)
	req := http.new_request(.PATCH, uri, []http.Field{{"Content-Type", "application/json"}}, []u8{'{', '}'})
	req.allow_plain = true
	req.limits.max_response = 2
	req.decide = select_stream
	req.user = &p
	resp, fail := http.perform(req)
	assert(resp.body == nil && resp.head.fields == nil && resp.count == 0)
	assert(fail.err == (stop ? http.Error.Cancelled : http.Error.Limit))
	assert(fail.phase == .Body && fail.status == 200 && fail.committed == 1)
	assert(p.calls == 1)
}
