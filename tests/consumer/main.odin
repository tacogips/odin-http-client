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
}
