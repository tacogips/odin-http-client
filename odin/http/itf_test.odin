package http

// Replays Quint ITF traces of specs/http.qnt against the independent pure
// transition function in model.odin. After every step the model state must
// equal the traced state: phase, cap, authorization, counters, ownership.
//
// mise run test:http generates the batch and enables mandatory replay.
// Standalone Odin tests exercise the embedded samples without external files.

import "core:encoding/json"
import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:testing"

@(private = "file")
itf_int :: proc(v: json.Value) -> (n: int, ok: bool) {
	#partial switch x in v {
	case json.Integer:
		return int(x), true
	case json.Float:
		return int(x), true
	case json.Object:
		if big, has := x["#bigint"]; has {
			if str, is_str := big.(json.String); is_str {
				return strconv.parse_int(string(str), 10)
			}
		}
	}
	return 0, false
}

@(private = "file")
itf_bool :: proc(v: json.Value) -> (b: bool, ok: bool) {
	if x, is_bool := v.(json.Boolean); is_bool { return bool(x), true }
	return false, false
}

@(private = "file")
mop_from_name :: proc(name: string) -> (Mop, bool) {
	for m in Mop {
		if fmt.tprintf("%v", m) == name { return m, true }
	}
	return {}, false
}

@(private = "file")
itf_decode :: proc(rec: json.Object) -> (s: Mstate, ok: bool) {
	pobj, is_obj := rec["phase"].(json.Object)
	if !is_obj { return s, false }
	tag, is_str := pobj["tag"].(json.String)
	if !is_str { return s, false }
	found := false
	for p in Mphase {
		if fmt.tprintf("%v", p) == string(tag) {
			s.phase = p
			found = true
		}
	}
	if !found { return s, false }
	ints := [?]struct {
		name: string,
		dst:  ^int,
	}{
		{"cap", &s.cap}, {"attempts", &s.attempts}, {"interim", &s.interim}, {"remaining", &s.remaining},
		{"committed", &s.committed}, {"trailers", &s.trailers}, {"opened", &s.opened}, {"closed", &s.closed},
		{"calls", &s.calls}, {"stopBefore", &s.stopBefore}, {"stopLen", &s.stopLen},
	}
	for f in ints {
		n, nok := itf_int(rec[f.name])
		if !nok { return s, false }
		f.dst^ = n
	}
	bools := [?]struct {
		name: string,
		dst:  ^bool,
	}{
		{"authorized", &s.authorized}, {"tls", &s.tls}, {"sent", &s.sent}, {"bodyless", &s.bodyless},
		{"chunked", &s.chunked}, {"finalChunk", &s.finalChunk}, {"accepted", &s.accepted},
		{"delivered", &s.delivered}, {"sock", &s.sock}, {"stream", &s.stream}, {"cancelled", &s.cancelled},
	}
	for f in bools {
		b, bok := itf_bool(rec[f.name])
		if !bok { return s, false }
		f.dst^ = b
	}
	return s, true
}

// ------------------------------------------------- production replay driver --
//
// Drives the real Decoder and the real stream dispatch helper from the decoded
// (op, arg, flag) inputs only. Nothing here reads the expected state to decide
// a transition; the expected state is only compared afterwards.

@(private = "file")
Rec :: struct {
	calls:     int,
	sum:       u64,
	stop_next: bool, // the decoded flag: the callback answers Stop for this slice
}

@(private = "file")
rec_proc :: proc(user: rawptr, data: []u8) -> Stream_Action {
	r := (^Rec)(user)
	r.calls += 1
	r.sum += u64(len(data))
	if r.stop_next { return .Stop }
	return .Continue
}

@(private = "file")
Prod :: struct {
	dec:       Decoder,
	cap:       u64,
	stream:    bool,
	count:     u64, // bytes handed to the sink
	rec:       Rec,
	cancelled: bool,
	done:      bool,
	failed:    bool,
	payload:   [16]u8,
}

@(private = "file")
prod_feed :: proc(p: ^Prod, text: string) -> Step {
	_, step, _ := decoder_feed(&p.dec, transmute([]u8)text)
	return step
}

@(private = "file")
prod_step :: proc(t: ^testing.T, p: ^Prod, op: Mop, arg: int, flag: bool) {
	switch op {
	case .Validate_Ok, .Dial_Tls, .Dial_Plain_Loopback, .Trust_Ok, .Send_Done:
	case .Validate_Bad, .Dial_Plain_Denied, .Dial_Fail, .Trust_Bad, .Reject, .Bad_Framing, .Eof, .Timeout:
		p.failed = true
	case .Interim:
		testing.expect_value(t, prod_feed(p, "HTTP/1.1 100 Continue\r\n\r\n"), Step.Need_More)
	case .Final_Head:
		text := fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", arg)
		if flag { text = fmt.tprintf("HTTP/1.1 304 Not Modified\r\nContent-Length: %d\r\n\r\n", arg) }
		testing.expect_value(t, prod_feed(p, text), Step.Head_Ready)
	case .Final_Head_Chunked:
		testing.expect_value(t, prod_feed(p, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"), Step.Head_Ready)
	case .Accept:
		if e := decoder_begin_body(&p.dec, p.cap); e != .None {
			p.failed = true
		} else {
			p.stream = flag
			if p.dec.phase == .Complete { p.done = true }
		}
	case .Body_Bytes:
		_, step, payload := decoder_feed(&p.dec, p.payload[:arg])
		testing.expect_value(t, step, Step.Data)
		testing.expect_value(t, len(payload), arg)
		if p.stream {
			p.rec.stop_next = flag
			e := stream_deliver(nil, 0, rec_proc, &p.rec, payload, &p.count)
			if e == .Cancelled {
				p.cancelled = true
				p.failed = true
				return
			}
			testing.expect_value(t, e, Error.None)
		} else {
			p.count += u64(len(payload))
		}
		if p.dec.phase == .Complete {
			_, fin, _ := decoder_feed(&p.dec, nil)
			testing.expect_value(t, fin, Step.Complete)
			p.done = true
		}
	case .Chunk_Size_Line:
		if prod_feed(p, fmt.tprintf("%x\r\n", arg)) == .Failed { p.failed = true }
	case .Chunk_Crlf:
		testing.expect_value(t, prod_feed(p, "\r\n"), Step.Need_More)
	case .Trailer_Field:
		testing.expect_value(t, prod_feed(p, "X-T: 1\r\n"), Step.Need_More)
	case .Trailer_End:
		step := prod_feed(p, "\r\n")
		testing.expect_value(t, step, Step.Complete)
		p.done = true
	}
}

@(private = "file")
prod_compare :: proc(t: ^testing.T, p: ^Prod, got: Mstate) {
	testing.expect_value(t, p.stream, got.stream)
	testing.expect_value(t, p.count, u64(got.committed))
	testing.expect_value(t, p.dec.committed, u64(got.committed))
	testing.expect_value(t, p.rec.calls, got.calls)
	testing.expect_value(t, p.cancelled, got.cancelled)
	if p.stream { testing.expect_value(t, p.rec.sum, p.count) }
	testing.expect_value(t, p.done, got.phase == .Done)
	testing.expect_value(t, p.failed, got.phase == .Failed)
}

// Replays one ITF document. Returns the number of states compared.
@(private = "file")
replay_itf :: proc(t: ^testing.T, data: []u8, label: string) -> int {
	root, perr := json.parse(data, parse_integers = true)
	if perr != .None {
		testing.expect(t, false, fmt.tprintf("%s: unparsable ITF %v", label, perr))
		return 0
	}
	defer json.destroy_value(root)
	doc, is_doc := root.(json.Object)
	if !is_doc {
		testing.expect(t, false, "ITF root is not an object")
		return 0
	}
	states, has_states := doc["states"].(json.Array)
	if !has_states {
		testing.expect(t, false, "ITF has no states")
		return 0
	}
	model: Mstate
	prod: Prod
	prod_ready := false
	defer if prod_ready { decoder_destroy(&prod.dec) }
	checked := 0
	for st, i in states {
		so, is_obj := st.(json.Object)
		op_name, op_ok := so["op"].(json.String)
		arg, arg_ok := itf_int(so["arg"])
		flag, flag_ok := itf_bool(so["flag"])
		rec, rec_ok := so["s"].(json.Object)
		if !is_obj || !op_ok || !rec_ok || !arg_ok || !flag_ok {
			testing.expect(t, false, fmt.tprintf("%s: malformed state %d", label, i))
			return checked
		}
		got, dok := itf_decode(rec)
		testing.expect(t, dok, fmt.tprintf("%s: undecodable state %d", label, i))
		if !dok { return checked }
		if i == 0 {
			testing.expect_value(t, string(op_name), "init")
			model = Mstate{cap = arg}
			if !testing.expect_value(t, decoder_init(&prod.dec, false, 1 << 20, context.allocator), Error.None) { return checked }
			prod_ready = true
			prod.cap = u64(arg)
			for k in 0 ..< len(prod.payload) { prod.payload[k] = 'x' }
		} else {
			mop, known := mop_from_name(string(op_name))
			testing.expect(t, known, fmt.tprintf("%s: unknown op %s", label, op_name))
			if !known { return checked }
			next, stepped := m_step(model, mop, arg, flag)
			testing.expect(t, stepped, fmt.tprintf("%s: model refuses %s at step %d", label, op_name, i))
			if !stepped { return checked }
			model = next
			// Production path from the same decoded inputs, never from `got`.
			prod_step(t, &prod, mop, arg, flag)
		}
		if prod_ready { prod_compare(t, &prod, got) }
		same := model == got
		testing.expect(t, same, fmt.tprintf("%s: step %d (%s) diverged\n model %v\n trace %v", label, i, op_name, model, got))
		if !same { return checked }
		checked += 1
	}
	return checked
}

// ----------------------------------------------------------- sample trace --

Itf_Step :: struct {
	op:   Mop,
	arg:  int,
	flag: bool,
}

@(private = "file")
render_state :: proc(b: ^strings.Builder, s: Mstate, op: string, arg: int, flag: bool, index: int) {
	big :: proc(n: int) -> string {
		return fmt.tprintf("{{\"#bigint\":\"%d\"}}", n)
	}
	// Escape JSON braces in Odin format strings.
	fmt.sbprintf(b, "{{\"#meta\":{{\"index\":%d}},\"s\":{{", index)
	fmt.sbprintf(b, "\"phase\":{{\"tag\":\"%v\",\"value\":{{\"#tup\":[]}}}},", s.phase)
	fmt.sbprintf(b, "\"cap\":%s,\"attempts\":%s,\"interim\":%s,", big(s.cap), big(s.attempts), big(s.interim))
	fmt.sbprintf(b, "\"remaining\":%s,\"committed\":%s,\"trailers\":%s,", big(s.remaining), big(s.committed), big(s.trailers))
	fmt.sbprintf(b, "\"opened\":%s,\"closed\":%s,", big(s.opened), big(s.closed))
	fmt.sbprintf(b, "\"authorized\":%t,\"tls\":%t,\"sent\":%t,\"bodyless\":%t,", s.authorized, s.tls, s.sent, s.bodyless)
	fmt.sbprintf(b, "\"chunked\":%t,\"finalChunk\":%t,\"accepted\":%t,", s.chunked, s.finalChunk, s.accepted)
	fmt.sbprintf(b, "\"delivered\":%t,\"sock\":%t,", s.delivered, s.sock)
	fmt.sbprintf(b, "\"stream\":%t,\"calls\":%s,\"cancelled\":%t,", s.stream, big(s.calls), s.cancelled)
	fmt.sbprintf(b, "\"stopBefore\":%s,\"stopLen\":%s}},", big(s.stopBefore), big(s.stopLen))
	fmt.sbprintf(b, "\"op\":\"%s\",\"arg\":%s,\"flag\":%t}}", op, big(arg), flag)
}

// Renders an ITF document for `cap` and the given steps. Independent of the
// replay path: it only serializes the states m_step produces.
@(private = "file")
render_itf :: proc(cap: int, steps: []Itf_Step) -> string {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, "{\"#meta\":{\"format\":\"ITF\"},\"vars\":[\"s\",\"op\",\"arg\",\"flag\"],\"states\":[")
	model := Mstate{cap = cap}
	render_state(&b, model, "init", cap, false, 0)
	for st, i in steps {
		next, ok := m_step(model, st.op, st.arg, st.flag)
		if !ok { break }
		model = next
		strings.write_string(&b, ",")
		render_state(&b, model, fmt.tprintf("%v", st.op), st.arg, st.flag, i + 1)
	}
	strings.write_string(&b, "]}")
	return strings.to_string(b)
}

@(test)
test_itf_replay_sample_traces :: proc(t: ^testing.T) {
	chunked := []Itf_Step{
		{.Validate_Ok, 0, false}, {.Dial_Plain_Loopback, 0, false}, {.Send_Done, 0, false}, {.Interim, 0, false},
		{.Final_Head_Chunked, 0, false}, {.Accept, 0, false}, {.Chunk_Size_Line, 2, false}, {.Body_Bytes, 2, false},
		{.Chunk_Crlf, 0, false}, {.Chunk_Size_Line, 0, false}, {.Trailer_Field, 0, false}, {.Trailer_End, 0, false},
	}
	json_text := render_itf(2, chunked)
	testing.expect_value(t, replay_itf(t, transmute([]u8)json_text, "chunked"), len(chunked) + 1)

	tls_timeout := []Itf_Step{{.Validate_Ok, 0, false}, {.Dial_Tls, 0, false}, {.Trust_Ok, 0, false}, {.Send_Done, 0, false}, {.Timeout, 0, false}}
	json2 := render_itf(0, tls_timeout)
	testing.expect_value(t, replay_itf(t, transmute([]u8)json2, "tls-timeout"), len(tls_timeout) + 1)
}

@(private = "file")
witness_final :: proc(cap: int, steps: []Itf_Step) -> Mstate {
	model := Mstate{cap = cap}
	for st in steps {
		next, ok := m_step(model, st.op, st.arg, st.flag)
		if !ok { break }
		model = next
	}
	return model
}

// Deterministic stream witnesses, so random sampling cannot silently miss
// cancellation. Each is replayed through the model and the production decoder
// plus stream dispatch.
@(test)
test_itf_stream_witnesses :: proc(t: ^testing.T) {
	prefix := [?]Itf_Step{{.Validate_Ok, 0, false}, {.Dial_Plain_Loopback, 0, false}, {.Send_Done, 0, false}}

	// (1) The final fixed slice answers Stop: cancelled, not done.
	fixed_stop := slice_concat(prefix[:], []Itf_Step{
		{.Final_Head, 2, false}, {.Accept, 0, true}, {.Body_Bytes, 1, false}, {.Body_Bytes, 1, true},
	})
	fin := witness_final(2, fixed_stop)
	testing.expect(t, m_safe(fin) && fin.cancelled && fin.phase == .Failed && !fin.chunked)
	testing.expect(t, fin.calls == 2 && fin.committed == 2 && fin.stopBefore == 1 && fin.stopLen == 1)
	text := render_itf(2, fixed_stop)
	testing.expect_value(t, replay_itf(t, transmute([]u8)text, "fixed-final-stop"), len(fixed_stop) + 1)

	// (2) A chunked body continues through one chunk, then Stop on the second.
	chunk_stop := slice_concat(prefix[:], []Itf_Step{
		{.Final_Head_Chunked, 0, false}, {.Accept, 0, true}, {.Chunk_Size_Line, 1, false}, {.Body_Bytes, 1, false},
		{.Chunk_Crlf, 0, false}, {.Chunk_Size_Line, 1, false}, {.Body_Bytes, 1, true},
	})
	fin = witness_final(2, chunk_stop)
	testing.expect(t, m_safe(fin) && fin.cancelled && fin.chunked && fin.calls == 2 && fin.committed == 2)
	text = render_itf(2, chunk_stop)
	testing.expect_value(t, replay_itf(t, transmute([]u8)text, "chunked-continue-stop"), len(chunk_stop) + 1)

	// (3) A bodyless stream completes with no callback.
	bodyless := slice_concat(prefix[:], []Itf_Step{{.Final_Head, 0, true}, {.Accept, 0, true}})
	fin = witness_final(2, bodyless)
	testing.expect(t, m_safe(fin) && fin.phase == .Done && fin.stream && fin.calls == 0 && !fin.cancelled)
	text = render_itf(2, bodyless)
	testing.expect_value(t, replay_itf(t, transmute([]u8)text, "bodyless-stream"), len(bodyless) + 1)

	// (4) An oversized fixed body is refused in the head: no sink, no call.
	oversized := slice_concat(prefix[:], []Itf_Step{{.Final_Head, 2, false}, {.Accept, 0, true}})
	fin = witness_final(1, oversized)
	testing.expect(t, m_safe(fin) && fin.phase == .Failed && !fin.stream && fin.calls == 0)
	text = render_itf(1, oversized)
	testing.expect_value(t, replay_itf(t, transmute([]u8)text, "oversized-fixed"), len(oversized) + 1)

	// (5) A second chunk beyond the ceiling is refused before any of it is offered.
	over_chunk := slice_concat(prefix[:], []Itf_Step{
		{.Final_Head_Chunked, 0, false}, {.Accept, 0, true}, {.Chunk_Size_Line, 1, false}, {.Body_Bytes, 1, false},
		{.Chunk_Crlf, 0, false}, {.Chunk_Size_Line, 2, false},
	})
	fin = witness_final(2, over_chunk)
	testing.expect(t, m_safe(fin) && fin.phase == .Failed && fin.stream && fin.calls == 1 && fin.committed == 1 && !fin.cancelled)
	text = render_itf(2, over_chunk)
	testing.expect_value(t, replay_itf(t, transmute([]u8)text, "oversized-second-chunk"), len(over_chunk) + 1)

	// A stop on a non-stream sink is not a transition of the model.
	_, stepped := m_step(witness_final(2, slice_concat(prefix[:], []Itf_Step{{.Final_Head, 1, false}, {.Accept, 0, false}})), .Body_Bytes, 1, true)
	testing.expect(t, !stepped)
}

@(private = "file")
slice_concat :: proc(a, b: []Itf_Step) -> []Itf_Step {
	out := make([]Itf_Step, len(a) + len(b), context.temp_allocator)
	copy(out, a)
	copy(out[len(a):], b)
	return out
}

@(test)
test_itf_replay_generated :: proc(t: ^testing.T) {
	trace_count := #config(HTTP_ITF_COUNT, 0)
	for i in 0 ..< trace_count {
		path := fmt.tprintf(".raven/http/trace-%d.itf.json", i)
		data, err := os.read_entire_file(path, context.allocator)
		if !testing.expect(t, err == nil, path) {return}
		defer delete(data)
		testing.expect(t, replay_itf(t, data, path) > 1)
	}
}
