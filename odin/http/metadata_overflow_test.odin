package http

import "core:testing"

// A saturated metadata counter must fail without wrapping in either framing state.
@(test)
test_chunk_metadata_saturated :: proc(t: ^testing.T) {
	phases := [2]Dphase{.Chunk_Size, .Chunk_Crlf}
	for phase in phases {
		d := Decoder{phase = phase, meta_limit = max(u64), meta_total = max(u64)}
		input := phase == .Chunk_Size ? "1" : "\r"
		n, step, _ := decoder_feed(&d, transmute([]u8)input)
		testing.expect_value(t, n, 1)
		testing.expect_value(t, step, Step.Failed)
		testing.expect_value(t, d.err, Error.Limit)
		testing.expect_value(t, d.meta_total, max(u64))
	}
}

// The last representable metadata byte is accepted; the next must fail.
@(test)
test_chunk_metadata_last_byte :: proc(t: ^testing.T) {
	d := Decoder{phase = .Chunk_Size, meta_limit = max(u64), meta_total = max(u64) - 1}
	n, step, _ := decoder_feed(&d, transmute([]u8)string("1"))
	testing.expect_value(t, n, 1)
	testing.expect(t, step != .Failed)
	testing.expect_value(t, d.meta_total, max(u64))
	n, step, _ = decoder_feed(&d, transmute([]u8)string("2"))
	testing.expect_value(t, n, 1)
	testing.expect_value(t, step, Step.Failed)
	testing.expect_value(t, d.err, Error.Limit)
	testing.expect_value(t, d.meta_total, max(u64))
}

// CRLF framing also accepts the last representable metadata byte only once.
@(test)
test_chunk_crlf_metadata_last_byte :: proc(t: ^testing.T) {
	d := Decoder{phase = .Chunk_Crlf, meta_limit = max(u64), meta_total = max(u64) - 1}
	n, step, _ := decoder_feed(&d, transmute([]u8)string("\r"))
	testing.expect_value(t, n, 1)
	testing.expect(t, step != .Failed)
	testing.expect_value(t, d.meta_total, max(u64))
	n, step, _ = decoder_feed(&d, transmute([]u8)string("\n"))
	testing.expect_value(t, n, 1)
	testing.expect_value(t, step, Step.Failed)
	testing.expect_value(t, d.err, Error.Limit)
	testing.expect_value(t, d.meta_total, max(u64))
}
