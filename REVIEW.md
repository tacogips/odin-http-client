# Independent Source and Functional Review

**Verdict: Approved (with Minor Non-Blocking Follow-Up Notes)**

Reviewed repository at commit `61726a8` plus the staged idle-deadline fix in `odin/http/exchange.odin` and `tests/consumer/deadline_test.odin` (verified cleanly with `mise run test`, exit `0`, offline on macOS with Odin `dev-2026-12-nightly:709b1cf`).

All six blocking design-review corrections (`B1`–`B6` in `DESIGN-REVIEW.md`) are implemented cleanly. The strict Soko HTTP/1.1 transport (`perform`, `perform_with`, `response_destroy`, exact targets, explicit `Host`, offline TLS, deadlines, limits, error redaction, no redirects/retries/global state/external dependencies) is preserved, and the Noko REST additions (`.PATCH`, `new_request`/`auto_host`, and bounded synchronous `.Stream` delivery with `.Stop`/`.Cancelled`) satisfy the stated invariants across Lean 4, Quint, production ITF replay, native tests, and external consumer binaries.

---

## Independent Verification Evidence

All commands were executed offline in the foreground from the repository root with isolated temporary directories via `scripts/odin_paths.py`. Complete logs are preserved under `.raven/`.

| Check | Command | Exit | Log | Result |
| --- | --- | --- | --- | --- |
| Full test suite (current tree incl. staged `exchange.odin` + `deadline_test.odin`) | `mise run test` | `0` | `.raven/review-final-mise-test.log` | `build:tls`, `build:port-raven`, `test:http`, `test:tls`, `test:consumer` all passed (`78.59s`). Lean: `axiom audit ok` (176 decls, 99 theorems, standard axioms only). Quint: `--backend=rust --seed=12345` 1000 samples / 100 traces `[ok]`. Odin `odin/http`: 71/71 tests passed with `ODIN_TEST_FAIL_ON_BAD_MEMORY=true -vet` (0 leaks). Directed Quint replay: 6/6 passed, 23/23 mutated observables rejected. TLS loopback: 9/9 passed. Consumer: `deps.py`, `examples.py`, 3/3 allocation/deadline tests, `-o:none` & `-o:speed` loopback + linkage checks all passed. |
| Full test suite at clean `HEAD` (`61726a8`) | `mise run test` | `0` | `.raven/review-mise-test-head.log` | All targets passed (`71.73s`; 71/71 `odin/http`, 9/9 TLS, 2/2 consumer unit tests, `examples.py`, 6/6 directed replay, 23/23 mutations). |
| Odin static check (`-vet`) | `mise exec -- odin check odin/http -vet -no-entry-point` | `0` | `.raven/review-odin-check.log` | Clean, zero warnings/errors. |
| Standalone Lean 4 check | `mise exec -- lean odin/http/proofs/Verified.lean` | `0` | `.raven/review-lean-standalone.log` | Clean, zero warnings/errors, zero `sorry`. |
| Independent Quint simulation (alternate seed) | `mise exec -- quint run odin/http/specs/http.qnt --backend=rust --invariant=safe --max-samples=2000 --max-steps=60 --seed=99999` | `0` | `.raven/review-quint-seed99999.log` | `[ok] No violation found` (2000 samples, max len 8, avg 2.88). |
| External consumer dependency boundary | `mise exec -- python3 -B .agents/skills/odin-package-design/scripts/deps.py tests/consumer --require odin/http --forbid vendor/raven` | `0` | `.raven/review-deps-final.log` | Transitive sources: `.raven/tls`, `odin/http`, `tests/consumer` only (no `vendor/raven`). |
| `USAGE.md` compilation & execution | `mise exec -- python3 -B tests/consumer/examples.py` | `0` | `.raven/review-examples-final.log` | All 6 Odin blocks compiled with `-vet` and in-memory exchange passed. |
| Consumer unit tests (`deadline_test.odin` + `allocation_test.odin`) | `mise exec -- odin test tests/consumer -vet -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true -out:.raven/review-consumer-test` | `0` | `.raven/review-consumer-test.log` | 3/3 tests passed (`allocation_rollback`, `stream_allocations`, `late_terminal_chunk`), zero tracked leaks. |
| Native library linkage | `otool -L .raven/tls-client .raven/consumer-none .raven/consumer-speed` | `0` | `.raven/review-final-mise-test.log` | Only macOS `CoreFoundation`, `Security`, `Foundation`, and `libSystem.B.dylib`. No `libcurl`, `libssl`, or `libcrypto`. |

---

## Invariant & Contract Recheck

### 1. Public API & Strict Transport Preservation (`types.odin`, `perform.odin`, `request.odin`, `uri.odin`, `tls_gate.odin`)
- **Preserved signatures:** `perform(req, allocator)`, `perform_with(req, dialer, allocator)`, and `response_destroy(&resp)` are unchanged. Direct `Request` values default `auto_host = false`, requiring exactly one caller `Host` matching `Target.authority` byte-for-byte in its original position.
- **New REST surface:** `Method.PATCH`, `Error.Cancelled`, `Sink_Action.Stream`, `Stream_Action {.Continue, .Stop}`, `Stream_Proc`, `Decision.stream`, `Request.auto_host`, and `new_request(method, uri, headers, body)` (borrowing only, `auto_host = true`, `limits = default_limits()`, zero parsing/allocation/I/O). Explicit `0` byte limits remain `0`.
- **Outbound head (`request.odin:53-147`):** `build_request_head` keeps its 5-argument default (`auto_host: bool = false`), validates unknown `Method` and nonempty `HEAD` first, scans headers in one pass without mutating caller memory (rejecting any caller `Host` when `auto_host == true`, even if matching `t.authority`, ahead of `MAX_FIELDS` checks so `128` headers with a forbidden `Host` returns `.Invalid_Input`), emits `Host: <authority>\r\n` first for `auto_host`, generates `Content-Length` for nonempty bodies and empty `PUT`/`POST`/`PATCH`, and performs all field-count, line-length, and head-byte checks strictly by subtraction.
- **Global state & redaction:** No global mutable state exists in `odin/http` (only file-private `HTTP11_ALPN := [1]tls.Alpn_Protocols{.Http_1_1}` in `tls_gate.odin:19`). `Failure` exposes only `{err, phase, status, committed}` with no URI, header, body, user data, or path leakage. No provider-specific logic.

### 2. Decoder Bounds, Streaming Semantics & Deadlines (`decoder.odin`, `exchange.odin`)
- **Unified `expected` vs `cap` precedence:** `Decoder` stores `expected: Maybe(u64)` via `decoder_begin_body(d, cap, expected = nil)`. At `.Head_Ready` (`exchange.odin:272-280`), `exp > cap` is rejected unconditionally (including `.Chunked`) with `.Limit`, then fixed `length > cap` with `.Limit`, then fixed `length != exp` with `.Length_Mismatch`. At `feed_chunk_size` (`decoder.odin:373-376`) and defensively in `feed_once` (`.Fixed` and `.Chunk_Data`, `decoder.odin:261-277`), policy `cap` always takes precedence (`.Limit`) over `expected` overrun (`.Length_Mismatch`) before delivering any bytes of the offending chunk, across all three sinks.
- **Streaming storage & isolation:** `exchange.odin` switches exhaustively on `decision.action` at `.Head_Ready`, `.Data`, and `.Complete`. `mem_buf` is initialized with zero capacity (`0`) and never reserved, appended, or copied for `.Stream` or `.File`. Declared fixed lengths above `max(int)` (e.g. `2^63`) are admitted within a `u64` stream cap without proportional reservation (`stream_test.odin:578-591`). Peak tracked memory for a 300 KB streamed body stays below `2 * SCRATCH_BYTES` (128 KiB) with zero leaks (`stream_test.odin:610-639`).
- **Cancellation & prefix accounting (`exchange.odin:131-152, 290-338`):** `stream_deliver` checks pre-call expiry (`.Timeout`, `0` increment), invokes `cb(user, payload)`, adds `u64(len(payload))` to `count` immediately, switches exhaustively on `Stream_Action` (`.Stop -> .Cancelled` winning over simultaneous expiry; unknown enum -> `.Invalid_Input`), and checks post-call expiry on `.Continue` (`.Timeout` with slice counted). On `.Stop`, `exchange` returns immediately in `.Body` with `committed = count`, discarding unread `scratch`, skipping `.Complete`/draining/further reads, and closing the connection once via `defer`.
- **Late-read idle deadline checks (`exchange.odin:290-292, 323-325`, staged):** Checking `expired(conn, idle_deadline)` at the top of `case .Data` (before touching any sink or refreshing `idle_deadline`) and at `case .Complete` closes a race where a late successful `conn.read` delivering either a final `0\r\n\r\n` terminator or a late chunk could otherwise succeed or retroactively renew the idle deadline. Verified by `tests/consumer/deadline_test.odin`.

### 3. Formal Model & Proof Relevance (`Verified.lean`, `http.qnt`, `model.odin`, `itf_test.odin`, `tests/replay/`)
- **Lean 4 (`odin/http/proofs/Verified.lean:251-494`):** Directly models the public `.Stream` prefix-accounting contract over `Http.consume` (`numeric.odin:36-39`). Proves `streamFold_invariant` across all three outcomes (`ok`, `cancelled`, `limitExceeded`), `streamFold_stop_prefix` (stopping slice included and suffix irrelevant), `streamFold_over_budget_no_call` (no call or count change even when the over-budget offer carries `.stop`), `streamFold_pos_calls_le_committed`, and concrete `U64_MAX = 2^64 - 1` instantiations. Scope is documented honestly: arithmetic and prefix semantics only (framing, `expected`, timeouts, and TLS/OS I/O are verified by Quint and native tests).
- **Quint (`odin/http/specs/http.qnt`) & `odin/http/model.odin`:** Exact 1-to-1 correspondence across all 13 phases, 23 state fields (adding `stream`, `calls`, `cancelled`, `stopBefore`, `stopLen`), 22 actions, and all 9 new stream conjuncts in `safe`/`m_safe`. `accept(isStream)` keeps `accepted = false` and `stream = false` on oversized fixed bodies; `bodyBytes(k, stop)` enforces `stop implies s.stream` and checks `if (stop)` ahead of fixed-body `Done` completion.
- **ITF replay & mutation resistance (`itf_test.odin`, `tests/replay/streams.qnt`, `tests/replay/mutations.py`):**
  - `prod_step` drives the real production `Decoder` (`decoder_init`, `decoder_feed`, `decoder_begin_body`) and `@(private) stream_deliver` purely from decoded `(op, arg, flag)` inputs without reading expected state `got`; `prod_compare` checks stream mode, `count`, `dec.committed`, `rec.calls`, `rec.sum`, `cancelled`, `done`, and `failed` at every step.
  - **Random-walk coverage note:** Inspecting the 100 generated traces from `quint run --seed=12345 --max-samples=1000 --max-steps=60 --n-traces=100` shows that because early failure branches dominate random walks (average trace length 2.84), only `2/100` traces reach `accepted`, `1/100` reaches `stream`, and `0/100` reach `cancelled` or `calls > 0`. This is well mitigated by: (1) 6 independent Quint-generated directed traces in `tests/replay/streams.qnt` (`fixedStop`, `chunkStop`, `chunkSuccess`, `oversized`, `fixedOversized`, `noBody`) replayed through `.raven/itf-guard`, (2) 5 embedded witnesses in `itf_test.odin`, (3) `tests/replay/mutations.py` confirming rejection of single-field mutations across all 23 observables, and (4) exhaustive finite-space BFS in `test_model_exhaustive_safety`.

---

## Non-Blocking Findings (Reproducible Follow-Up Items)

### N1. Weakened reachability predicate for fixed-final cancellation in `test_model_exhaustive_safety`
- **Where:** `odin/http/http_test.odin:733`
- **Observation:** `if s.cancelled && !s.chunked { reached_stream_fixed_final_cancel = true }` matches any fixed-body cancellation (including mid-body cancellation where `s.remaining > 0`), not specifically final-slice cancellation (`s.remaining == 0`).
- **Impact:** Low/non-blocking. Fixed-final cancellation is still verified deterministically in `odin/http/itf_test.odin:343-350` and `tests/replay/streams.qnt:13-15`.
- **Suggested fix:** Tighten the predicate to `if s.cancelled && !s.chunked && s.remaining == 0 { reached_stream_fixed_final_cancel = true }`.

### N2. Minor acceptance-matrix gaps in `odin/http/stream_test.odin`
- **Where:** `odin/http/stream_test.odin:455, 496-575`
- **Observation:**
  1. `test_expected_length_and_cap_priority` iterates over `[]Sink_Action{.Stream, .Memory}`, omitting `.File` for chunked `expected > cap` and chunked `expected` overrun (`DESIGN-REVIEW.md:261`).
  2. `test_stream_deadlines` covers `decide` expiring `idle` on a coalesced-body response, but does not include explicit `.Stream` tests for (a) `decide` expiring `idle` on a bodyless `204`/`Content-Length: 0` response, (b) pre-callback expired entry on `.Data` (`read_adv` expiring `idle` before callback -> `.Timeout` with `calls == 0`, `committed == 0`), or (c) chunk/trailer metadata-only stalls under `.Stream` (these code paths are shared with `.Memory` and exercised in `http_test.odin:509-540` and `tests/consumer/deadline_test.odin`).
- **Impact:** Low/non-blocking; the production checks in `exchange.odin:271-280, 290-297, 323-325` and `decoder.odin:373-376` enforce all of these uniformly.

### N3. Offline TLS fixture does not yet exercise `.PATCH` / `new_request` / `.Stream`
- **Where:** `tests/tls/main.odin`, `tests/tls/check.py`
- **Observation:** `tests/tls` still exercises only buffered `.GET` with explicit `Host`. The new REST/streaming API is exercised externally over plaintext loopback in `tests/consumer/main.odin` and via fake dialer in `tests/consumer/allocation_test.odin` and `tests/consumer/deadline_test.odin`.
- **Impact:** Low/non-blocking; TLS transport (`tls_gate.odin`) is independent of HTTP method and response sink, and all 9 TLS cases pass cleanly on loopback.

### N4. Minor stale field comments in `odin/http/types.odin`
- **Where:** `odin/http/types.odin:76, 145, 182`
- **Observation:** Comments on `Limits.max_response` (`"for memory"`), `Decision.limit` (`"applied together with the file capacity"`), and `Response.body` (`"nil for file sinks and empty bodies"`) predate `.Stream` and omit mentioning stream sinks.
- **Impact:** Documentation clarity only.

### N5. Uncommitted staged changes in working tree
- **Where:** Git index atop `61726a8` (`M odin/http/exchange.odin`, `A tests/consumer/deadline_test.odin`).
- **Observation:** The late-read idle-deadline fix and its regression test are staged and pass the full `mise run test` suite (`.raven/review-final-mise-test.log`), but have not yet been committed. (This review made no git writes.)

## Coordinator follow-up

After the independent review, the fixed-body witness now requires zero
remaining bytes (N1). The native suite covers file-region limits, bodyless
selection at expiry, a late first payload and trailer-only expiry (N2).
The TLS peer verifies the exact automatic Host and PATCH bytes, sends
a single chunk without the terminator and requires a clean TLS shutdown
after the callback stops (N3). Sink comments now cover stream ownership
and limits (N4). Commit `ee83e75` contains the idle-deadline repair and
the two-read regression (N5).
