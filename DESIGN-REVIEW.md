# Independent Review of `DESIGN.md`

**Verdict: Conditional Approval — 6 Blocking Design/Invariant Corrections Required Before Implementation**

`DESIGN.md` has the right overall architecture: it preserves `odin/http` as a single cohesive package, keeps the strict signed request path (`perform`, `perform_with`, `response_destroy`), adds `.PATCH` and `new_request` (`auto_host = true`, `default_limits()`), adds bounded synchronous `.Stream` delivery with `.Continue`/`.Stop`, and ties the new cancellation/prefix invariant to Lean 4, Quint, `model.odin`, and ITF replay.

However, cross-checking `DESIGN.md` against the current sources (`types.odin`, `request.odin`, `perform.odin`, `decoder.odin`, `exchange.odin`, `net_dialer.odin`, `proofs/Verified.lean`, `specs/http.qnt`, `model.odin`, `itf_test.odin`, `http_test.odin`) reveals **six blocking issues** where the proposal either conflicts with Odin/Quint semantics, leaves an existing source bug unaddressed, or omits invariants needed for an unambiguous implementation. All six are resolved below in a definitive corrected contract for implementation.

---

## Blocking Findings and Invariant Corrections

### B1. `auto_host` prepending in `perform_with` creates a `MAX_FIELDS` error-precedence bug and leaves `int` overflow unfixed in `request.odin`
- **Where:** `DESIGN.md:22-24` vs `odin/http/perform.odin:36`, `odin/http/request.odin:33-84, 127-131`.
- **Problem:**
  1. `DESIGN.md` proposes prepending `Field{"Host", target.authority}` into a local `[MAX_FIELDS]Field` in `perform_with` after checking room by subtraction. If a caller passes `128` headers with `auto_host = true` where one header is a forbidden `Host` or contains CRLF injection, `perform_with` rejects on length (`.Limit`) before `build_request_head` inspects the fields, whereas `127` headers with the same forbidden `Host` returns `.Invalid_Input`. It also splits the Host invariant across two files, copies a 4 KiB stack array, and leaves direct callers/tests of `build_request_head` unable to test `auto_host = true`.
  2. Existing `request.odin:78,80,82,129` uses signed `int` addition (`len(headers) + generated`, `len(method_name) + 1 + len(t.origin) + ...`, `len(f.name) + 2 + len(f.value) + 2`, `len(b.buf) + len(s)`), contradicting `DESIGN.md`'s subtraction-check requirement.
  3. Existing `request.odin:33-42` returns `""` from `method_name` for invalid enum values without rejecting them in `build_request_head`.
- **Correction:** Handle `auto_host: bool = false` directly inside `build_request_head` (keeping existing 5-argument call sites valid). Validate unknown `Method` (`len(mname) == 0 -> .Invalid_Input`) and nonempty `HEAD` first, validate all caller fields in one pass (rejecting any caller `Host` when `auto_host == true`), then check field count, request line, generated `Host` line, each caller header line, and `head_put` total bytes strictly by subtraction.

### B2. `expected` vs policy `cap` is broken for chunked responses in `exchange.odin` and cannot be distinguished in `Decoder`
- **Where:** `DESIGN.md:42-43` vs `odin/http/exchange.odin:235-243`, `odin/http/decoder.odin:163, 218-234, 263-271, 357-365`.
- **Problem:**
  1. `exchange.odin:241` checks `if known && exp > cap`, which is **skipped** for `.Chunked` (and `HEAD`/`304`) because `known` is `false`. A chunked request with `cap = 50, expected = 100` is not rejected at the gate and delivers up to 50 bytes before failing.
  2. `Decoder` currently stores only a single `cap: u64`. Passing `min(cap, exp)` into `decoder_begin_body` collapses chunked expected-length overrun into `.Limit` instead of `.Length_Mismatch`. Passing only `cap` lets `.Memory`, `.File`, and `.Stream` deliver bytes past `expected` before failing at `.Complete`.
  3. `DESIGN.md` does not specify the `Decoder` extension, whether chunked `expected` enforcement applies to `.Memory`/`.File` as well as `.Stream`, or the gate error priority when both `length > cap` and `length != exp` hold.
- **Correction:** Add `expected: Maybe(u64)` to `Decoder` and extend `decoder_begin_body(d: ^Decoder, cap: u64, expected: Maybe(u64) = nil) -> Error`. Enforce this uniformly for **all** sinks (`.Memory`, `.File`, `.Stream`). Check policy cap before expected mismatch at both the head gate and the chunk gate (exact order in the contract below).

### B3. Deadline expiry and precedence at `.Head_Ready` and `.Data` are underspecified and miss existing `exchange.odin` races
- **Where:** `DESIGN.md:45-46` vs `odin/http/exchange.odin:210-270`, `odin/http/net_dialer.odin:27-43`.
- **Problem:**
  1. `exchange.odin:210-215` arms `idle_deadline` and invokes `req.decide` without first checking `expired(conn, req_deadline)`. If the final head read completed past `req_deadline` or after `Guard` already set `fired = 1` and called `shutdown`, `exchange` still calls `req.decide` and can falsely succeed on a bodyless response.
  2. `DESIGN.md` states "Check expiry after head selection too" without defining: (a) which deadline applies during `req.decide`, (b) whether explicit `.Reject` or invalid decision wins over simultaneous expiry, (c) that `idle_deadline` must **not** be reset after `req.decide`, and (d) the exact failure phase (`.Head`).
  3. `exchange.odin:259` (`.File` post-write check) tests `conn_now(conn) >= idle_deadline` instead of `expired(conn, idle_deadline)`, missing `conn.fired`.
  4. `DESIGN.md` does not specify behavior if `decision.stream` returns an out-of-range `Stream_Action` enum value or if `req.decide` returns an out-of-range `Sink_Action` enum value (current `exchange.odin:225-234` silently falls through to `.Memory`).
- **Correction:** Check `expired(conn, req_deadline)` at `.Head_Ready` before arming `idle_deadline` or calling `req.decide`; switch exhaustively on `decision.action` and `Stream_Action`; apply explicit precedence at both `.Head_Ready` and `.Data` (reject/stop/invalid-input before post-callback expiry); never refresh `idle_deadline` on `req.decide`; use `expired(conn, idle_deadline)` consistently everywhere.

### B4. Odin `[]u8` slices have no capacity field, and `exchange.odin`'s `!to_file` branches would break `.Stream`
- **Where:** `DESIGN.md:41, 44` vs `odin/http/exchange.odin:170, 244-249, 253-265, 277-288`.
- **Problem:**
  1. `DESIGN.md:41` says "Bound the view's capacity to its length." In Odin, `[]u8` (`runtime.Raw_Slice`) has only `data` and `len`—there is no capacity field or 3-index slice syntax (that is a Go construct). Read-only and non-retention semantics are an API contract on the borrowed `payload: []u8` view (which is already disjoint from unread `data[pos:]` in `scratch`).
  2. `exchange.odin:244` uses `if !to_file && dec.plan.kind == .Fixed` (which would erroneously apply the `max(int)` check and `reserve(&mem_buf, ...)` to `.Stream`), and `exchange.odin:253` uses `if to_file ... else`.
- **Correction:** Replace the `to_file` boolean branches with exhaustive `switch decision.action` at `.Head_Ready`, `.Data`, and `.Complete`. Keep `mem_buf: [dynamic]u8` uninitialized (zero value) unless `decision.action == .Memory`. Drop the impossible Odin slice-capacity requirement and document the read-only/lifetime contract on `[]u8`.

### B5. Quint `specs/http.qnt` + `model.odin` transitions have missing guards, branch-order hazard, and simulator sampling pitfall
- **Where:** `DESIGN.md:54` vs `odin/http/specs/http.qnt:158-179, 236-268`, `odin/http/model.odin:143-165, 196-217`.
- **Problem:**
  1. **`Accept(isStream)` on oversized fixed body (`s.remaining > s.cap`):** Must transition to `failState(s)` with `accepted = false` and `stream = false`, so `s.stream implies s.accepted` holds unconditionally.
  2. **`Body_Bytes(k, stop)` when `s.stream == false`:** `DESIGN.md` does not guard `stop implies s.stream` nor restrict `calls += 1` to `s.stream == true`. Without that guard, non-stream sinks could cancel or increment `calls`.
  3. **`Body_Bytes(k, stop)` on final fixed slice (`s.phase == Body` and `s.remaining == k`):** `if (stop)` must take precedence over `if (s.phase == Body) doneState(...)`; otherwise a final-slice `Stop` transitions to `Done` instead of `Failed`.
  4. **Quint simulator sampling:** Sampling `nondet stop = Set(true, false).oneOf()` unconditionally in `action step` wastes half of non-stream `bodyBytes` draws on disabled `stop = true`. Sample `nondet stop = (if (s.stream) Set(true, false) else Set(false)).oneOf()` in `step` while still keeping `stop implies s.stream` inside `bodyBytes`.
  5. **Strengthened `safe`/`m_safe`:** Must also assert `s.stream implies s.accepted`, `(not(s.stream)) implies (s.calls == 0 and not(s.cancelled))`, `s.calls >= 0 and s.calls <= s.committed`, `(s.calls > 0) implies (s.stream and s.accepted and s.delivered)`, `(s.stream and s.delivered) implies s.calls >= 1`, `s.bodyless implies (s.calls == 0 and not(s.cancelled))`, `(s.phase == Done) implies not(s.cancelled)`, and `not(s.cancelled) implies (s.stopBefore == 0 and s.stopLen == 0)`.

### B6. Lean 4 and ITF replay contracts have precision gaps (over-budget `.stop`, `P` linkage, and production replay without peeking at expected state)
- **Where:** `DESIGN.md:51-55` vs `odin/http/proofs/Verified.lean:169-250`, `odin/http/itf_test.odin:49-201`, `.codex/skills/raven-quint/SKILL.md`.
- **Problem:**
  1. **Lean 4 (`Verified.lean`):** `DESIGN.md` does not require proving that an over-budget offer carrying `.stop` still yields limit-exceeded (not cancelled) with zero callback increment, nor does it explicitly connect the observed-length sequence `P` to both `committed = sum(P) ≤ C` and `calls = length(P)` across all three outcomes (`ok`, `cancelled`, `limitExceeded`).
  2. **ITF replay (`itf_test.odin`):** `DESIGN.md` says to exercise a private stream helper during replay, but a bare dispatch helper alone does not know whether `Accept` rejected an oversized fixed body or whether `Chunk_Size_Line` rejected an oversized chunk—unless replay either peeks at expected state `got` (strictly forbidden by `raven-quint`) or drives the **real production `Decoder`** alongside the production stream-dispatch helper purely from decoded `(op, arg, flag)` inputs.
- **Correction:** Define `streamFold` and `streamObserved` in `Verified.lean` with all three outcomes and prove the full set of theorems below. In `itf_test.odin`, drive **both** `m_step` **and** a real production `Decoder` (`decoder_init`/`decoder_feed`/`decoder_begin_body`) + production `@(private) stream_deliver` purely from `(op, arg, flag)` inputs.

---

## Non-Blocking Refinements

1. **`Decision.limit == 0` clarity:** Explicitly document that `Decision.limit == 0` means zero bytes for `.Stream`, identical to `.Memory` and `.File`; callers deferring to `req.limits.max_response` / `max_error` pass `limit = max(u64)` or their explicit cap.
2. **External consumer tests (`tests/consumer/`):** In addition to `tests/tls/`, exercise `new_request`, `.PATCH`, `auto_host`, and `.Stream` (including `.Stop` and allocation-failure rollback in `tests/consumer/allocation_test.odin`) from the external importing package so `mise run test:consumer` verifies visibility, zero leaks, and linkage (`deps.py` + `otool -L`).
3. **Exhaustive model reachability (`http_test.odin:711-745`):** Extend `test_model_exhaustive_safety` to assert reachability of stream completion, fixed-final cancellation, and multi-call chunked cancellation.
4. **Sandbox loopback caveat:** As recorded in `.raven/design-baseline.log`, sandboxed runs that forbid `bind("127.0.0.1", 0)` will fail `test:tls`, `test:consumer`, and `loopback_test.odin` with `EPERM`. Never weaken or skip loopback assertions; record complete foreground logs and exit status under `.raven` and report blocked runs as failed/blocked, not passing.

---

## Definitive Corrected Contract for Sonnet

Implement only the minimal changes in `odin/http` (and external consumer/TLS tests) satisfying every item below. Preserve zero global state, zero provider-specific logic, zero external dependencies, and all existing strict transport guarantees.

### 1. Public API (`odin/http/types.odin`, `odin/http/request.odin`)

- **Preserved entry points:** `perform(req: Request, allocator := context.allocator) -> (Response, Failure)`, `perform_with(req: Request, dialer: Dialer, allocator := context.allocator) -> (Response, Failure)`, `response_destroy(r: ^Response)`.
- **`Method`:** Append `.PATCH` after `.DELETE`. Update `method_name` to return `"PATCH"` for `.PATCH` and `""` for unknown values.
- **`Error`:** Append `.Cancelled`.
- **`Sink_Action`:** Append `.Stream` after `.File`.
- **Stream types:**
  ```odin
  Stream_Action :: enum {
      Continue,
      Stop,
  }
  Stream_Proc :: proc(user: rawptr, data: []u8) -> Stream_Action
  ```
- **`Decision`:** Add `stream: Stream_Proc` (used when `action == .Stream`).
- **`Request`:** Add zero-default `auto_host: bool`.
- **Constructor:**
  ```odin
  new_request :: proc(
      method: Method,
      uri: string,
      headers: []Field = nil,
      body: []u8 = nil,
  ) -> Request {
      return Request{
          method    = method,
          uri       = uri,
          headers   = headers,
          source    = body,
          auto_host = true,
          limits    = default_limits(),
      }
  }
  ```
  Borrows all inputs; no parsing, allocation, or I/O. Explicit `0` byte limits remain `0` on both direct `Request` and modified `new_request` results.

### 2. Outbound Request Head (`odin/http/request.odin`, `odin/http/perform.odin`)

- Update signature to `build_request_head(method: Method, t: ^Target, headers: []Field, body_len: u64, allocator: mem.Allocator, auto_host: bool = false) -> (head: []u8, err: Error)`.
- Validation order (all failures return in `Phase.Validate` with zero dials):
  1. `mname := method_name(method)`; if `len(mname) == 0` -> `.Invalid_Input`.
  2. If `method == .HEAD && body_len != 0` -> `.Invalid_Input`.
  3. Scan `headers` once without mutating caller storage:
     - Reject invalid token name or field value (`!is_token(f.name) || !valid_field_value(f.value)`) -> `.Invalid_Input`.
     - Reject `connection`, `upgrade`, `expect`, `trailer`, `transfer-encoding` (ASCII case-insensitive) -> `.Invalid_Input`.
     - On `host`: if `auto_host` -> `.Invalid_Input` (even if `f.value == t.authority`); else `host_count += 1` and require `f.value == t.authority` -> else `.Invalid_Input`.
     - On `content-length`: `cl_count += 1`; require `parse_u64(trim_ows(f.value), 10)` ok and equal to `body_len` -> else `.Invalid_Input`.
  4. If `(!auto_host && host_count != 1) || cl_count > 1` -> `.Invalid_Input`.
  5. `need_cl := cl_count == 0 && (body_len > 0 || method == .PUT || method == .POST || method == .PATCH)`.
  6. `generated := 1 + (need_cl ? 1 : 0) + (auto_host ? 1 : 0)`.
  7. Subtraction-only bound checks (all return `.Limit`):
     - `len(headers) > MAX_FIELDS - generated`
     - `len(t.origin) > MAX_LINE_BYTES - len(mname) - 1 - len(" HTTP/1.1\r\n")`
     - If `auto_host`: `len(t.authority) > MAX_LINE_BYTES - len("Host: ") - len("\r\n")`
     - For each `f`: `len(f.name) > MAX_LINE_BYTES - 4 || len(f.value) > MAX_LINE_BYTES - 4 - len(f.name)`
     - In `head_put`: `len(s) > MAX_HEAD_BYTES - len(b.buf)`
- Serialization order:
  1. `<METHOD> <t.origin> HTTP/1.1\r\n`
  2. If `auto_host`: `Host: <t.authority>\r\n` (first header, preserving exact authority case, IPv6 brackets, explicit port)
  3. Caller `headers` byte-for-byte in original order
  4. If `need_cl`: `Content-Length: <body_len>\r\n`
  5. `Connection: close\r\n\r\n`
- `perform_with` reuses its single `parse_uri` result and passes `r.auto_host` directly to `build_request_head`.

### 3. Decoder and Head-Gate Bounds (`odin/http/decoder.odin`, `odin/http/exchange.odin`)

- Add `expected: Maybe(u64)` to `Decoder`.
- Update `decoder_begin_body(d: ^Decoder, cap: u64, expected: Maybe(u64) = nil) -> Error`:
  - Stores `d.cap = cap` and `d.expected = expected`.
  - Retains `.None -> .Complete`, `.Fixed -> check d.plan.length > cap -> .Limit else .Fixed`, `.Chunked -> .Chunk_Size`.
- In `feed_chunk_size` (`size > 0`):
  1. Policy cap first: `if d.committed > d.cap || size > d.cap - d.committed { return consumed, fail(d, .Limit), nil }`
  2. Expected bound second: `if exp, has := d.expected.?; has { if d.committed > exp || size > exp - d.committed { return consumed, fail(d, .Length_Mismatch), nil } }`
- In `feed_once` `.Chunk_Data`: defensively apply `consume(d.cap, d.committed, n)` (-> `.Limit`) then `if exp, has := d.expected.?; has` `consume(exp, d.committed, n)` (-> `.Length_Mismatch`).
- In `exchange` at `.Head_Ready` (exact order):
  1. `status = dec.head.status`.
  2. `if expired(conn, req_deadline) { return {}, mk(.Timeout, .Head, status, 0) }`.
  3. Compute `idle_deadline, dok := deadline_add(conn_now(conn), limits.idle)` (overflow -> `.Invalid_Input` in `.Head`, `status`, `0`) and arm `if conn.set_deadline != nil { conn.set_deadline(conn.user, idle_deadline) }`.
  4. Compute `default_cap := (status >= 200 && status < 300) ? limits.max_response : limits.max_error`. Call `req.decide(req.user, &dec.head)` if non-nil, else `Decision{action = .Memory, limit = default_cap}`.
  5. Validate `decision` via exhaustive `switch decision.action`:
     - `.Reject`: return `{}, mk(.Head_Rejected, .Head, status, 0)` (explicit rejection wins over simultaneous expiry).
     - `.Memory`: `cap = min(decision.limit, default_cap)`.
     - `.Stream`: if `decision.stream == nil` -> return `{}, mk(.Invalid_Input, .Head, status, 0)` (even on bodyless responses); `cap = min(decision.limit, default_cap)`.
     - `.File`: validate `decision.region` with `validate_region(decision.region, false)` (error -> `.Head`, `status`, `0`); `cap = min(decision.limit, decision.region.length)`.
     - default (unknown enum): return `{}, mk(.Invalid_Input, .Head, status, 0)`.
  6. Post-decide expiry check: `if expired(conn, idle_deadline) { return {}, mk(.Timeout, .Head, status, 0) }`. Do **not** refresh `idle_deadline`.
  7. Expected-length and ceiling gate (applies to all sinks):
     - If `exp, has := decision.expected.?; has`:
       - `if exp > cap { return {}, mk(.Limit, .Head, status, 0) }` (unconditional across `.Fixed`, `.Chunked`, `.None`).
       - `known := dec.plan.kind == .Fixed || (dec.plan.kind == .None && !dec.is_head && status != 304)`
       - `length := dec.plan.kind == .Fixed ? dec.plan.length : u64(0)`
       - `if known && length > cap { return {}, mk(.Limit, .Head, status, 0) }`
       - `if known && length != exp { return {}, mk(.Length_Mismatch, .Head, status, 0) }`
  8. `if e := decoder_begin_body(&dec, cap, decision.expected); e != .None { return {}, mk(e, .Head, status, 0) }`.
  9. **Only** when `decision.action == .Memory`: initialize `mem_buf.allocator = allocator`; if `dec.plan.kind == .Fixed`, reject `dec.plan.length > u64(max(int))` with `.Limit` and `reserve(&mem_buf, int(dec.plan.length))` (failure -> `.Allocation`). Never touch `mem_buf` for `.Stream` or `.File`.
  10. `phase = .Body`, `gated = true`.

### 4. Streaming Delivery, Cancellation, and Completion (`odin/http/exchange.odin`)

- Factor the stream dispatch/count helper used by both `exchange` and `itf_test.odin`:
  ```odin
  @(private)
  stream_deliver :: proc(
      conn: ^Conn,
      idle_deadline: i64,
      cb: Stream_Proc,
      user: rawptr,
      payload: []u8,
      count: ^u64,
  ) -> Error {
      if conn != nil && expired(conn, idle_deadline) { return .Timeout }
      act := cb(user, payload)
      count^ += u64(len(payload))
      switch act {
      case .Stop:
          return .Cancelled
      case .Continue:
      case:
          return .Invalid_Input
      }
      if conn != nil && expired(conn, idle_deadline) { return .Timeout }
      return .None
  }
  ```
- In `exchange` at `.Data`, use exhaustive `switch decision.action`:
  - `.Stream`: call `stream_deliver(conn, idle_deadline, decision.stream, req.user, payload, &count)`; if `err != .None`, return `{}, mk(err, phase, status, count)` immediately (discarding unread `scratch`, skipping `.Complete`/draining/reads, unwinding through deferred cleanup and single connection close).
  - `.File`: `pwrite_full` into `decision.region`, increment `count`, check `!ok` -> `.File_Io`, then check `if expired(conn, idle_deadline) { return {}, mk(.Timeout, phase, status, count) }`.
  - `.Memory`: `append(&mem_buf, ..payload)`, increment `count`.
  - `.Reject` / default: unreachable fail-closed `.Invalid_Input`.
- After successful `.Data` delivery (`.Continue` for `.Stream`), refresh `idle_deadline = deadline_add(conn_now(conn), limits.idle)` and rearm `conn.set_deadline`.
- At `.Complete`: verify `expected` equality (`count != exp` -> `.Length_Mismatch`), move owned head via `decoder_take_head(&dec)`, set `resp.count = count`, `resp.allocator = allocator`, copy `mem_buf` into exact-sized `resp.body` **only** when `decision.action == .Memory && len(mem_buf) > 0` (`resp.body == nil` for `.Stream`, `.File`, and empty bodies).
- Borrowed `payload: []u8` view passed to `Stream_Proc` is nonempty (`1 <= len(payload) <= SCRATCH_BYTES`), valid only until the callback returns, and contractually read-only (caller must copy to retain and must not mutate).

### 5. Lean 4 Proofs (`odin/http/proofs/Verified.lean`)

Using existing `Http.consume`, no `sorry`, no custom axioms, no runtime linkage:
- Define `StreamAction` (`cont | stop`), `StreamOutcome` (`ok | cancelled | limitExceeded`, each carrying `committed calls : Nat`), `streamFold`, and `streamObserved` (yielding the exact observed slice-length list `P`).
- Prove:
  1. `streamFold_invariant`: For `c ≤ cap`, every outcome satisfies `committed' = c + (streamObserved cap c offers).sum`, `calls' = calls + (streamObserved cap c offers).length`, and `committed' ≤ cap`.
  2. `streamFold_stop_prefix`: For any continuing prefix `xs`, fitting stop slice `k` (`c + xs.sum + k ≤ cap`, `c ≤ cap`), and arbitrary `suffix`, `streamFold cap c calls (xs.map (·, .cont) ++ (k, .stop) :: suffix) = .cancelled (c + xs.sum + k) (calls + xs.length + 1)` and `streamObserved ... = xs ++ [k]`.
  3. `streamFold_over_budget_no_call`: For `c ≤ cap` and `cap < c + n`, for **any** `act` (both `.cont` and `.stop`) and **any** `rest`, `streamFold cap c calls ((n, act) :: rest) = .limitExceeded c calls` and `streamObserved ... = []`.
  4. `streamFold_pos_calls_le_committed`: When all offered lengths are `> 0`, `calls' - calls ≤ committed' - c`.
  5. Concrete `U64_MAX` instantiations for `cap ≤ U64_MAX`.

### 6. Quint Model, `model.odin`, and ITF Replay (`specs/http.qnt`, `model.odin`, `itf_test.odin`, `http_test.odin`)

- Add fields to `State` / `Mstate`: `stream: bool`, `calls: int`, `cancelled: bool`, `stopBefore: int`, `stopLen: int` (all zero/false in `INIT`).
- Actions:
  - `accept(isStream: bool)` (`op' = "Accept", arg' = 0, flag' = isStream`):
    - `s.chunked` -> `{ ...s, phase: Chunk_Size, accepted: true, stream: isStream }`
    - `s.remaining > s.cap` -> `failState(s)` (`accepted` and `stream` stay `false`)
    - `s.remaining == 0` -> `{ ...doneState(s), accepted: true, stream: isStream }`
    - else -> `{ ...s, phase: Body, accepted: true, stream: isStream }`
  - `bodyBytes(k: int, stop: bool)` (`op' = "Body_Bytes", arg' = k, flag' = stop`):
    - Guards: `s.phase == Body or s.phase == Chunk_Data`, `k >= 1`, `k <= s.remaining`, `k <= s.cap - s.committed`, `stop implies s.stream`.
    - `moved(x, k)` sets `committed = x.committed + k`, `remaining = x.remaining - k`, `delivered = true`, `calls = x.calls + (if (x.stream) 1 else 0)`.
    - Next state (exact precedence):
      1. `if (stop)` -> `failState({ ...moved(s, k), cancelled: true, stopBefore: s.committed, stopLen: k })`
      2. `else if (s.remaining - k > 0)` -> `moved(s, k)`
      3. `else if (s.phase == Body)` -> `doneState(moved(s, k))`
      4. `else` -> `{ ...moved(s, k), phase: Chunk_Crlf }`
  - In Quint `action step`:
    - `nondet st = Set(true, false).oneOf(); accept(st)`
    - `nondet k = 1.to(MAXCAP).oneOf(); nondet stop = (if (s.stream) Set(true, false) else Set(false)).oneOf(); bodyBytes(k, stop)`
- `safe` / `m_safe` additions:
  - `s.stream implies s.accepted`
  - `(not(s.stream)) implies (s.calls == 0 and not(s.cancelled))`
  - `s.calls >= 0 and s.calls <= s.committed`
  - `(s.calls > 0) implies (s.stream and s.accepted and s.delivered)`
  - `(s.stream and s.delivered) implies (s.calls >= 1)`
  - `s.bodyless implies (s.calls == 0 and not(s.cancelled))`
  - `(s.phase == Done) implies not(s.cancelled)`
  - `s.cancelled implies (s.phase == Failed and s.stream and s.accepted and s.delivered and s.calls >= 1 and s.stopLen >= 1 and s.stopBefore >= 0 and s.committed == s.stopBefore + s.stopLen and not(s.sock) and s.opened == 1 and s.closed == 1)`
  - `not(s.cancelled) implies (s.stopBefore == 0 and s.stopLen == 0)`
- `itf_test.odin`:
  - Decode and render all 5 new fields; compare full `Mstate` equality after `init` and every step.
  - Alongside `m_step`, drive a real production `Decoder` (`decoder_init`, `decoder_feed`, `decoder_begin_body`) and production `stream_deliver` with a recording callback purely from decoded `(op, arg, flag)` (using `304` with `Content-Length: <n>` for bodyless `Final_Head` so arbitrary `n` parses validly). Assert `stream_active == got.stream`, `sink_count == u64(got.committed)`, `rec.calls == got.calls`, `rec.sum == sink_count` when stream active, `cancelled == got.cancelled`, and Done/Failed agreement after every step. Never read expected fields from `got` to drive transitions.
  - Add deterministic embedded ITF witnesses for: (1) fixed-final `Stop`, (2) chunked `Continue` then `Stop`, (3) bodyless stream `Done`, (4) oversized fixed rejected at `Accept`, and (5) oversized second chunk rejected before callback.
- `http_test.odin` (`test_model_exhaustive_safety`): assert reachability of `reached_stream_done`, `reached_stream_fixed_final_cancel`, and `reached_stream_chunked_cancel`.

### 7. Offline Acceptance Coverage

In addition to `DESIGN.md`'s acceptance list, explicitly cover:
- `auto_host = true` with `126`/`127` caller headers (`GET`) and `125`/`126` caller headers (`PATCH` without `Content-Length`, and `126`/`127` with caller `Content-Length: 0`), plus `128` headers containing a forbidden `Host` returning `.Invalid_Input`.
- Unknown `Method`, unknown `Sink_Action`, unknown `Stream_Action`, and `.Stream` with `stream == nil` on a bodyless `204`/`Content-Length: 0` response.
- Chunked `expected > cap` rejected at `.Head` with `.Limit`; chunked overrun past `expected` within `cap` returning `.Length_Mismatch` before delivering the offending chunk; chunked overrun past both `expected` and `cap` returning `.Limit` (cap priority); same checks for `.Stream`, `.Memory`, and `.File`.
- `req_deadline` already expired when final head arrives (`.Timeout` in `.Head`, `decide` not invoked); `req.decide` expiring `idle_deadline` on both bodyless and coalesced-body responses (`.Timeout` in `.Head`, zero stream calls), and `.Reject` winning on simultaneous expiry.
- Stream declared `Content-Length = u64(max(int)) + 1` with `cap = max(u64)` delivering a slice and stopping cleanly without allocating proportional storage.
- External consumer package tests (`tests/consumer/` and `tests/tls/`) exercising `new_request`, `.PATCH`, `auto_host`, `.Stream` `.Continue`/`.Stop`, and stream allocation-failure rollback.
- Foreground offline `mise run test` with complete logs under `.raven` and exit status recorded (flagging any sandbox `EPERM` loopback failure honestly as blocked/failed rather than passing).
