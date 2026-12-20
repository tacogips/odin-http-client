/-
Standalone proofs for the pure arithmetic in `numeric.odin`. No runtime linkage,
no `sorry`, no added axioms. `M` stands for the u64 maximum (2^64 - 1); the
theorems hold for any bound, so they hold for that instance.

Scope: arithmetic only. These do not cover TLS, OS timing, file behaviour or
the byte-level state machine.
-/

namespace Http

/-- Odin `checked_step`: accept iff `acc <= (M - d) / b`. -/
def step (M b a d : Nat) : Option Nat :=
  if a ≤ (M - d) / b then some (a * b + d) else none

/-- The overflow test is exactly "the next value fits". -/
theorem fits_iff (M a b d : Nat) (hb : 0 < b) (hd : d ≤ M) :
    a ≤ (M - d) / b ↔ a * b + d ≤ M := by
  rw [Nat.le_div_iff_mul_le hb]
  generalize a * b = m
  omega

theorem step_some (M a b d v : Nat) (hb : 0 < b) (hd : d ≤ M)
    (h : step M b a d = some v) : v = a * b + d ∧ v ≤ M := by
  unfold step at h
  split at h
  · rename_i hle
    have h1 := (fits_iff M a b d hb hd).mp hle
    have h2 : a * b + d = v := Option.some.inj h
    exact ⟨h2.symm, by omega⟩
  · exact absurd h (by simp)

theorem step_none (M a b d : Nat) (hb : 0 < b) (hd : d ≤ M)
    (h : step M b a d = none) : M < a * b + d := by
  unfold step at h
  split at h
  · exact absurd h (by simp)
  · rename_i hn
    have : ¬ a * b + d ≤ M := fun hle => hn ((fits_iff M a b d hb hd).mpr hle)
    omega

/-- Digit loop of `parse_u64` over already-validated digit values. -/
def parseAux (M b : Nat) : Nat → List Nat → Option Nat
  | a, [] => some a
  | a, d :: ds =>
    match step M b a d with
    | some a' => parseAux M b a' ds
    | none => none

/-- Exact (unbounded) value of the digit string. -/
def exact (b : Nat) : Nat → List Nat → Nat
  | a, [] => a
  | a, d :: ds => exact b (a * b + d) ds

theorem le_mul_pos (a b : Nat) (hb : 0 < b) : a ≤ a * b := by
  cases b with
  | zero => exact absurd hb (by decide)
  | succ c => rw [Nat.mul_succ]; omega

theorem exact_ge (b : Nat) (hb : 0 < b) (ds : List Nat) :
    ∀ a, a ≤ exact b a ds := by
  induction ds with
  | nil => intro a; exact Nat.le_refl a
  | cons d ds ih =>
    intro a
    have h1 := ih (a * b + d)
    have h2 := le_mul_pos a b hb
    simp only [exact]
    omega

/-- Accepted result is exactly the mathematical value and fits. -/
theorem parse_some (M b : Nat) (hb : 0 < b) (ds : List Nat) (hds : ∀ d ∈ ds, d ≤ M) :
    ∀ a v, a ≤ M → parseAux M b a ds = some v → v = exact b a ds ∧ v ≤ M := by
  induction ds with
  | nil =>
    intro a v ha h
    simp only [parseAux] at h
    have : a = v := Option.some.inj h
    subst this
    exact ⟨rfl, ha⟩
  | cons d ds ih =>
    intro a v ha h
    simp only [parseAux] at h
    have hd : d ≤ M := hds d (List.mem_cons_self ..)
    have hds' : ∀ x ∈ ds, x ≤ M := fun x hx => hds x (List.mem_cons_of_mem _ hx)
    cases hs : step M b a d with
    | none => rw [hs] at h; exact absurd h (by simp)
    | some a' =>
      rw [hs] at h
      have ⟨e, hle⟩ := step_some M a b d a' hb hd hs
      have := ih hds' a' v hle h
      simp only [exact]
      rw [← e]
      exact this

/-- Rejection means the exact value exceeds the bound (no silent wrap). -/
theorem parse_none (M b : Nat) (hb : 0 < b) (ds : List Nat) (hds : ∀ d ∈ ds, d ≤ M) :
    ∀ a, a ≤ M → parseAux M b a ds = none → M < exact b a ds := by
  induction ds with
  | nil =>
    intro a ha h
    simp only [parseAux] at h
    exact absurd h (by simp)
  | cons d ds ih =>
    intro a ha h
    simp only [parseAux] at h
    have hd : d ≤ M := hds d (List.mem_cons_self ..)
    have hds' : ∀ x ∈ ds, x ≤ M := fun x hx => hds x (List.mem_cons_of_mem _ hx)
    cases hs : step M b a d with
    | none =>
      have h1 := step_none M a b d hb hd hs
      have h2 := exact_ge b hb ds (a * b + d)
      simp only [exact]
      omega
    | some a' =>
      rw [hs] at h
      have ⟨e, hle⟩ := step_some M a b d a' hb hd hs
      have := ih hds' a' hle h
      simp only [exact]
      rw [← e]
      exact this

/-- Odin `parse_u64`: nonempty digits only (an empty string is rejected). -/
def parseU64 (M b : Nat) (ds : List Nat) : Option Nat :=
  match ds with
  | [] => none
  | _ :: _ => parseAux M b 0 ds

theorem parseU64_nil (M b : Nat) : parseU64 M b [] = none := rfl

theorem parseU64_some (M b : Nat) (hb : 0 < b) (ds : List Nat) (hds : ∀ d ∈ ds, d ≤ M) (v : Nat)
    (h : parseU64 M b ds = some v) : ds ≠ [] ∧ v = exact b 0 ds ∧ v ≤ M := by
  cases ds with
  | nil => simp [parseU64] at h
  | cons d ds' =>
    have h' : parseAux M b 0 (d :: ds') = some v := h
    have := parse_some M b hb (d :: ds') hds 0 v (Nat.zero_le _) h'
    exact ⟨by simp, this⟩

theorem parseU64_none (M b : Nat) (hb : 0 < b) (ds : List Nat) (hds : ∀ d ∈ ds, d ≤ M)
    (h : parseU64 M b ds = none) : ds = [] ∨ M < exact b 0 ds := by
  cases ds with
  | nil => exact Or.inl rfl
  | cons d ds' =>
    have h' : parseAux M b 0 (d :: ds') = none := h
    exact Or.inr (parse_none M b hb (d :: ds') hds 0 (Nat.zero_le _) h')

/-- The u64 maximum used by `numeric.odin`. -/
def U64_MAX : Nat := 2 ^ 64 - 1

theorem u64_max_val : U64_MAX = 18446744073709551615 := rfl

theorem small_digit_le (d b : Nat) (h : d < b) (hb : b ≤ U64_MAX) : d ≤ U64_MAX :=
  Nat.le_trans (Nat.le_of_lt h) hb

/-- `parse_u64(s, 10)`: nonempty, exact value or overflow rejection at 2^64 - 1. -/
theorem parse_dec_u64 (ds : List Nat) (hds : ∀ d ∈ ds, d < 10) (v : Nat)
    (h : parseU64 U64_MAX 10 ds = some v) : ds ≠ [] ∧ v = exact 10 0 ds ∧ v ≤ U64_MAX :=
  parseU64_some U64_MAX 10 (by decide) ds (fun d hd => small_digit_le d 10 (hds d hd) (by decide)) v h

/-- `parse_u64(s, 16)`. -/
theorem parse_hex_u64 (ds : List Nat) (hds : ∀ d ∈ ds, d < 16) (v : Nat)
    (h : parseU64 U64_MAX 16 ds = some v) : ds ≠ [] ∧ v = exact 16 0 ds ∧ v ≤ U64_MAX :=
  parseU64_some U64_MAX 16 (by decide) ds (fun d hd => small_digit_le d 16 (hds d hd) (by decide)) v h

/-- Odin `consume`: `committed + n <= limit`, tested as `n <= limit - committed`
with the explicit `committed <= limit` guard that `numeric.odin` has, so natural
subtraction cannot hide an already exceeded cap. -/
def consume (limit committed n : Nat) : Option Nat :=
  if committed ≤ limit ∧ n ≤ limit - committed then some (committed + n) else none

/-- Unconditional: an accepted consumption never exceeds the cap, even when the
starting `committed` was already past it (then nothing is accepted). -/
theorem consume_some_total (limit c n r : Nat)
    (h : consume limit c n = some r) : r = c + n ∧ r ≤ limit := by
  unfold consume at h
  split at h
  · rename_i hle
    have : c + n = r := Option.some.inj h
    exact ⟨this.symm, by omega⟩
  · exact absurd h (by simp)

theorem consume_over_cap_rejected (limit c n : Nat) (hc : limit < c) :
    consume limit c n = none := by
  unfold consume
  split
  · rename_i h
    exfalso
    omega
  · rfl

theorem consume_some (limit c n r : Nat) (hc : c ≤ limit)
    (h : consume limit c n = some r) : r = c + n ∧ r ≤ limit := by
  unfold consume at h
  split at h
  · rename_i hle
    have : c + n = r := Option.some.inj h
    exact ⟨this.symm, by omega⟩
  · exact absurd h (by simp)

/-- Consuming a sequence of partition sizes. -/
def consumeAll (limit : Nat) : Nat → List Nat → Option Nat
  | c, [] => some c
  | c, n :: ns =>
    match consume limit c n with
    | some c' => consumeAll limit c' ns
    | none => none

/-- Any partition of an accepted length yields the same total, within the cap. -/
theorem consumeAll_some (limit : Nat) (ns : List Nat) :
    ∀ c t, c ≤ limit → consumeAll limit c ns = some t → t = c + ns.sum ∧ t ≤ limit := by
  induction ns with
  | nil =>
    intro c t hc h
    simp only [consumeAll] at h
    have : c = t := Option.some.inj h
    subst this
    simp
    exact hc
  | cons n ns ih =>
    intro c t hc h
    simp only [consumeAll] at h
    cases hs : consume limit c n with
    | none => rw [hs] at h; exact absurd h (by simp)
    | some c' =>
      rw [hs] at h
      have ⟨e, hle⟩ := consume_some limit c n c' hc hs
      have ⟨e2, hle2⟩ := ih c' t hle h
      refine ⟨?_, hle2⟩
      rw [e2, e, List.sum_cons]
      omega

/-- Two partitions of the same total give the same remainder `declared - committed`. -/
theorem partition_same_total (limit : Nat) (xs ys : List Nat) (tx ty : Nat)
    (hsum : xs.sum = ys.sum)
    (hx : consumeAll limit 0 xs = some tx) (hy : consumeAll limit 0 ys = some ty) :
    tx = ty := by
  have h1 := consumeAll_some limit xs 0 tx (Nat.zero_le _) hx
  have h2 := consumeAll_some limit ys 0 ty (Nat.zero_le _) hy
  omega

/-- Rejected consumption never advances past the cap. -/
theorem consume_none (limit c n : Nat) (hc : c ≤ limit)
    (h : consume limit c n = none) : limit < c + n := by
  unfold consume at h
  split at h
  · exact absurd h (by simp)
  · rename_i hn
    omega

/-! ### Bounded stream delivery (public behaviour of the `.Stream` sink)

An admitted stream receives a sequence of offered slice lengths, each paired
with the callback's answer for that slice. A slice that fits the ceiling `cap`
is delivered: it is counted and the callback runs once. A slice that does not
fit is never offered to the caller: nothing is called or counted, and the
outcome is `limitExceeded` whatever the callback would have answered. A `stop`
on a delivered slice ends the sequence at that slice (`cancelled`). The observed
prefix `P` is the list of delivered slice lengths. This models the arithmetic
and prefix semantics of `exchange.odin`'s stream dispatch; framing, effects
and timing are covered by the native tests.
-/

inductive StreamAction where
  | cont
  | stop

inductive StreamOutcome where
  | ok (committed calls : Nat)
  | cancelled (committed calls : Nat)
  | limitExceeded (committed calls : Nat)

def StreamOutcome.committed : StreamOutcome → Nat
  | .ok c _ => c
  | .cancelled c _ => c
  | .limitExceeded c _ => c

def StreamOutcome.calls : StreamOutcome → Nat
  | .ok _ k => k
  | .cancelled _ k => k
  | .limitExceeded _ k => k

/-- Outcome after offering the slices in order; `c` bytes and `k` calls so far. -/
def streamFold (cap : Nat) : Nat → Nat → List (Nat × StreamAction) → StreamOutcome
  | c, k, [] => .ok c k
  | c, k, (n, a) :: rest =>
    match consume cap c n with
    | none => .limitExceeded c k
    | some c' =>
      match a with
      | .cont => streamFold cap c' (k + 1) rest
      | .stop => .cancelled c' (k + 1)

/-- The slice lengths the caller observes, in order (the prefix `P`). -/
def streamObserved (cap : Nat) : Nat → List (Nat × StreamAction) → List Nat
  | _, [] => []
  | c, (n, a) :: rest =>
    match consume cap c n with
    | none => []
    | some c' =>
      match a with
      | .cont => n :: streamObserved cap c' rest
      | .stop => [n]

/-- Slices that all answer `cont`. -/
def conts (xs : List Nat) : List (Nat × StreamAction) :=
  xs.map (fun x => (x, StreamAction.cont))

theorem conts_cons (x : Nat) (xs : List Nat) :
    conts (x :: xs) = (x, StreamAction.cont) :: conts xs := rfl

theorem consume_fit (cap c n : Nat) (h : c + n ≤ cap) : consume cap c n = some (c + n) := by
  have hc : c ≤ cap ∧ n ≤ cap - c := ⟨by omega, by omega⟩
  unfold consume
  exact ite_eq_left hc

theorem consume_over (cap c n : Nat) (hc : c ≤ cap) (h : cap < c + n) : consume cap c n = none := by
  unfold consume
  exact ite_eq_right (by
    intro hh
    obtain ⟨_, h2⟩ := hh
    omega)

theorem fold_none {cap c k n : Nat} {a : StreamAction} {rest : List (Nat × StreamAction)}
    (h : consume cap c n = none) :
    streamFold cap c k ((n, a) :: rest) = .limitExceeded c k := by
  simp [streamFold, h]

theorem fold_cont {cap c c' k n : Nat} {rest : List (Nat × StreamAction)}
    (h : consume cap c n = some c') :
    streamFold cap c k ((n, StreamAction.cont) :: rest) = streamFold cap c' (k + 1) rest := by
  simp [streamFold, h]

theorem fold_stop {cap c c' k n : Nat} {rest : List (Nat × StreamAction)}
    (h : consume cap c n = some c') :
    streamFold cap c k ((n, StreamAction.stop) :: rest) = .cancelled c' (k + 1) := by
  simp [streamFold, h]

theorem obs_none {cap c n : Nat} {a : StreamAction} {rest : List (Nat × StreamAction)}
    (h : consume cap c n = none) :
    streamObserved cap c ((n, a) :: rest) = [] := by
  simp [streamObserved, h]

theorem obs_cont {cap c c' n : Nat} {rest : List (Nat × StreamAction)}
    (h : consume cap c n = some c') :
    streamObserved cap c ((n, StreamAction.cont) :: rest) = n :: streamObserved cap c' rest := by
  simp [streamObserved, h]

theorem obs_stop {cap c c' n : Nat} {rest : List (Nat × StreamAction)}
    (h : consume cap c n = some c') :
    streamObserved cap c ((n, StreamAction.stop) :: rest) = [n] := by
  simp [streamObserved, h]

/-- Every outcome: bytes counted = starting bytes + the sum of the observed
slices, calls = starting calls + the number of observed slices, and the count
never exceeds the ceiling. -/
theorem streamFold_invariant (cap : Nat) (offers : List (Nat × StreamAction)) :
    ∀ c k, c ≤ cap →
      (streamFold cap c k offers).committed = c + (streamObserved cap c offers).sum ∧
      (streamFold cap c k offers).calls = k + (streamObserved cap c offers).length ∧
      (streamFold cap c k offers).committed ≤ cap := by
  induction offers with
  | nil =>
    intro c k hc
    refine ⟨?_, ?_, ?_⟩ <;>
      simp [streamFold, streamObserved, StreamOutcome.committed, StreamOutcome.calls, hc]
  | cons o rest ih =>
    obtain ⟨n, a⟩ := o
    intro c k hc
    cases hs : consume cap c n with
    | none =>
      rw [fold_none hs, obs_none hs]
      refine ⟨?_, ?_, ?_⟩ <;>
        simp [StreamOutcome.committed, StreamOutcome.calls, hc]
    | some c' =>
      obtain ⟨e, hle⟩ := consume_some cap c n c' hc hs
      cases a with
      | cont =>
        rw [fold_cont hs, obs_cont hs]
        obtain ⟨h1, h2, h3⟩ := ih c' (k + 1) hle
        have hsum : (n :: streamObserved cap c' rest).sum = n + (streamObserved cap c' rest).sum :=
          List.sum_cons
        have hlen : (n :: streamObserved cap c' rest).length = (streamObserved cap c' rest).length + 1 :=
          List.length_cons
        refine ⟨?_, ?_, h3⟩
        · rw [hsum]; omega
        · rw [hlen]; omega
      | stop =>
        rw [fold_stop hs, obs_stop hs]
        have hsum : [n].sum = n := by simp
        have hlen : [n].length = 1 := rfl
        refine ⟨?_, ?_, ?_⟩
        · show c' = c + [n].sum
          omega
        · show k + 1 = k + [n].length
          omega
        · show c' ≤ cap
          omega

/-- The first `stop` ends the observed prefix exactly at the stopping slice:
for continuing slices `xs` followed by a fitting stopping slice `k`, no suffix
changes the outcome, the count `c + sum xs + k` or the calls `calls + |xs| + 1`. -/
theorem streamFold_stop_prefix (cap : Nat) (k : Nat) (suffix : List (Nat × StreamAction))
    (xs : List Nat) :
    ∀ c calls, c ≤ cap → c + xs.sum + k ≤ cap →
      streamFold cap c calls (conts xs ++ (k, StreamAction.stop) :: suffix)
        = .cancelled (c + xs.sum + k) (calls + xs.length + 1) ∧
      streamObserved cap c (conts xs ++ (k, StreamAction.stop) :: suffix) = xs ++ [k] := by
  induction xs with
  | nil =>
    intro c calls hc hfit
    have hk : c + k ≤ cap := by rw [List.sum_nil] at hfit; omega
    have hcon := consume_fit cap c k hk
    have e1 : c + ([] : List Nat).sum + k = c + k := by rw [List.sum_nil]; omega
    have e2 : calls + ([] : List Nat).length + 1 = calls + 1 := by rw [List.length_nil]
    rw [e1, e2]
    constructor
    · exact fold_stop hcon
    · exact obs_stop hcon
  | cons x xs ih =>
    intro c calls hc hfit
    have hs : (x :: xs).sum = x + xs.sum := List.sum_cons
    have hl : (x :: xs).length = xs.length + 1 := List.length_cons
    have hx : c + x ≤ cap := by omega
    have hcon := consume_fit cap c x hx
    obtain ⟨ih1, ih2⟩ := ih (c + x) (calls + 1) hx (by omega)
    have e1 : c + (x :: xs).sum + k = c + x + xs.sum + k := by omega
    have e2 : calls + (x :: xs).length + 1 = calls + 1 + xs.length + 1 := by omega
    rw [e1, e2, conts_cons, List.cons_append]
    constructor
    · rw [fold_cont hcon]
      exact ih1
    · rw [obs_cont hcon, ih2]
      rfl

/-- An offer beyond the ceiling is not delivered, whatever the callback would
answer (including `stop`): no call, no increment, outcome `limitExceeded`, and
the observed prefix stays empty. -/
theorem streamFold_over_budget_no_call (cap c calls n : Nat) (a : StreamAction)
    (rest : List (Nat × StreamAction)) (hc : c ≤ cap) (hover : cap < c + n) :
    streamFold cap c calls ((n, a) :: rest) = .limitExceeded c calls ∧
    streamObserved cap c ((n, a) :: rest) = [] := by
  have h := consume_over cap c n hc hover
  exact ⟨fold_none h, obs_none h⟩

/-- With positive slices every call delivers at least one byte. -/
theorem streamFold_pos_calls_le_committed (cap : Nat) (offers : List (Nat × StreamAction)) :
    ∀ c k, c ≤ cap → (∀ p ∈ offers, 0 < p.1) →
      (streamFold cap c k offers).calls + c ≤ (streamFold cap c k offers).committed + k := by
  induction offers with
  | nil =>
    intro c k hc hpos
    show k + c ≤ c + k
    omega
  | cons o rest ih =>
    obtain ⟨n, a⟩ := o
    intro c k hc hpos
    have hn : 0 < n := hpos (n, a) (by simp)
    cases hs : consume cap c n with
    | none =>
      rw [fold_none hs]
      show k + c ≤ c + k
      omega
    | some c' =>
      obtain ⟨e, hle⟩ := consume_some cap c n c' hc hs
      cases a with
      | cont =>
        rw [fold_cont hs]
        have := ih c' (k + 1) hle (fun p hp => hpos p (by simp [hp]))
        omega
      | stop =>
        rw [fold_stop hs]
        show k + 1 + c ≤ c' + k
        omega

/-- Instances at the u64 maximum used by `numeric.odin`. -/
theorem streamFold_u64 (cap : Nat) (offers : List (Nat × StreamAction)) (c k : Nat)
    (hcap : cap ≤ U64_MAX) (hc : c ≤ cap) :
    (streamFold cap c k offers).committed ≤ U64_MAX := by
  have h := (streamFold_invariant cap offers c k hc).2.2
  omega

theorem streamFold_stop_prefix_u64 (cap k : Nat) (suffix : List (Nat × StreamAction)) (xs : List Nat)
    (hcap : cap ≤ U64_MAX) (hfit : xs.sum + k ≤ cap) :
    streamFold cap 0 0 (conts xs ++ (k, StreamAction.stop) :: suffix)
      = .cancelled (xs.sum + k) (xs.length + 1) ∧ xs.sum + k ≤ U64_MAX := by
  have h := streamFold_stop_prefix cap k suffix xs 0 0 (Nat.zero_le _) (by omega)
  refine ⟨?_, by omega⟩
  have e1 : 0 + xs.sum + k = xs.sum + k := by omega
  have e2 : 0 + xs.length + 1 = xs.length + 1 := by omega
  rw [e1, e2] at h
  exact h.1

end Http

namespace Http

def admit (now deadline : Nat) (ready claimed : Bool) : Bool :=
  ready && !claimed && decide (now < deadline)

theorem admit_iff (now deadline : Nat) (ready claimed : Bool) :
    admit now deadline ready claimed = true ↔
    ready = true ∧ claimed = false ∧ now < deadline := by
  simp [admit, and_assoc]

theorem external_cap (connect request : Nat) :
    (request ≤ connect → min connect request = request) ∧
    (connect ≤ request → min connect request = connect) := by
  omega

-- Apply to each DNS dispatch and return separately.
theorem lookup_timeout (now k : Nat) (h : k ≤ now) :
    admit now k true false = false := by
  simp [admit, Nat.not_lt.mpr h]

inductive GateResult where
  | structural | timeout | admission | accepted
  deriving DecidableEq

def gateResult (valid early admitted finalOk : Bool) : GateResult :=
  if !valid then .structural else if !early then .timeout
  else if !admitted then .admission else if !finalOk then .timeout else .accepted

theorem gate_priority (v e a f : Bool) :
    gateResult false e a f = .structural ∧
    gateResult true false a f = .timeout ∧
    gateResult true true false f = .admission ∧
    gateResult true true true false = .timeout ∧
    (gateResult v e a f = .accepted ↔ (v && e && a && f) = true) := by
  cases v <;> cases e <;> cases a <;> cases f <;> decide

def renew (now old idle : Nat) (fired : Bool) : Option Nat :=
  if fired = false ∧ now < old ∧ 0 < idle ∧ idle ≤ (2^63 - 1) - now
  then some (now + idle) else none

theorem renew_iff (now old idle next : Nat) (fired : Bool) :
    renew now old idle fired = some next ↔
    fired = false ∧ now < old ∧ 0 < idle ∧
    next = now + idle ∧ next ≤ 2^63 - 1 := by
  unfold renew
  split
  · rename_i h
    rw [Option.some.injEq]
    exact ⟨fun he => ⟨h.1, h.2.1, h.2.2.1, he.symm, by omega⟩,
           fun he => he.2.2.2.1.symm⟩
  · rename_i h
    constructor
    · intro he
      contradiction
    · intro he
      exact False.elim (h ⟨he.1, he.2.1, he.2.2.1, by omega⟩)

theorem meta_byte (cap used : Nat) (hc : cap ≤ U64_MAX) :
    (used < cap → consume cap used 1 = some (used + 1) ∧ used + 1 ≤ U64_MAX) ∧
    (cap ≤ used → consume cap used 1 = none) := by
  constructor
  · intro h
    exact ⟨consume_fit _ _ _ (by omega), by omega⟩
  · intro h
    unfold consume
    rw [ite_eq_right (by omega)]

theorem poll_slice (rem : Nat) (h : 0 < rem) :
    let ns := min rem 100000000
    let ms := (ns + 999999) / 1000000
    ns + 999999 ≤ 2^63 - 1 ∧ 1 ≤ ms ∧ ms ≤ 100 ∧
    ns ≤ ms * 1000000 ∧ ms * 1000000 < ns + 1000000 := by
  dsimp
  omega

theorem dial_cap (entry budget d c : Nat)
    (h : d < entry + budget) (hc : 0 < c) :
    let k := d + min c (entry + budget - d)
    d < k ∧ k ≤ entry + budget ∧ k ≤ d + c := by
  dsimp
  omega

inductive SetupResult where
  | timeout | connect | ready
  deriving DecidableEq

def setupResult (before after k : Nat) (setupOk : Bool) : SetupResult :=
  if k ≤ before ∨ k ≤ after then .timeout
  else if setupOk then .ready else .connect

theorem setup_priority (before after k : Nat) (setupOk : Bool) :
    (setupResult before after k setupOk = .timeout ↔ k ≤ before ∨ k ≤ after) ∧
    (setupResult before after k setupOk = .connect ↔
      before < k ∧ after < k ∧ setupOk = false) ∧
    (setupResult before after k setupOk = .ready ↔
      before < k ∧ after < k ∧ setupOk = true) := by
  by_cases b : k ≤ before <;> by_cases a : k ≤ after <;> cases setupOk <;>
    simp [setupResult, b, a, Nat.not_le.mp]

inductive FileResult where
  | fileIo | timeout | renew
  deriving DecidableEq

def fileResult (committed written now old : Nat) (ok claimed : Bool) :
    FileResult × Nat :=
  (if !ok then .fileIo else if now ≥ old ∨ claimed = true then .timeout
   else .renew, committed + written)

theorem file_prefix_and_priority (c w slice cap now old : Nat) (ok claimed : Bool)
    (writtenFits : w ≤ slice) (sliceFits : c + slice ≤ cap) :
    (fileResult c w now old ok claimed).2 = c + w ∧
    (fileResult c w now old ok claimed).2 ≤ cap ∧
    ((fileResult c w now old ok claimed).1 = .fileIo ↔ ok = false) ∧
    ((fileResult c w now old ok claimed).1 = .timeout ↔
      ok = true ∧ (old ≤ now ∨ claimed = true)) ∧
    ((fileResult c w now old ok claimed).1 = .renew ↔
      ok = true ∧ now < old ∧ claimed = false) := by
  have hcap : c + w ≤ cap := by omega
  by_cases late : old ≤ now <;> cases ok <;> cases claimed <;>
    simp [fileResult, hcap, late, Nat.not_le.mp]

def handoffAdmit (before after k : Nat) (claimedBefore claimedAfter : Bool) : Bool :=
  admit before k true claimedBefore && admit after k true claimedAfter

theorem handoff_iff (before after k : Nat) (claimedBefore claimedAfter : Bool) :
    handoffAdmit before after k claimedBefore claimedAfter = true ↔
    (claimedBefore = false ∧ before < k) ∧
    (claimedAfter = false ∧ after < k) := by
  simp [handoffAdmit, admit_iff]

theorem late_handoff (before after k r : Nat) (late : k ≤ after) (requestLive : after < r) :
    handoffAdmit before after k false false = false ∧ admit after r true false = true := by
  simp [handoffAdmit, admit, Nat.not_lt.mpr late, requestLive]

end Http

namespace Http

theorem fixture_confirmed_prefix (sent n required wire : Nat)
    (fit : n ≤ wire - sent) (start : sent ≤ wire) :
    min sent required ≤ min (sent + n) required ∧
    min (sent + n) required ≤ required ∧ sent + n ≤ wire := by
  omega

theorem fixture_prefix_complete (sent required : Nat) :
    min sent required = required ↔ required ≤ sent := by
  omega

theorem fixture_retry_budget (before retry cutoff : Nat)
    (progress : before < retry) (timely : retry < cutoff) :
    0 < cutoff - retry ∧ cutoff - retry < cutoff - before := by
  omega

theorem fixture_poll_budget (now cutoff : Nat) :
    let ms := min (cutoff - now) 100000000 / 1000000
    ms ≤ 100 ∧ ms * 1000000 ≤ cutoff - now := by
  omega

theorem fixture_submillisecond_budget (now cutoff : Nat)
    (left : cutoff - now < 1000000) :
    min (cutoff - now) 100000000 / 1000000 = 0 := by
  omega

end Http

namespace Http

def fixturePace (now due cutoff : Nat) : Nat :=
  min (due - now) (cutoff - now)

theorem fixture_pace_bounds (now due cutoff : Nat) :
    fixturePace now due cutoff ≤ due - now ∧
    fixturePace now due cutoff ≤ cutoff - now := by
  unfold fixturePace
  omega

theorem fixture_pace_cadence (now due cutoff : Nat) (fits : due ≤ cutoff) :
    fixturePace now due cutoff = due - now := by
  unfold fixturePace
  omega

theorem fixture_pace_wake (wake due cutoff : Nat) (expired : cutoff ≤ wake) :
    decide (due ≤ wake ∧ wake < cutoff) = false := by
  simp [Nat.not_lt_of_ge expired]

theorem fixture_tls_select_budget (now cutoff : Nat) :
    ((cutoff - now) / 1000) * 1000 ≤ cutoff - now := by
  omega

inductive FixtureWaitResult where
  | matchingReady | empty | interrupted
  deriving DecidableEq

def fixtureTlsResume (entered finished cutoff : Nat) (result : FixtureWaitResult) : Prop :=
  entered ≤ finished ∧ finished < cutoff ∧ result = .matchingReady

theorem fixture_tls_retry_no_resume (entered finished cutoff : Nat)
    (result : FixtureWaitResult) (retry : result = .empty ∨ result = .interrupted) :
    ¬ fixtureTlsResume entered finished cutoff result := by
  rcases retry with h | h <;> simp [h, fixtureTlsResume]

theorem fixture_tls_resume_at_cutoff (entered cutoff : Nat) :
    ¬ fixtureTlsResume entered cutoff cutoff .matchingReady := by
  simp [fixtureTlsResume]

end Http

namespace Http

def fixtureHoldOK (due wake cutoff ioCalls : Nat) : Prop :=
  due ≤ wake ∧ wake < cutoff ∧ ioCalls = 0

def fixturePacedByte (due dispatched finished cutoff count : Nat) : Prop :=
  due ≤ dispatched ∧ dispatched ≤ finished ∧ finished < cutoff ∧ count = 1

def fixtureTrickleOK (prefixComplete : Bool) (paced : Nat) (closure : Bool) : Prop :=
  prefixComplete = true ∧ 2 ≤ paced ∧ closure = true

theorem fixture_hold_rejects_equality (due cutoff ioCalls : Nat) :
    ¬ fixtureHoldOK due cutoff cutoff ioCalls := by
  simp [fixtureHoldOK]

theorem fixture_paced_byte_rejects_early_or_late (due dispatched finished cutoff count : Nat)
    (h : dispatched < due ∨ cutoff ≤ finished) :
    ¬ fixturePacedByte due dispatched finished cutoff count := by
  unfold fixturePacedByte
  omega

theorem fixture_trickle_needs_prefix_and_progress (prefixComplete closure : Bool) (paced : Nat)
    (h : prefixComplete = false ∨ paced < 2) :
    ¬ fixtureTrickleOK prefixComplete paced closure := by
  intro verdict
  rcases h with missing | short
  · simp [fixtureTrickleOK, missing] at verdict
  · exact Nat.not_le_of_gt short verdict.2.1

end Http

namespace Http

def fixtureTrickleReceive (sent wire mandatory cutoff finished : Nat) (brokenPipe : Bool) : Prop :=
  finished < cutoff ∧ (sent = wire ∨ (mandatory ≤ sent ∧ brokenPipe = true))

theorem fixture_trickle_pending_mandatory_cannot_receive
    (sent wire mandatory cutoff finished : Nat) (brokenPipe : Bool)
    (short : sent < mandatory) (valid : mandatory ≤ wire) :
    ¬ fixtureTrickleReceive sent wire mandatory cutoff finished brokenPipe := by
  rintro ⟨_, exhausted | ⟨confirmed, _⟩⟩
  · omega
  · omega

theorem fixture_trickle_pending_optional_requires_broken_pipe
    (sent wire mandatory cutoff finished : Nat) (brokenPipe : Bool)
    (pending : sent < wire)
    (allowed : fixtureTrickleReceive sent wire mandatory cutoff finished brokenPipe) :
    brokenPipe = true := by
  rcases allowed with ⟨_, exhausted | ⟨_, pipe⟩⟩
  · omega
  · exact pipe

theorem fixture_trickle_receive_entry_rejects_equality
    (sent wire mandatory cutoff : Nat) (brokenPipe : Bool) :
    ¬ fixtureTrickleReceive sent wire mandatory cutoff cutoff brokenPipe := by
  simp [fixtureTrickleReceive]

end Http

namespace Http

def fixturePaceWait (now due cutoff : Nat) : Nat :=
  min (due - now) (cutoff - now)

theorem fixture_short_wake_waits (now due cutoff : Nat)
    (early : now < due) (timely : now < cutoff) :
    0 < fixturePaceWait now due cutoff ∧
    fixturePaceWait now due cutoff ≤ due - now ∧
    fixturePaceWait now due cutoff ≤ cutoff - now := by
  simp only [fixturePaceWait, Nat.min_def]
  split <;> omega

def fixturePaceReady (now due cutoff : Nat) : Prop :=
  due ≤ now ∧ now < cutoff

theorem fixture_short_wake_blocks_poll (now due cutoff : Nat) (early : now < due) :
    ¬ fixturePaceReady now due cutoff := by
  intro ready
  exact Nat.not_le_of_gt early ready.1

theorem fixture_pace_cutoff_blocks_poll (due cutoff : Nat) :
    ¬ fixturePaceReady cutoff due cutoff := by
  simp [fixturePaceReady]

end Http
