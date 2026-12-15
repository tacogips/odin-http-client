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
