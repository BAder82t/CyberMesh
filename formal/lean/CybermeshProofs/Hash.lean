/-
The Wegman-Carter hash of `crates/cybermesh-trust/src/mac.rs` (`hash_with`), over any field.

The Rust code folds `acc := (acc + b) * r` over the message blocks, starting from zero, and then
returns `(acc + len) * r`. `horner` is that computation; `hashPoly` is the same hash as a
polynomial in the key `r`. The results here are T1 of `docs/trust-fabric/design-handshake-proof.md`.
-/
import Mathlib

namespace Cybermesh

open Polynomial

variable {F : Type*} [Field F]

/-- The hash as the Rust code computes it: Horner's rule over the blocks, then the length block,
then one more multiplication by the key. -/
def horner (r : F) (bs : List F) (L : F) : F :=
  (bs.foldl (fun acc b => (acc + b) * r) 0 + L) * r

/-- The same hash as a polynomial in the key: block `b_i` of `k` blocks is the coefficient of
`X ^ (k - i + 1)` (counting from `i = 0`), and the length is the coefficient of `X`. -/
noncomputable def hashPoly : List F → F → F[X]
  | [], L => C L * X
  | b :: bs, L => C b * X ^ (bs.length + 2) + hashPoly bs L

theorem foldl_horner (r a L : F) (bs : List F) :
    (bs.foldl (fun acc b => (acc + b) * r) a + L) * r
      = a * r ^ (bs.length + 1) + (hashPoly bs L).eval r := by
  induction bs generalizing a with
  | nil => simp [hashPoly]; ring
  | cons b bs ih =>
    rw [List.foldl_cons, ih]
    simp only [hashPoly, List.length_cons, eval_add, eval_mul, eval_C, eval_pow, eval_X]
    ring

/-- The polynomial computes the hash. -/
theorem eval_hashPoly (r : F) (bs : List F) (L : F) :
    (hashPoly bs L).eval r = horner r bs L := by
  rw [horner, foldl_horner]; simp

theorem natDegree_hashPoly_le (bs : List F) (L : F) :
    (hashPoly bs L).natDegree ≤ bs.length + 1 := by
  induction bs with
  | nil => simpa [hashPoly] using natDegree_C_mul_X_pow_le L 1
  | cons b bs ih =>
    simp only [hashPoly, List.length_cons]
    refine (natDegree_add_le _ _).trans (max_le ?_ ?_)
    · exact (natDegree_C_mul_X_pow_le b _).trans (by omega)
    · exact ih.trans (by omega)

/-- The hash has no constant term. -/
theorem coeff_hashPoly_zero (bs : List F) (L : F) : (hashPoly bs L).coeff 0 = 0 := by
  induction bs with
  | nil => simp [hashPoly]
  | cons b bs ih => simp [hashPoly, ih, coeff_X_pow]

/-- The coefficient of `X` is the length block. -/
theorem coeff_hashPoly_one (bs : List F) (L : F) : (hashPoly bs L).coeff 1 = L := by
  induction bs with
  | nil => simp [hashPoly]
  | cons b bs ih => simp [hashPoly, ih, coeff_C_mul, coeff_X_pow]

/-- The first block is the leading coefficient position `bs.length + 2`. -/
theorem coeff_hashPoly_cons_top (b : F) (bs : List F) (L : F) :
    (hashPoly (b :: bs) L).coeff (bs.length + 2) = b := by
  have h : (hashPoly bs L).coeff (bs.length + 2) = 0 :=
    coeff_eq_zero_of_natDegree_lt ((natDegree_hashPoly_le bs L).trans_lt (by omega))
  simp [hashPoly, h, coeff_C_mul, coeff_X_pow]

/-- Two lists of blocks of the same length that differ give different polynomials, whatever the
length blocks. -/
theorem hashPoly_sub_ne_zero_of_ne {bs bs' : List F} (L L' : F)
    (hlen : bs.length = bs'.length) (hne : bs ≠ bs') : hashPoly bs L - hashPoly bs' L' ≠ 0 := by
  induction bs generalizing bs' with
  | nil =>
    cases bs' with
    | nil => exact absurd rfl hne
    | cons _ _ => simp at hlen
  | cons b bs ih =>
    cases bs' with
    | nil => simp at hlen
    | cons b' bs' =>
      simp only [List.length_cons, Nat.add_right_cancel_iff] at hlen
      by_cases hb : b = b'
      · subst hb
        have htl : bs ≠ bs' := fun h => hne (by rw [h])
        have := ih hlen htl
        simpa [hashPoly, hlen] using this
      · intro h
        have hc := congrArg (fun p => p.coeff (bs.length + 2)) h
        simp only [coeff_sub, coeff_hashPoly_cons_top, coeff_zero] at hc
        rw [hlen, coeff_hashPoly_cons_top] at hc
        exact hb (sub_eq_zero.mp hc)

/-- If the length blocks differ, or the block lists have the same length and differ, the hash
difference is a non-zero polynomial. -/
theorem hashPoly_sub_ne_zero {bs bs' : List F} {L L' : F}
    (hdiff : L ≠ L' ∨ (bs.length = bs'.length ∧ bs ≠ bs')) :
    hashPoly bs L - hashPoly bs' L' ≠ 0 := by
  rcases hdiff with hL | ⟨hlen, hne⟩
  · intro h
    have hc := congrArg (fun p => p.coeff 1) h
    simp only [coeff_sub, coeff_hashPoly_one, coeff_zero] at hc
    exact hL (sub_eq_zero.mp hc)
  · exact hashPoly_sub_ne_zero_of_ne L L' hlen hne

/-- A polynomial with at most `d` as its degree, not zero, vanishes at at most `d` points. -/
theorem card_filter_eval_eq_zero_le [Fintype F] [DecidableEq F] (p : F[X]) (hp : p ≠ 0)
    {d : ℕ} (hd : p.natDegree ≤ d) :
    (Finset.univ.filter fun r => p.eval r = 0).card ≤ d := by
  classical
  calc (Finset.univ.filter fun r => p.eval r = 0).card
      ≤ p.roots.toFinset.card := by
        apply Finset.card_le_card
        intro r hr
        simp only [Finset.mem_filter, Finset.mem_univ, true_and] at hr
        simp [Multiset.mem_toFinset, mem_roots hp, IsRoot, hr]
    _ ≤ Multiset.card p.roots := Multiset.toFinset_card_le _
    _ ≤ p.natDegree := card_roots' p
    _ ≤ d := hd

/-- **T1.** The hash is `(n+1)/|F|`-almost-XOR-universal: for two different messages of at most
`n` blocks (different length blocks, or the same number of blocks with a different block) and any
difference `c`, at most `n + 1` keys give `h_r(m) - h_r(m') = c`. In characteristic 2 the difference
is the XOR of the two hashes. -/
theorem card_hash_sub_eq_le [Fintype F] [DecidableEq F] {bs bs' : List F} {L L' : F} (c : F)
    {n : ℕ} (hn : bs.length ≤ n) (hn' : bs'.length ≤ n)
    (hdiff : L ≠ L' ∨ (bs.length = bs'.length ∧ bs ≠ bs')) :
    (Finset.univ.filter fun r => horner r bs L - horner r bs' L' = c).card ≤ n + 1 := by
  set P := hashPoly bs L - hashPoly bs' L' with hP
  have hP0 : P ≠ 0 := hashPoly_sub_ne_zero hdiff
  set D := P - C c with hD
  have hD0 : D ≠ 0 := by
    by_cases hc : c = 0
    · simpa [hD, hc] using hP0
    · intro h
      have h0 := congrArg (fun p => p.coeff 0) h
      simp [hD, hP, coeff_hashPoly_zero, coeff_C_zero] at h0
      exact hc h0
  have hdeg : D.natDegree ≤ n + 1 := by
    refine (natDegree_sub_le _ _).trans (max_le ?_ ?_)
    · refine (natDegree_sub_le _ _).trans (max_le ?_ ?_)
      · exact (natDegree_hashPoly_le bs L).trans (by omega)
      · exact (natDegree_hashPoly_le bs' L').trans (by omega)
    · simp
  calc (Finset.univ.filter fun r => horner r bs L - horner r bs' L' = c).card
      = (Finset.univ.filter fun r => D.eval r = 0).card := by
        congr 1
        ext r
        simp [hD, hP, eval_sub, eval_hashPoly, sub_eq_zero]
    _ ≤ n + 1 := card_filter_eval_eq_zero_le D hD0 hdeg

/-- The hash of one non-empty message (a non-zero length block) takes any given value for at most
`n + 1` keys. This is what a check under a key the sender never used for that pad needs. -/
theorem card_hash_eq_le [Fintype F] [DecidableEq F] {bs : List F} {L : F} (c : F) {n : ℕ}
    (hn : bs.length ≤ n) (hL : L ≠ 0) :
    (Finset.univ.filter fun r => horner r bs L = c).card ≤ n + 1 := by
  set D := hashPoly bs L - C c with hD
  have hD0 : D ≠ 0 := by
    intro h
    have h1 := congrArg (fun p => p.coeff 1) h
    simp [hD, coeff_hashPoly_one] at h1
    exact hL h1
  have hdeg : D.natDegree ≤ n + 1 := by
    refine (natDegree_sub_le _ _).trans (max_le ?_ ?_)
    · exact (natDegree_hashPoly_le bs L).trans (by omega)
    · simp
  calc (Finset.univ.filter fun r => horner r bs L = c).card
      = (Finset.univ.filter fun r => D.eval r = 0).card := by
        congr 1
        ext r
        simp [hD, eval_sub, eval_hashPoly, sub_eq_zero]
    _ ≤ n + 1 := card_filter_eval_eq_zero_le D hD0 hdeg

end Cybermesh
