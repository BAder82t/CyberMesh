/-
The hypotheses of `Encoding` can be met, so the theorems are not vacuous: here they are met by a
field with as many elements as the code's (`GaloisField 2 128`), bytes read big-endian as
`u128::from_be_bytes` reads them, and lengths below 2^128. The code's own field, the polynomial basis
for `x^128 + x^7 + x^2 + x + 1`, is not constructed here (assumption A4); any field of that size is
isomorphic to it, but the isomorphism is not part of this file.
-/
import CybermeshProofs.Forgery

namespace Cybermesh

/-- A field with `2^128` elements. -/
abbrev GF128 := GaloisField 2 128

noncomputable instance : Fintype GF128 := Fintype.ofFinite _

noncomputable instance : DecidableEq GF128 := Classical.decEq _

theorem card_GF128 : Fintype.card GF128 = 2 ^ 128 := by
  rw [← Nat.card_eq_fintype_card]; exact GaloisField.card 2 128 (by norm_num)

/-- The big-endian value of a list of bytes. -/
def beValue (l : List (Fin 256)) : ℕ := Nat.ofDigits 256 (l.reverse.map Fin.val)

theorem beValue_lt (l : List (Fin 256)) : beValue l < 256 ^ l.length := by
  have h := Nat.ofDigits_lt_base_pow_length (b := 256) (l := l.reverse.map Fin.val) (by norm_num)
    (by
      intro x hx
      obtain ⟨a, _, rfl⟩ := List.mem_map.mp hx
      exact a.isLt)
  simpa [beValue] using h

theorem beValue_inj {a b : List (Fin 256)} (hl : a.length = b.length)
    (h : beValue a = beValue b) : a = b := by
  have h1 := Nat.ofDigits_inj_of_len_eq (b := 256) (by norm_num) (by simp [hl])
    (by
      intro x hx
      obtain ⟨c, _, rfl⟩ := List.mem_map.mp hx
      exact c.isLt)
    (by
      intro x hx
      obtain ⟨c, _, rfl⟩ := List.mem_map.mp hx
      exact c.isLt) h
  have h2 : a.reverse = b.reverse := (List.map_injective_iff.mpr Fin.val_injective) h1
  simpa using congrArg List.reverse h2

/-- An identification of the field with `Fin (2^128)` that sends 0 to 0. -/
noncomputable def gfEquiv : GF128 ≃ Fin (2 ^ 128) :=
  let e := Fintype.equivFinOfCardEq card_GF128
  e.trans (Equiv.swap (e 0) 0)

theorem gfEquiv_zero : gfEquiv 0 = 0 := by
  simp [gfEquiv, Equiv.swap_apply_left]

/-- A number reduced below `2^128`. -/
def toFin128 (k : ℕ) : Fin (2 ^ 128) := ⟨k % 2 ^ 128, Nat.mod_lt _ (by positivity)⟩

/-- Bytes and lengths read into the field as the code reads them, up to the choice of field. -/
noncomputable def gf128Encoding : Encoding GF128 (Fin 256) where
  z := 0
  toF l := gfEquiv.symm (toFin128 (beValue l))
  lenF k := gfEquiv.symm (toFin128 k)
  bound := 2 ^ 128
  toF_inj a b ha hb h := by
    have h1 := congrArg Fin.val (gfEquiv.symm.injective h)
    have hav := beValue_lt a
    have hbv := beValue_lt b
    rw [ha] at hav
    rw [hb] at hbv
    have h256 : (256 : ℕ) ^ 16 = 2 ^ 128 := by norm_num
    rw [h256] at hav hbv
    simp only [toFin128, Nat.mod_eq_of_lt hav, Nat.mod_eq_of_lt hbv] at h1
    exact beValue_inj (by rw [ha, hb]) h1
  lenF_inj a b ha hb h := by
    have h1 := congrArg Fin.val (gfEquiv.symm.injective h)
    simp only [toFin128] at h1
    rwa [Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb] at h1

theorem gf128Encoding_lenF_zero : gf128Encoding.lenF 0 = 0 := by
  have h : toFin128 0 = 0 := rfl
  simp only [gf128Encoding, h]
  rw [Equiv.symm_apply_eq, gfEquiv_zero]

/-- With the code's field size the bound of `prob_forged_le` is `q (n + 1) / 2^128`. -/
theorem prob_forged_le_GF128 {K J : ℕ} {S : Sender GF128 (Fin 256) K J} (hS : S.Causal)
    {q : ℕ} (att : Fin q → (Fin J → GF128) → Check GF128 (Fin 256) K J)
    (hatt : ∀ i t t', S.view t = S.view t' → att i t = att i t') {n : ℕ}
    (hmsg : ∀ j t m, S.msg j t = some m → m.length < 2 ^ 128 ∧ m.length ≤ 16 * n)
    (hcheck : ∀ i t, (att i t).msg ≠ [] ∧ (att i t).msg.length < 2 ^ 128 ∧
      (att i t).msg.length ≤ 16 * n) :
    ((forged gf128Encoding hS att).card : ℚ) / Fintype.card ((Fin K → GF128) × (Fin J → GF128))
      ≤ q * (n + 1) / 2 ^ 128 := by
  have h := prob_forged_le gf128Encoding gf128Encoding_lenF_zero hS att hatt hmsg hcheck
  rwa [card_GF128, Nat.cast_pow, Nat.cast_ofNat] at h

end Cybermesh
