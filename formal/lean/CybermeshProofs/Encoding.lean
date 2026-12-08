/-
From bytes to blocks, as `blocks` and `poly_hash` in `crates/cybermesh-trust/src/mac.rs` do it: the
message is cut into 16-byte pieces, the last one zero-padded, each piece read as a field element, and
the length in bytes is the length block.

The facts the code relies on are kept as hypotheses of `Encoding`: a 16-byte piece is read
injectively (`u128::from_be_bytes` and the field's polynomial basis, assumption A4), and lengths below
`bound` (2^128 in the code) are read injectively, with length 0 read as 0.
-/
import CybermeshProofs.Hash

namespace Cybermesh

variable {B : Type*}

/-- The message cut into pieces of 16, the last one possibly shorter (`msg.chunks(TAG_LEN)`). -/
def chunks16 : List B → List (List B)
  | [] => []
  | a :: as => (a :: as).take 16 :: chunks16 ((a :: as).drop 16)
termination_by m => m.length
decreasing_by simp only [List.length_drop, List.length_cons]; omega

/-- A piece padded with `z` to 16 bytes. -/
def pad16 (z : B) (c : List B) : List B := c ++ List.replicate (16 - c.length) z

theorem length_chunks16 : ∀ m : List B, (chunks16 m).length = (m.length + 15) / 16
  | [] => by simp [chunks16]
  | a :: as => by
    rw [chunks16, List.length_cons, length_chunks16 ((a :: as).drop 16)]
    simp only [List.length_drop, List.length_cons]
    omega
termination_by m => m.length
decreasing_by simp only [List.length_drop, List.length_cons]; omega

theorem length_le_of_mem_chunks16 : ∀ (m : List B) (c : List B), c ∈ chunks16 m → c.length ≤ 16
  | [], c, h => by simp [chunks16] at h
  | a :: as, c, h => by
    rw [chunks16, List.mem_cons] at h
    rcases h with rfl | h
    · simp
    · exact length_le_of_mem_chunks16 _ c h
termination_by m => m.length
decreasing_by simp only [List.length_drop, List.length_cons]; omega

theorem length_pad16 (z : B) {c : List B} (hc : c.length ≤ 16) : (pad16 z c).length = 16 := by
  simp [pad16]; omega

theorem pad16_inj (z : B) {c c' : List B} (hl : c.length = c'.length)
    (h : pad16 z c = pad16 z c') : c = c' := by
  unfold pad16 at h
  rw [hl] at h
  exact List.append_cancel_right h

/-- Two messages of the same length whose padded pieces agree are equal. -/
theorem eq_of_pad_chunks16 (z : B) :
    ∀ (m m' : List B), m.length = m'.length →
      (chunks16 m).map (pad16 z) = (chunks16 m').map (pad16 z) → m = m'
  | [], [], _, _ => rfl
  | [], _ :: _, hl, _ => by simp at hl
  | _ :: _, [], hl, _ => by simp at hl
  | a :: as, a' :: as', hl, h => by
    rw [chunks16, chunks16, List.map_cons, List.map_cons, List.cons.injEq] at h
    obtain ⟨h1, h2⟩ := h
    have ht : (a :: as).take 16 = (a' :: as').take 16 :=
      pad16_inj z (by simp only [List.length_take]; rw [hl]) h1
    have hd : (a :: as).drop 16 = (a' :: as').drop 16 :=
      eq_of_pad_chunks16 z _ _ (by simp only [List.length_drop]; rw [hl]) h2
    rw [← List.take_append_drop 16 (a :: as), ← List.take_append_drop 16 (a' :: as'), ht, hd]
termination_by m => m.length
decreasing_by simp only [List.length_drop, List.length_cons]; omega

/-- A map that is injective on the elements satisfying `p` is injective on lists of them. -/
theorem list_map_inj_on {α β : Type*} (p : α → Prop) (f : α → β)
    (hf : ∀ x y, p x → p y → f x = f y → x = y) :
    ∀ l l' : List α, (∀ x ∈ l, p x) → (∀ x ∈ l', p x) → l.map f = l'.map f → l = l'
  | [], [], _, _, _ => rfl
  | [], _ :: _, _, _, h => by simp at h
  | _ :: _, [], _, _, h => by simp at h
  | x :: xs, y :: ys, hl, hl', h => by
    rw [List.map_cons, List.map_cons, List.cons.injEq] at h
    rw [hf x y (hl x (by simp)) (hl' y (by simp)) h.1,
      list_map_inj_on p f hf xs ys (fun z hz => hl z (by simp [hz]))
        (fun z hz => hl' z (by simp [hz])) h.2]

/-- How bytes become field elements. The fields are the hypotheses about the code. -/
structure Encoding (F B : Type*) where
  /-- The padding byte (zero). -/
  z : B
  /-- A 16-byte piece read as a field element. -/
  toF : List B → F
  /-- A length in bytes read as a field element. -/
  lenF : ℕ → F
  /-- Lengths below this are read injectively (2^128 in the code). -/
  bound : ℕ
  toF_inj : ∀ a b : List B, a.length = 16 → b.length = 16 → toF a = toF b → a = b
  lenF_inj : ∀ a b, a < bound → b < bound → lenF a = lenF b → a = b

namespace Encoding

variable {F : Type*} (E : Encoding F B)

/-- The blocks of a message. -/
def blocks (m : List B) : List F := (chunks16 m).map fun c => E.toF (pad16 E.z c)

/-- The hash of a byte string under key `r`, as `poly_hash` computes it. -/
def hash [Field F] (r : F) (m : List B) : F := horner r (E.blocks m) (E.lenF m.length)

theorem length_blocks (m : List B) : (E.blocks m).length = (m.length + 15) / 16 := by
  simp [blocks, length_chunks16]

theorem length_blocks_le {m : List B} {n : ℕ} (hn : m.length ≤ 16 * n) :
    (E.blocks m).length ≤ n := by
  rw [length_blocks]; omega

theorem blocks_inj {m m' : List B} (hl : m.length = m'.length) (h : E.blocks m = E.blocks m') :
    m = m' := by
  apply eq_of_pad_chunks16 E.z m m' hl
  have hpad : ∀ m : List B, ∀ x ∈ (chunks16 m).map (pad16 E.z), x.length = 16 := by
    intro m x hx
    obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hx
    exact length_pad16 E.z (length_le_of_mem_chunks16 m c hc)
  refine list_map_inj_on (fun x : List B => x.length = 16) E.toF
    (fun x y hx hy hxy => E.toF_inj x y hx hy hxy) _ _ (hpad m) (hpad m') ?_
  simpa [blocks, List.map_map, Function.comp_def] using h

/-- **T1 on bytes.** Two different messages of at most `16 n` bytes: at most `n + 1` keys give
`h_r(m) - h_r(m') = c`. -/
theorem card_hash_sub_eq_le [Field F] [Fintype F] [DecidableEq F] {m m' : List B} (c : F) {n : ℕ}
    (hne : m ≠ m') (hb : m.length < E.bound) (hb' : m'.length < E.bound)
    (hn : m.length ≤ 16 * n) (hn' : m'.length ≤ 16 * n) :
    (Finset.univ.filter fun r => E.hash r m - E.hash r m' = c).card ≤ n + 1 := by
  apply Cybermesh.card_hash_sub_eq_le c (E.length_blocks_le hn) (E.length_blocks_le hn')
  by_cases hl : m.length = m'.length
  · right
    refine ⟨by rw [length_blocks, length_blocks, hl], fun h => hne (E.blocks_inj hl h)⟩
  · left
    exact fun h => hl (E.lenF_inj _ _ hb hb' h)

/-- A non-empty message hashes to a given value for at most `n + 1` keys, provided length 0 is
read as 0 (as the code does). -/
theorem card_hash_eq_le [Field F] [Fintype F] [DecidableEq F] (hz : E.lenF 0 = 0) {m : List B} (c : F)
    {n : ℕ} (hm : m ≠ []) (hb : m.length < E.bound) (hn : m.length ≤ 16 * n) :
    (Finset.univ.filter fun r => E.hash r m = c).card ≤ n + 1 := by
  apply Cybermesh.card_hash_eq_le c (E.length_blocks_le hn)
  intro h
  rw [← hz] at h
  have := E.lenF_inj _ _ hb (by omega) h
  exact hm (List.length_eq_zero_iff.mp this)

end Encoding

end Cybermesh
