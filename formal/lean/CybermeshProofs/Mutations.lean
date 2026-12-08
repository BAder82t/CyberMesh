/-
Each hypothesis that the bounds use is needed: without it the bound fails for every key. These are
the counterparts in the proofs of the mutation tests in the Rust code.
-/
import CybermeshProofs.Encoding

namespace Cybermesh

open Finset

variable {F B : Type*} [Field F]

/-- The hash without its length block (a mutation of `hash_with`). -/
def hornerNoLen (r : F) (bs : List F) : F := bs.foldl (fun acc b => (acc + b) * r) 0

/-- Without the length block, a message and the same message with a zero byte appended have the
same padded blocks and so the same hash under every key: T1 fails with probability 1. -/
theorem noLen_collides (E : Encoding F B) (b : B) :
    [b] ≠ [b, E.z] ∧ ∀ r : F, hornerNoLen r (E.blocks [b]) = hornerNoLen r (E.blocks [b, E.z]) := by
  refine ⟨by simp, fun r => ?_⟩
  have h1 : chunks16 [b] = [[b]] := by simp [chunks16]
  have h2 : chunks16 [b, E.z] = [[b, E.z]] := by simp [chunks16]
  simp [Encoding.blocks, h1, h2, pad16, List.replicate_succ]

/-- The empty message hashes to 0 under every key, so the bound of `Encoding.card_hash_eq_le` needs
a non-empty message. `prob_forged_le` assumes every checked message is non-empty, as every message the
transport tags starts with a domain string; a proof that moved the sender's key instead could do
without that for checks under another key. -/
theorem hash_nil (E : Encoding F B) (hz : E.lenF 0 = 0) (r : F) : E.hash r [] = 0 := by
  simp [Encoding.hash, Encoding.blocks, chunks16, horner, hz]

theorem card_hash_nil [Fintype F] [DecidableEq F] (E : Encoding F B) (hz : E.lenF 0 = 0) :
    (univ.filter fun r : F => E.hash r [] = 0).card = Fintype.card F := by
  simp [hash_nil E hz]

end Cybermesh
