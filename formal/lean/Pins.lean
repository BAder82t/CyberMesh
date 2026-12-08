import CybermeshProofs

/-!
The statements of the theorems, the definitions they are about, and the axioms each theorem rests
on. `check.sh` compares this file's output with `pins.expected`, so weakening a theorem or changing a
definition fails the check until `pins.expected` is regenerated and the change is reviewed.
-/

-- Definitions.
#print Cybermesh.horner
#print Cybermesh.hashPoly
#print Cybermesh.chunks16
#print Cybermesh.pad16
#print Cybermesh.Encoding
#print Cybermesh.Encoding.blocks
#print Cybermesh.Encoding.hash
#print Cybermesh.Sender
#print Cybermesh.Check
#print Cybermesh.accepts
#print Cybermesh.Sender.view
#print Cybermesh.Sender.Causal
#print Cybermesh.Sender.pads
#print Cybermesh.Sender.genuine
#print Cybermesh.forged
#print Cybermesh.hornerNoLen
#print Cybermesh.beValue
#print Cybermesh.gf128Encoding

-- Statements.
#check @Cybermesh.eval_hashPoly
#check @Cybermesh.card_hash_sub_eq_le
#check @Cybermesh.card_hash_eq_le
#check @Cybermesh.Encoding.card_hash_sub_eq_le
#check @Cybermesh.Encoding.card_hash_eq_le
#check @Cybermesh.card_forged_mul_le
#check @Cybermesh.prob_forged_le
#check @Cybermesh.prob_forged_le_GF128
#check @Cybermesh.noLen_collides
#check @Cybermesh.card_hash_nil

-- Axioms.
#print axioms Cybermesh.eval_hashPoly
#print axioms Cybermesh.card_hash_sub_eq_le
#print axioms Cybermesh.card_hash_eq_le
#print axioms Cybermesh.Encoding.card_hash_sub_eq_le
#print axioms Cybermesh.Encoding.card_hash_eq_le
#print axioms Cybermesh.Sender.tagsEquiv
#print axioms Cybermesh.card_forged_mul_le
#print axioms Cybermesh.prob_forged_le
#print axioms Cybermesh.prob_forged_le_GF128
#print axioms Cybermesh.noLen_collides
#print axioms Cybermesh.card_hash_nil
