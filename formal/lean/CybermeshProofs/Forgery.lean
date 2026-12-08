/-
The bound of `docs/trust-fabric/security-statement.md`, section 4, P4 step 2: on the path where every
check of something other than the sender's own pair is refused, the probability that some check
accepts such a pair is at most `q (n + 1) / |F|` for `q` checks. This contains T2 (several checks
against one unspent pad), T3 (checks under a key the sender did not use with that pad, and against a
pad the sender never used) and T4 (tags are independent of the keys) of
`docs/trust-fabric/design-handshake-proof.md`.

The model:
* key halves `k : Fin K → F` and pad halves `P : Fin J → F`, uniform and independent (assumption
  A2), as the authentication slots of one direction of a lane provide them;
* the sender uses each pad half at most once (assumption A3 is built in: one index, one message). For
  pad `j` it tags `msg j` under key half `key j`, or leaves it unused (`none`). Which pads it uses,
  with which keys and for which messages may depend on what the adversary has seen of earlier pads
  (`Sender.Causal`): this is how sessions, abandoned handshakes and catch-up are covered;
* the adversary sees the tag of every pad the sender used (`Sender.view`) and nothing of the others.
  On the path where all of its forgeries are refused, every refusal looks the same, so its checks are
  a function of that view (`att`, any number `q` of them, against any pad and any key half);
* a check of `(m', t')` against pad `j` under key half `a` accepts when `h_{k a}(m') + P j = t'`;
  it is the sender's own pair when the sender tagged `m'` with pad `j` under key half `a` and the tag
  is `t'`.
-/
import CybermeshProofs.Encoding

namespace Cybermesh

open Finset Function

variable {F B : Type*} [Field F] [Fintype F] [DecidableEq F]

omit [Field F] in
/-- Double counting with one free coordinate. If from every point, moving the coordinate
`coord ω` (which stays the same when it is moved) lands in `S` for at most `N` values, then
`|S| * |F| <= N * |Ω|`, that is, `S` has probability at most `N / |F|`. -/
theorem card_mul_le_of_coord {ι : Type*} [Fintype ι] [DecidableEq ι]
    (coord : (ι → F) → ι) (hcoord : ∀ ω v, coord (update ω (coord ω) v) = coord ω)
    (S : Finset (ι → F)) (N : ℕ)
    (h : ∀ ω, (univ.filter fun v => update ω (coord ω) v ∈ S).card ≤ N) :
    S.card * Fintype.card F ≤ N * Fintype.card (ι → F) := by
  classical
  let T : Finset ((ι → F) × F) := univ.filter fun p => update p.1 (coord p.1) p.2 ∈ S
  have h1 : T.card = (S ×ˢ (univ : Finset F)).card := by
    refine card_nbij' (fun p => (update p.1 (coord p.1) p.2, p.1 (coord p.1)))
      (fun s => (update s.1 (coord s.1) s.2, s.1 (coord s.1))) ?_ ?_ ?_ ?_
    · intro p hp
      simp only [T, coe_filter, mem_univ, true_and, Set.mem_ofPred_eq] at hp
      simp [hp]
    · intro s hs
      simp only [coe_product, coe_univ, Set.mem_prod, mem_coe, Set.mem_univ, and_true] at hs
      simp [T, hcoord, hs]
    · intro p _
      simp [hcoord]
    · intro s _
      simp [hcoord]
  have h2 : T.card = ∑ ω, (univ.filter fun v => update ω (coord ω) v ∈ S).card := by
    simp only [T, card_filter, Fintype.sum_prod_type]
  calc S.card * Fintype.card F = T.card := by rw [h1, card_product, card_univ]
    _ = ∑ ω, (univ.filter fun v => update ω (coord ω) v ∈ S).card := h2
    _ ≤ ∑ _ω : ι → F, N := sum_le_sum fun ω _ => h ω
    _ = N * Fintype.card (ι → F) := by rw [sum_const, card_univ, smul_eq_mul, mul_comm]

variable {K J : ℕ}

/-- The sender's use of the pad halves of one direction. -/
structure Sender (F B : Type*) (K J : ℕ) where
  /-- The message tagged with pad half `j`, or `none` if the sender does not use it. -/
  msg : Fin J → (Fin J → F) → Option (List B)
  /-- The key half used with pad half `j`. -/
  key : Fin J → (Fin J → F) → Fin K

/-- A check by the receiver: message and tag, against pad half `pad` under key half `key`. -/
structure Check (F B : Type*) (K J : ℕ) where
  pad : Fin J
  key : Fin K
  msg : List B
  tag : F

/-- A check accepts when the tag matches under the key and pad it is checked against. -/
def accepts (E : Encoding F B) (k : Fin K → F) (P : Fin J → F) (c : Check F B K J) : Prop :=
  E.hash (k c.key) c.msg + P c.pad = c.tag

namespace Sender

variable (S : Sender F B K J)

/-- What the adversary sees of the pad positions `t`: the tag of each pad the sender used. -/
def view (t : Fin J → F) (j : Fin J) : Option F := (S.msg j t).map fun _ => t j

/-- The sender's choices for pad `l` depend only on what was visible of the pads before it. -/
def Causal : Prop :=
  ∀ (l : Fin J) (t t' : Fin J → F), (∀ j, j < l → S.view t j = S.view t' j) →
    S.msg l t = S.msg l t' ∧ S.key l t = S.key l t'

/-- The pad halves, given the keys and what stands at each pad position: the tag where the pad was
used, the pad itself where it was not. -/
def pads (E : Encoding F B) (k : Fin K → F) (t : Fin J → F) (j : Fin J) : F :=
  match S.msg j t with
  | some m => t j - E.hash (k (S.key j t)) m
  | none => t j

/-- The check is the sender's own pair on that pad and key. -/
def genuine (t : Fin J → F) (c : Check F B K J) : Prop :=
  S.msg c.pad t = some c.msg ∧ S.key c.pad t = c.key ∧ c.tag = t c.pad

variable {S}

omit [Field F] [Fintype F] [DecidableEq F] in
theorem Causal.prefix (hS : S.Causal) {t t' : Fin J → F} :
    ∀ l : Fin J, (∀ j, j < l → t j = t' j) → S.msg l t = S.msg l t' ∧ S.key l t = S.key l t' := by
  intro l
  induction l using WellFoundedLT.induction with
  | _ l ih =>
    intro h
    apply hS l t t'
    intro j hj
    have hj' := ih j hj (fun i hi => h i (lt_trans hi hj))
    simp [view, hj'.1, h j hj]

omit [Field F] [Fintype F] [DecidableEq F] in
/-- Changing a pad the sender did not use changes nothing the adversary sees. -/
theorem Causal.view_update (hS : S.Causal) {t : Fin J → F} {j : Fin J}
    (hj : S.msg j t = none) (v : F) : S.view (update t j v) = S.view t := by
  funext l
  induction l using WellFoundedLT.induction with
  | _ l ih =>
    have hm : S.msg l (update t j v) = S.msg l t := (hS l _ _ ih).1
    by_cases hl : l = j
    · subst hl; simp [view, hm, hj]
    · simp [view, hm, update_of_ne hl]

omit [Fintype F] [DecidableEq F] in
theorem Causal.pads_injective (hS : S.Causal) (E : Encoding F B) (k : Fin K → F) :
    Injective (S.pads E k) := by
  intro t t' h
  funext l
  induction l using WellFoundedLT.induction with
  | _ l ih =>
    obtain ⟨hm, hk⟩ := hS.prefix l ih
    have hl := congrFun h l
    simp only [pads, hm, hk] at hl
    cases hmsg : S.msg l t' with
    | none => simpa [hmsg] using hl
    | some m => simpa [hmsg] using hl

/-- **T4.** For any keys, the map from pad positions to pads is a bijection: uniform pads give
uniform tags, whatever the keys and whatever messages the sender chose. -/
noncomputable def tagsEquiv (hS : S.Causal) (E : Encoding F B) (k : Fin K → F) :
    (Fin J → F) ≃ (Fin J → F) :=
  Equiv.ofBijective (S.pads E k) (hS.pads_injective E k).bijective_of_finite

end Sender

open Sender

/-- The event that check `i` accepts something other than the sender's own pair, written on the
keys and the pad positions together. -/
def forgedAt (E : Encoding F B) (S : Sender F B K J) {q : ℕ}
    (att : Fin q → (Fin J → F) → Check F B K J) (i : Fin q) (ω : Fin K ⊕ Fin J → F) : Prop :=
  ¬ S.genuine (ω ∘ Sum.inr) (att i (ω ∘ Sum.inr)) ∧
    E.hash ((ω ∘ Sum.inl) (att i (ω ∘ Sum.inr)).key) (att i (ω ∘ Sum.inr)).msg
      + S.pads E (ω ∘ Sum.inl) (ω ∘ Sum.inr) (att i (ω ∘ Sum.inr)).pad
      = (att i (ω ∘ Sum.inr)).tag

open Classical in
theorem card_forgedAt_mul_le (E : Encoding F B) (hz : E.lenF 0 = 0) {S : Sender F B K J}
    (hS : S.Causal) {q : ℕ} (att : Fin q → (Fin J → F) → Check F B K J)
    (hatt : ∀ i t t', S.view t = S.view t' → att i t = att i t') {n : ℕ}
    (hmsg : ∀ j t m, S.msg j t = some m → m.length < E.bound ∧ m.length ≤ 16 * n)
    (hcheck : ∀ i t, (att i t).msg ≠ [] ∧ (att i t).msg.length < E.bound ∧
      (att i t).msg.length ≤ 16 * n) (i : Fin q) :
    (univ.filter fun ω => forgedAt E S att i ω).card * Fintype.card F
      ≤ (n + 1) * Fintype.card (Fin K ⊕ Fin J → F) := by
  classical
  -- The coordinate to move: the key half of the check if its pad was used, the pad if not.
  let coord : (Fin K ⊕ Fin J → F) → Fin K ⊕ Fin J := fun ω =>
    match S.msg (att i (ω ∘ Sum.inr)).pad (ω ∘ Sum.inr) with
    | some _ => Sum.inl (att i (ω ∘ Sum.inr)).key
    | none => Sum.inr (att i (ω ∘ Sum.inr)).pad
  have hinr_inl : ∀ (ω : Fin K ⊕ Fin J → F) a v,
      update ω (Sum.inl a) v ∘ Sum.inr = ω ∘ Sum.inr := fun ω a v =>
    update_comp_eq_of_forall_ne _ _ (fun _ => Sum.inr_ne_inl)
  have hinl_inl : ∀ (ω : Fin K ⊕ Fin J → F) a v,
      update ω (Sum.inl a) v ∘ Sum.inl = update (ω ∘ Sum.inl) a v := fun ω a v =>
    update_comp_eq_of_injective _ Sum.inl_injective _ _
  have hinl_inr : ∀ (ω : Fin K ⊕ Fin J → F) j v,
      update ω (Sum.inr j) v ∘ Sum.inl = ω ∘ Sum.inl := fun ω j v =>
    update_comp_eq_of_forall_ne _ _ (fun _ => Sum.inl_ne_inr)
  have hinr_inr : ∀ (ω : Fin K ⊕ Fin J → F) j v,
      update ω (Sum.inr j) v ∘ Sum.inr = update (ω ∘ Sum.inr) j v := fun ω j v =>
    update_comp_eq_of_injective _ Sum.inr_injective _ _
  -- Moving a pad the sender did not use changes neither the check nor whether the pad is used.
  have hunused : ∀ (t : Fin J → F) (j : Fin J) (v : F), S.msg j t = none →
      att i (update t j v) = att i t ∧ S.msg j (update t j v) = none := by
    intro t j v hj
    refine ⟨hatt i _ _ (hS.view_update hj v), ?_⟩
    rw [(hS.prefix j (fun l hl => update_of_ne (ne_of_lt hl) _ _)).1, hj]
  apply card_mul_le_of_coord coord
  · intro ω v
    cases hm : S.msg (att i (ω ∘ Sum.inr)).pad (ω ∘ Sum.inr) with
    | some m =>
      simp only [coord, hm, hinr_inl]
    | none =>
      simp only [coord, hm]
      obtain ⟨hc, hn⟩ := hunused (ω ∘ Sum.inr) _ v hm
      rw [hinr_inr, hc, hn]
  · intro ω
    set t := ω ∘ Sum.inr with ht
    set c := att i t with hc
    obtain ⟨hne, hb', hn'⟩ := hcheck i t
    cases hm : S.msg c.pad t with
    | none =>
      -- Unused pad: exactly one value of it accepts.
      have hcoord : coord ω = Sum.inr c.pad := by simp only [coord, ← ht, ← hc, hm]
      rw [hcoord]
      have hc' := hunused t c.pad
      calc (univ.filter fun v => update ω (Sum.inr c.pad) v ∈
              univ.filter fun ω => forgedAt E S att i ω).card
          ≤ (univ.filter fun v : F => v = c.tag - E.hash ((ω ∘ Sum.inl) c.key) c.msg).card := by
            apply card_le_card
            intro v hv
            simp only [mem_filter, mem_univ, true_and] at hv ⊢
            simp only [forgedAt] at hv
            rw [hinr_inr, hinl_inr, ← ht, (hc' v hm).1, ← hc] at hv
            have hp : S.pads E (ω ∘ Sum.inl) (update t c.pad v) c.pad = v := by
              simp [pads, (hc' v hm).2]
            rw [hp] at hv
            exact eq_sub_of_add_eq' hv.2
        _ ≤ 1 := by
            apply card_le_one.mpr
            intro a ha b hb
            simp only [mem_filter, mem_univ, true_and] at ha hb
            rw [ha, hb]
        _ ≤ n + 1 := by omega
    | some m =>
      -- Used pad: move the key half of the check.
      have hcoord : coord ω = Sum.inl c.key := by simp only [coord, ← ht, ← hc, hm]
      rw [hcoord]
      obtain ⟨hbm, hnm⟩ := hmsg c.pad t m hm
      set b := S.key c.pad t with hbdef
      by_cases hab : c.key = b
      · -- The same key half: almost-XOR-universality.
        by_cases hmm : c.msg = m
        · -- The same message: only the sender's own tag would be accepted, and that is genuine.
          calc (univ.filter fun v => update ω (Sum.inl c.key) v ∈
                  univ.filter fun ω => forgedAt E S att i ω).card
              = (∅ : Finset F).card := by
                congr 1
                apply eq_empty_of_forall_notMem
                intro v hv
                simp only [mem_filter, mem_univ, true_and] at hv
                simp only [forgedAt] at hv
                rw [hinr_inl, ← ht, ← hc, hinl_inl] at hv
                simp only [pads, hm, ← hbdef, ← hab, update_self] at hv
                apply hv.1
                refine ⟨by rw [hm, hmm], hab.symm, ?_⟩
                rw [← hv.2, hmm]; ring
            _ ≤ n + 1 := by simp
        · calc (univ.filter fun v => update ω (Sum.inl c.key) v ∈
                  univ.filter fun ω => forgedAt E S att i ω).card
              ≤ (univ.filter fun v => E.hash v c.msg - E.hash v m = c.tag - t c.pad).card := by
                apply card_le_card
                intro v hv
                simp only [mem_filter, mem_univ, true_and] at hv ⊢
                simp only [forgedAt] at hv
                rw [hinr_inl, ← ht, ← hc, hinl_inl] at hv
                simp only [pads, hm, ← hbdef, ← hab, update_self] at hv
                rw [← hv.2]; ring
            _ ≤ n + 1 := E.card_hash_sub_eq_le _ hmm hb' hbm hn' hnm
      · -- Another key half: the hash of a non-empty message is a non-constant polynomial.
        calc (univ.filter fun v => update ω (Sum.inl c.key) v ∈
                univ.filter fun ω => forgedAt E S att i ω).card
            ≤ (univ.filter fun v =>
                E.hash v c.msg = c.tag - t c.pad + E.hash ((ω ∘ Sum.inl) b) m).card := by
              apply card_le_card
              intro v hv
              simp only [mem_filter, mem_univ, true_and] at hv ⊢
              simp only [forgedAt] at hv
              rw [hinr_inl, ← ht, ← hc, hinl_inl] at hv
              simp only [pads, hm, ← hbdef, update_self, update_of_ne (Ne.symm hab)] at hv
              rw [← hv.2]; ring
          _ ≤ n + 1 := E.card_hash_eq_le hz _ hne hb' hn'

open Classical in
/-- The (keys, pads) for which some check accepts a pair the sender did not make with that pad and
key: the event `F` of `security-statement.md`, section 4, P4 step 2. -/
noncomputable def forged (E : Encoding F B) {S : Sender F B K J} (hS : S.Causal) {q : ℕ}
    (att : Fin q → (Fin J → F) → Check F B K J) : Finset ((Fin K → F) × (Fin J → F)) :=
  univ.filter fun kP => ∃ i, ¬ S.genuine ((S.tagsEquiv hS E kP.1).symm kP.2)
      (att i ((S.tagsEquiv hS E kP.1).symm kP.2)) ∧
    accepts E kP.1 kP.2 (att i ((S.tagsEquiv hS E kP.1).symm kP.2))

/-- **The bound over all checks.** The number of (keys, pads) for which some check accepts a pair the
sender did not make, times `|F|`, is at most `q (n + 1)` times the number of all (keys, pads). -/
theorem card_forged_mul_le (E : Encoding F B) (hz : E.lenF 0 = 0) {S : Sender F B K J}
    (hS : S.Causal) {q : ℕ} (att : Fin q → (Fin J → F) → Check F B K J)
    (hatt : ∀ i t t', S.view t = S.view t' → att i t = att i t') {n : ℕ}
    (hmsg : ∀ j t m, S.msg j t = some m → m.length < E.bound ∧ m.length ≤ 16 * n)
    (hcheck : ∀ i t, (att i t).msg ≠ [] ∧ (att i t).msg.length < E.bound ∧
      (att i t).msg.length ≤ 16 * n) :
    (forged E hS att).card * Fintype.card F
      ≤ q * (n + 1) * Fintype.card ((Fin K → F) × (Fin J → F)) := by
  classical
  -- Keys and pad positions together, against keys and pads.
  let Ψ : (Fin K ⊕ Fin J → F) ≃ (Fin K → F) × (Fin J → F) :=
    (Equiv.sumArrowEquivProdArrow _ _ _).trans
      (Equiv.prodShear (Equiv.refl _) fun k => S.tagsEquiv hS E k)
  have hΨ : ∀ ω, Ψ ω = (ω ∘ Sum.inl, S.tagsEquiv hS E (ω ∘ Sum.inl) (ω ∘ Sum.inr)) := fun _ => rfl
  have hcard : Fintype.card (Fin K ⊕ Fin J → F) = Fintype.card ((Fin K → F) × (Fin J → F)) :=
    Fintype.card_congr Ψ
  set A := forged E hS att with hA
  have hAcard : A.card = (univ.filter fun ω => ∃ i, forgedAt E S att i ω).card := by
    symm
    refine card_nbij' Ψ Ψ.symm ?_ ?_ ?_ ?_
    · intro ω hω
      simp only [coe_filter, mem_univ, true_and, Set.mem_ofPred_eq] at hω
      simp only [hA, forged, coe_filter, mem_univ, true_and, Set.mem_ofPred_eq, hΨ,
        Equiv.symm_apply_apply]
      obtain ⟨i, hi⟩ := hω
      exact ⟨i, hi.1, hi.2⟩
    · intro kP hkP
      simp only [hA, forged, coe_filter, mem_univ, true_and, Set.mem_ofPred_eq] at hkP
      simp only [coe_filter, mem_univ, true_and, Set.mem_ofPred_eq]
      obtain ⟨i, hi⟩ := hkP
      refine ⟨i, ?_⟩
      have h1 : Ψ.symm kP ∘ Sum.inl = kP.1 := by
        have := congrArg Prod.fst (Ψ.apply_symm_apply kP)
        rw [hΨ] at this; exact this
      have h2 : Ψ.symm kP ∘ Sum.inr = (S.tagsEquiv hS E kP.1).symm kP.2 := by
        have := congrArg Prod.snd (Ψ.apply_symm_apply kP)
        rw [hΨ, h1] at this
        rw [← this, Equiv.symm_apply_apply]
      have hP : S.pads E kP.1 ((S.tagsEquiv hS E kP.1).symm kP.2) = kP.2 :=
        (S.tagsEquiv hS E kP.1).apply_symm_apply kP.2
      simp only [forgedAt, h1, h2, hP]
      exact hi
    · intro ω _; simp
    · intro kP _; simp
  have hunion : (univ.filter fun ω => ∃ i, forgedAt E S att i ω) =
      univ.biUnion fun i => univ.filter fun ω => forgedAt E S att i ω := by
    ext ω; simp
  calc A.card * Fintype.card F
      ≤ (∑ i : Fin q, (univ.filter fun ω => forgedAt E S att i ω).card) * Fintype.card F := by
        rw [hAcard, hunion]
        exact Nat.mul_le_mul_right _ card_biUnion_le
    _ = ∑ i : Fin q, (univ.filter fun ω => forgedAt E S att i ω).card * Fintype.card F :=
        sum_mul _ _ _
    _ ≤ ∑ _i : Fin q, (n + 1) * Fintype.card (Fin K ⊕ Fin J → F) :=
        sum_le_sum fun i _ =>
          card_forgedAt_mul_le E hz hS att hatt hmsg hcheck i
    _ = q * (n + 1) * Fintype.card ((Fin K → F) × (Fin J → F)) := by
        rw [sum_const, card_univ, Fintype.card_fin, smul_eq_mul, hcard, mul_assoc]

/-- **The bound as a probability.** With keys and pads uniform, some check accepts a pair the sender
did not make with that pad and key with probability at most `q (n + 1) / |F|`. -/
theorem prob_forged_le (E : Encoding F B) (hz : E.lenF 0 = 0) {S : Sender F B K J}
    (hS : S.Causal) {q : ℕ} (att : Fin q → (Fin J → F) → Check F B K J)
    (hatt : ∀ i t t', S.view t = S.view t' → att i t = att i t') {n : ℕ}
    (hmsg : ∀ j t m, S.msg j t = some m → m.length < E.bound ∧ m.length ≤ 16 * n)
    (hcheck : ∀ i t, (att i t).msg ≠ [] ∧ (att i t).msg.length < E.bound ∧
      (att i t).msg.length ≤ 16 * n) :
    ((forged E hS att).card : ℚ) / Fintype.card ((Fin K → F) × (Fin J → F))
      ≤ q * (n + 1) / Fintype.card F := by
  have h := card_forged_mul_le E hz hS att hatt hmsg hcheck
  have hF : (0 : ℚ) < Fintype.card F := by exact_mod_cast Fintype.card_pos
  have hΩ : (0 : ℚ) < Fintype.card ((Fin K → F) × (Fin J → F)) := by
    exact_mod_cast Fintype.card_pos
  rw [div_le_div_iff₀ hΩ hF]
  exact_mod_cast h

end Cybermesh
