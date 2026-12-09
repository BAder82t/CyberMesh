# Trust Fabric: Lean proofs of the authentication bound

Status: **machine-checked, unreviewed. Experimental, unaudited.** Step 2 of
`design-handshake-proof.md`. The proofs are in `formal/lean/` (Lean 4.36.0, Mathlib `v4.36.0`).
`formal/lean/check.sh` does five things:
* it builds them;
* it replays every declaration in the kernel with `leanchecker`;
* it compares the statements, the definitions they use and their axioms with the pinned output in
  `pins.expected`;
* it confirms that every theorem depends only on Lean's standard axioms (`propext`,
  `Classical.choice`, `Quot.sound`);
* it refuses `sorry`, `native_decide`, kernel-bypassing commands and new axioms in the sources.

CI runs it (`.github/workflows/lean.yml`). Machine-checked means the theorems follow from the
definitions. It does not mean the definitions describe the Rust code or the protocol correctly:
section 4 lists where they might not. Nobody outside the project has reviewed them. Known issue #3
stays open.

## 1. What is proved

| Theorem (namespace `Cybermesh`) | Statement | Plan item |
|---|---|---|
| `eval_hashPoly` | `horner`, transcribed from `hash_with` in `crates/cybermesh-trust/src/mac.rs`, is the polynomial `b_1 r^(k+1) + ... + b_k r^2 + L r` in the key | T1 |
| `card_hash_sub_eq_le` | over any finite field: two block lists of at most `n` blocks with different length blocks, or of equal length that differ, give `h_r(m) - h_r(m') = c` for at most `n + 1` keys, for every `c` | T1 |
| `Encoding.card_hash_sub_eq_le` | the same for two different byte strings of at most `16 n` bytes, cut into 16-byte blocks with the last one zero-padded as the code does | T1 |
| `Encoding.card_hash_eq_le` | a non-empty byte string hashes to a given value for at most `n + 1` keys | T3 |
| `Sender.tagsEquiv` | for any keys, the map from pad positions (the tag where a pad was used, the pad itself where it was not) to pads is a bijection, so tags made with fresh pads are uniform whatever the keys | T4 |
| `card_forged_mul_le`, `prob_forged_le` | the bound over the checks of one direction: section 2 | T2, T3 |
| `prob_forged_le_GF128` | the same bound with a field of `2^128` elements, bytes read big-endian and then mapped into the field by an arbitrary bijection (not the code's polynomial basis): `q (n + 1) / 2^128` | |
| `noLen_collides`, `card_hash_nil` | without the length block, `[b]` and `[b, 0]` hash alike under every key, and the empty message hashes to 0 under every key | mutations |

## 2. The main theorem

`prob_forged_le` is P4 step 2 of `security-statement.md` for **one direction of a lane**, written
as a statement about counting:

* **Material.** Key halves `k : Fin K → F` and pad halves `P : Fin J → F` of that direction, all
  uniform and independent (A2). Keys and pads are separate positions, which the slot layout
  provides; the model assumes it.
* **Sender.** For each pad `j` it tags one message under one key half, or leaves the pad unused.
  Which pads it uses, with which keys and for which messages, may depend on everything the adversary
  saw of earlier pads (`Sender.Causal`). That is how sessions, an abandoned handshake whose slot
  carries the next hello, and catch-up enter the model. One index carries at most one message, so
  the model assumes A3.
* **Adversary.** It sees the tag of every pad the sender used and nothing of the others
  (`Sender.view`). It makes `q` checks. Each is against any pad, under any key half, with any
  message and tag. All are chosen as functions of that view (`hatt`). This describes its behaviour
  along the path where every one of its forgeries is refused: every refusal looks the same, so along
  that path its choices depend only on what it saw.
* **Event.** Some check accepts a pair that is not the sender's own pair on that pad under that key
  (`forged`).
* **Conclusion.** The probability of that event is at most `q (n + 1) / |F|`. Here `n` bounds the
  block count of every message involved, every checked message is non-empty, and every length is
  below the encoding's bound.

This covers several checks that meet one unspent pad, the case Portmann's theorem leaves out. It
also covers checks under a key half the sender did not use with that pad, and checks against a pad
the sender never used. The proof moves one coordinate per check, the key half or the unused pad, and
bounds that coordinate with T1 or with the single-message bound (`card_mul_le_of_coord`).

## 3. Hypotheses about the code, kept explicit

`Encoding` holds them:
* a 16-byte piece is read into the field injectively (`u128::from_be_bytes` and the polynomial
  basis);
* lengths below `bound` (2^128) are read injectively, and length 0 is read as 0.

`Instance.lean` meets them with `GaloisField 2 128` and big-endian bytes, so the theorems are not
vacuous.

## 4. What the proofs do not show

* **That the Rust code computes `horner`.** The Lean definition was transcribed by hand from
  `hash_with`; a review during development compared the two and found them equal, but nothing
  mechanical links them. The optional step 5 of the plan (Aeneas) was tried and does not
  translate the `mac` module unchanged (`design-handshake-proof.md`, step 5), so this gap
  remains.
* **The code's field.** The field is abstract, and in `Instance.lean` the bijection into
  `GaloisField 2 128` is arbitrary. The field `GF(2^128)` with `x^128 + x^7 + x^2 + x + 1`, and the
  code's multiplication in it, are assumption A4.
* **Both directions together.** The model is one direction. Treating the other direction's tags as
  part of the adversary's coins is an argument: they are uniform by the same bijection taken in the
  order the two directions send, even though each direction's messages can depend on the other's
  tags. The same goes for adding the two directions' bounds. The honest parties' own randomness, the
  sync nonce, is also treated as coins.
* **Pairs the sender makes later.** `genuine` has no notion of time. A check of exactly the pair the
  sender will make later on that pad and key counts as genuine and is left out of `forged`. In the
  real system such a check comes before that tag exists, so it is accepted only by guessing a value
  not yet sent, with probability at most `1/|F|` each. With that event, the bound obtained through
  the theorem is `q (n + 2) / |F|`. The sketch's own case analysis gives `n + 1` per check
  (`security-statement.md`, P3).
* **The steps around the main theorem.** Three steps remain arguments in prose:
  * that the probability a real adversary ever gets a forgery accepted equals the probability of the
    event along its all-refused path (P4 step 2, "identical until the bad event");
  * the zero-word step (P4 step 1);
  * the simulation step and confidentiality (P4 step 3, P6).

  Agreement on the handshake (P7) is not modelled at all.
* **Randomness and adaptivity.** The adversary is deterministic in the model. A randomised one is an
  average over its coins, which is not formalised. Its checks may depend on the whole view,
  including later tags, which only gives it more power, apart from the previous point. Encryption
  pads are not in the model: they are independent of the authentication material.
* **One `n` for all checks.** The model's `n` covers every message. The per-check sum of
  `security-statement.md` follows by the same argument, which is not formalised.
* **That the model matches the protocol.** A review during development found the model's choice of
  keys and pads to match `session.rs` and `resync.rs`: hellos and sync responses are checked against
  the slot they name, and finished messages and records against the slot at the receiver's cursor.
  That correspondence is still an argument, not a theorem. The Tamarin model of step 3
  (`proofs-tamarin.md`) checks the protocol side symbolically, with perfect tags.

## 5. Running it

```sh
cd formal/lean
lake exe cache get   # Mathlib's prebuilt files, several gigabytes
./check.sh
```

After an intended change to a pinned statement or definition, regenerate the pins with
`lake env lean Pins.lean > pins.expected` and review the difference.

## 6. Review during development

One review, made before merging and not independent of the project, compared the Lean definitions
with `mac.rs`, `session.rs` and `resync.rs` and found them to match. It also built a non-trivial
instance of the main theorem: two pads, two checks, and a sender whose use of the second pad depends
on the first tag. Its findings are fixed:

| Finding | Fix |
|---|---|
| The axiom check read Lean's output line by line, so a long axiom list that wraps could hide `sorryAx` | The statements, definitions and axioms are compared with `pins.expected` in full, and the axiom lists are joined before they are checked |
| Nothing replayed the proofs in the kernel, so a command that skips kernel checking would go unnoticed; weakening a theorem's statement would pass | `leanchecker` replays every module; the sources are searched for such commands and for new axioms; the statements are pinned |
| The documents called the bound one for a whole lane; the model is one direction | Section 4 lists the step between directions; the other documents say "one direction" |
| A check of a pair the sender makes only later counted as genuine | Section 4 bounds it in prose and gives `q (n + 2) / \|F\|` through the theorem |
| Wording that said more than the theorems: T2 "proved", P3 "machine-checked", the slot layout "part of the theorem", the instance's field | Narrowed |
