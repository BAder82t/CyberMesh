# Batch 8: key recycling in Wegman-Carter authentication

Added for `security-statement.md` (known issue #3). Unlike batches 1 to 7, this record was read by the
author of the statement, not by an independent checker working from `PROTOCOL.md`. The levels follow
the same definitions. Quotes are from the arXiv v3 PDF, text extracted with `pdftotext` one column at a
time.

### portmann2014recycling
- **Citation (as verified):** Christopher Portmann. "Key Recycling in Authentication". IEEE Transactions on Information Theory 60(7), pp. 4383-4396, July 2014. DOI 10.1109/TIT.2014.2317312. arXiv:1202.1229 v3 (29 Sep 2014). IACR ePrint 2012/058.
- **Level:** V2
- **Sources fetched:**
  - https://api.crossref.org/works/10.1109/TIT.2014.2317312 -> title "Key Recycling in Authentication", author Christopher Portmann, IEEE Transactions on Information Theory, vol. 60, issue 7, pp. 4383-4396, published 2014-07
  - https://arxiv.org/pdf/1202.1229 (v3, 20 pages) -> read: abstract, sections 1.2, 1.3, 2.3 and 3.3 to 6 with the proofs of Theorems 5, 6 and 8, and appendix A with the proof of Lemma 9; sections 1.1, 2.1, 2.2, 3.1 and 3.2 (framework background) not read
  - https://arxiv.org/html/1202.1229v3 -> read by a first pass before the PDF, which it agrees with
- **Hint vs found:** none.
- **Claim checks:**
  - Q: What does the paper prove for one hash key reused over n messages with a fresh pad per tag, and an almost-XOR-universal family? -> A: Theorem 6 (section 5.2): "The protocol for authenticating n messages with the same hash function, π^{auth+n}, is nε-secure"; section 5.1 uses "a ε-AXU2 family of hash functions". Corollary 7: "Wegman and Carter's scheme for authenticating n messages is nε-secure in a completely asynchronous network." | read: theorem statements and proofs
  - Q: Which condition on the hash family? -> A: Definition 2, ε-almost XOR universal2: "Pr[hk(x1) ⊕ hk(x2) = t] ≤ ε" for all x1 ≠ x2 and all t. Section 2.3: g(x) = hk1(x) ⊕ k2 is then ε-ASU2. The abstract states the result for ε-ASU2 families. | read: full text
  - Q: Does the adversary learn whether a corrupted message was accepted? -> A: Yes. Abstract: "if the adversary learns whether a corrupted message was accepted or rejected, information about the hash function is leaked". Theorem 8: for a 1/|T|-AXU2 family there is an attack that corrupts one of the first n messages "with probability at least n/|T|". | read: full text
  - Q: How many checks does a pad meet in the model? -> A: One. Section 5.1: "the ith message-tag pair input at the E-interface is labeled x′i kt′i and its authenticity is verified with the keys k1 and k2i"; in the proof of Theorem 6, each box R receives one x′kt′. The paper does not treat several checks against one pad. | read: full text
  - Q: What happens to the hash key at the end? -> A: Section 5, before 5.1: if the key is "deleted after n rounds of authentication instead of being recycled, then no synchronization is needed at all"; Corollary 7 is this case. | read: full text
  - Q: Which framework? -> A: Abstract Cryptography: "We use AC in this work, because of the extra clarity it provides." Definition 4 (composable security), Eqs. (7) and (8) (triangle inequality; distance non-increasing under composition). | read: full text
- **Notes:** The paper names the Bierbrauer et al. ASU2 construction as one in use in QKD; it does not discuss polynomial evaluation over GF(2^n). Whether the repository's hash is ε-AXU2 is argued in `authentication.md`, not in this source.

### portmannrenner2014 (additional claim check; the record itself is in batch 5a)
- **Sources fetched:** https://arxiv.org/pdf/1409.3525 (v1, 58 pages) -> section 2.2 read in full.
- **Claim check:**
  - Q: What does the one-time pad construct, and with what error? -> A: Section 2.2: the ciphertext "is then sent on an authentic channel", and the resource constructed is "a secure channel: a resource which transmits a message x from the sender to the receiver, and leaks only information about the message size |x|"; the real and ideal systems are "completely indistinguishable" ("perfect security"). The authentic channel in this example always delivers. | read: full text of section 2.2
