# CyberMesh

*Developed by [VaultBytes Innovations Ltd](https://vaultbytes.com).*

**An open network where organisations verify each other's security analysis, and no single provider decides what gets blocked.**

CyberMesh is an open network where organisations check each other's security analysis. Each organisation provides a small amount of spare computing capacity. The network analyses public signals of security and another organisation would recompute each result before it is published. The output is signed protection that a browser can verify offline and is not controlled by one provider.

> **Status: research MVP (v0.4.0).** Version 0.4.0 is a research MVP and is not ready for production. The design works end to end in terms of verification and distribution in tests, including against workers that submit forged results. The detection is weak and the [evaluation](docs/evaluation.md) gives the numbers. So far, every node has been run by one party.

## Try it

The engine can be tried on one machine with no network and no keys. It only reads the domain name and the pinned evidence in the repository and never contacts the domain.

```bash
git clone https://github.com/BAder82t/CyberMesh && cd CyberMesh
cargo run --release -p cybermesh-cli -- analyze --evidence datasets/demo/evidence paypa1-secure-login.com
```

```json
{
  "domain": "paypa1-secure-login.com",
  "risk_score_bp": 7700,
  "confidence_bp": 6233,
  "verdict": "malicious",
  "findings": [
    { "code": "brand-lookalike", "points": 4500, "detail": "near-miss spelling of brand: paypa1~paypal" },
    { "code": "suspicious-keywords", "points": 1400, "detail": "credential-phishing terms: login, secure" },
    { "code": "high-entropy", "points": 1800, "detail": "label entropy 3.82 bits/char" }
  ]
}
```

Each finding will have its points and reason. A result can be checked manually. Another organisation that runs the same engine on the same evidence gets the same bytes. The network's verification depends on this.

Requirements: Rust 1.98.1 (pinned via `rust-toolchain.toml`), Python 3 (helper scripts), and optionally Docker and Node 22 (browser extension). Prebuilt binaries for Linux (x86-64, arm64) and macOS (arm64) are on the [releases page](https://github.com/BAder82t/CyberMesh/releases), with checksums and signed build provenance ([docs/build-integrity.md](docs/build-integrity.md)).

### Certificate alerts for one domain

The brand-watch command follows public CT logs and prints all new certificates for the given domains. It also prints certificates for lookalikes of these domains. It verifies every log checkpoint and tile. It does not need any keys or network membership.

```bash
cargo run --release -p cybermesh-cli -- brand-watch --domain example.com
```

`cybermesh brand-digest --domain example.com` then groups the alerts and lists the likeliest phishing first.

What it reports, what it costs (about 45 GB of downloads a day for the default logs) and what it misses: [docs/brand-watch.md](docs/brand-watch.md).

### The whole network on one machine

The full demonstration runs five organisations as separate processes on 127.0.0.1. One of the six workers is compromised and signs forged verdicts. The verifier recomputes the task and records the fault with proof, then quarantines the worker.

```bash
# 5 organisations, 6 workers (one simulated compromised), coordinator, independent verifier,
# release co-signing, offline verification, transparency log and local-chain anchoring.
scripts/demo-local.sh --keep-serving

# The same demonstration with Docker Compose (hardened, cgroup-limited containers)
deploy/docker/demo.sh up
deploy/docker/demo.sh down

# Every test (unit, property, real-libp2p integration and adversarial)
cargo test --workspace --all-features
```

Then load the browser extension (see [apps/browser-extension/README.md](apps/browser-extension/README.md)) and open
`http://examplebank-secure-login.phish.localhost:8088/` to see the warning. This is a locally served, clearly labelled
test page for a fictional bank. A step-by-step walkthrough is in
[docs/demo.md](docs/demo.md).

## What was measured

Both applications were evaluated using held-out data. The method for the CT evaluation was fixed before seeing the results. The table provides the results as they were measured.

| Question | Result | Source |
|---|---|---|
| Can a worker get a forged result published? | No. Single and colluding (3-operator) forgeries never reach `block`. They are caught by recomputation and the worker is quarantined | [evaluation.md](docs/evaluation.md), `tests/adversarial` |
| What does a worker cost its host? | 0.03–0.28 % of one CPU core and 9–14 MiB of memory | [evaluation.md](docs/evaluation.md) |
| Lexical engine: phishing domains no feed had listed yet | 4.7 % get an advisory warning, at a 0.026 % false-positive rate | [evaluation.md](docs/evaluation.md) |
| CT monitoring: all confirmed phishing hosts | 2.1 % flagged at warn level before confirmation (80 of 3,809) | [ct-evaluation.md](docs/ct-evaluation.md) |
| CT monitoring: confirmed hosts of protected brands whose own host name was in a certificate | 80 of 83 (96.4 %) flagged at signal level | [ct-evaluation.md](docs/ct-evaluation.md) |
| How early is a CT flag? | Median 22.9 h before a feed confirms the host (warn level). The scan runs a median of 10 s after the log entry | [ct-evaluation.md](docs/ct-evaluation.md) |
| Against phishunt, a free phishing feed, on hosts that OpenPhish confirmed (about 3,100) | Known before OpenPhish listed them: 40 by CyberMesh (warn level), about 10 by phishunt. Both are few. An earlier version of this table said 256 against 80 for phishunt; that count was biased | [ct-evaluation.md](docs/ct-evaluation.md) §8.1 |
| Does distributing the work make it faster? | No, not for lexical analysis. One server does the same. Following every public tiled CT log (about 243 million entries a day) takes roughly 20–30 workers at a 1 % CPU budget, or one dedicated server | [evaluation.md](docs/evaluation.md), [ct-monitoring.md](docs/ct-monitoring.md) |

The numbers show that CyberMesh is not enough of a phishing detector on its own. The part that is working is the verification. CT monitoring has found 80 out of 83 confirmed hosts of protected brands whose own host name was in a certificate. Most of what it is flagging at that level is not confirmed to be phishing. The report is for a security team to investigate and not for blocking.

## How the network works

1. **Contribute.** Each organisation runs an opt-in worker, capped at about 1 % of one CPU core. It only accepts signed, allow-listed analysis tasks, never runs code from the network, and never touches internal data.
2. **Analyse.** Workers run a deterministic, explainable engine over public signals and sign their findings.
3. **Verify.** Findings from independent organisations are checked by recomputation, not by voting. Verification itself can run at several organisations, and the network sets how many must agree before anything is published. A participant that submits a wrong signed answer is caught with proof and quarantined. Colluding organisations cannot force a site to be blocked.
4. **Protect.** Verified findings are published as signed intelligence that several organisations co-sign. Users' browsers verify it offline and warn before a dangerous site opens. No browsing data leaves the device, and protection continues during outages.
5. **Audit.** Every published release is recorded in a Merkle transparency log. The log can optionally be anchored to a public timestamping chain, but anchoring is never needed for protection.

**First application: phishing and malicious-domain protection.** The analysis tasks assess domain names, and the signed release is the delivery format that browsers consume.

**Second application: Certificate Transparency monitoring.** Workers that opt in split public CT logs into shards and scan every newly logged certificate for brand lookalikes. The network verifies their work against the logs' own Merkle hashes, authenticated by each log's signed checkpoint, and the output is an investigation report for security teams. The organisations' verifiers also witness the logs: they cosign and compare their views, so a log that shows different organisations different trees is caught and proven. See [docs/ct-monitoring.md](docs/ct-monitoring.md).

```mermaid
flowchart LR
  GOV["Governance: k-of-n organisations<br/>signed trust manifest: members, roles, revocations"]
  CT[("Public CT logs<br/>static and RFC 6962")]
  subgraph OrgA[Organisation A]
    C["Coordinator<br/>task issuer + verifier"]
    WA[Worker]
    RA[Release signer A]
  end
  subgraph OrgB[Organisation B]
    WB[Workers]
    VB[Independent verifier B]
    RB[Release signer B]
  end
  subgraph OrgC[Organisation C]
    WC[Worker]
  end
  GOV -. "signed manifest, pinned by every node" .-> OrgA & OrgB & OrgC
  C -- "signed tasks (gossipsub)" --> WA & WB & WC
  WA & WB & WC -- "signed results" --> C & VB
  CT -- "tiles, proven against signed checkpoints" --> WA & WB & WC
  CT -- "checkpoints; sampled tiles re-scanned" --> C & VB
  C <-. "cosigned checkpoints: split-view proofs" .-> VB
  VB -. "fault proofs" .-> C
  C -- "signed verification records" --> RA & RB
  VB -- "own signed records" --> RA & RB
  RA & RB -- "co-signed release" --> HOST[(Static hosting)]
  HOST -- "release.json" --> EXT["Browser extension and CLI<br/>offline verification"]
  RA -. digest .-> LOG[(Merkle log)] -. checkpoint .-> ANCHOR[(Optional timestamp anchor)]
```

Governance signs who may take part and in which role. Each organisation runs its own workers, verifier and release signer, so no single organisation decides what is published. Workers analyse domains and certificate-log tiles, and verifiers recompute rather than trust them. Verifiers that witness a CT log also compare views, so a log that shows organisations different trees is caught and proven. Faults proven by one verifier are re-checked by the coordinator before it acts. Consumers verify releases offline.

Details: [docs/architecture.md](docs/architecture.md) · protocol: [docs/protocol.md](docs/protocol.md) · threat model: [docs/threat-model.md](docs/threat-model.md) · privacy: [docs/privacy.md](docs/privacy.md) · anchoring: [docs/blockchain.md](docs/blockchain.md) · verifying binaries: [docs/build-integrity.md](docs/build-integrity.md)

## What it protects against (and what it does not)

| Covered | Not covered |
|---|---|
| Visits to hosts listed in a verified release (feed-corroborated phishing/malware hosts, lexically suspicious lookalikes as advisory warnings) | Phishing pages on hosts not in the release; pages behind URL paths on legitimate hosts; attachments, SMS, voice |
| Forged, replayed or tampered tasks, results and releases | A majority of release-signing organisations colluding |
| Colluding or compromised workers trying to get benign domains blocked | Poisoned reference feeds that the verifier itself trusts (mitigated, not eliminated) |
| Network outages (cached, still-valid releases keep working offline) | Users who dismiss advisory warnings |

## Maturity at a glance

| Capability | Status |
|---|---|
| Signed tasks, recomputation-based verification, co-signed releases, offline verification | Implemented and tested, including against adversarial workers. Internal reviews only; **no external audit** |
| Certificate Transparency monitoring | Implemented and evaluated on held-out data: 2.1 % of confirmed phishing flagged at warn level, see [docs/ct-evaluation.md](docs/ct-evaluation.md) |
| Lexical phishing detection | Implemented; early detection is **marginal** (4.7 % of unlisted phishing domains in the held-out set, [docs/evaluation.md](docs/evaluation.md)) |
| Nodes run by independent organisations | **Not yet.** So far every node has been run by one party; the [pilot](docs/pilot.md) is the next step |
| Distributed application hosting, failover, replicated state | **Not implemented.** A separate feasibility spike is planned (see below) |
| Information-theoretic "Trust Fabric" crates | **Experimental and unaudited**, not used by anything above; see below |

## Run a node

The step that matters next is independent organisations running real nodes for a few weeks. See the [pilot invitation](docs/pilot.md), the [operator guide](docs/operator-guide.md) and, for a security team, [what running a node exposes an organisation to](docs/node-risk.md).

## Where this is going

The long-term vision is an open-source continuity layer where devices share computing capacities and compatible applications would keep running if central infrastructure fails. The task system, the verification and distribution do not depend on the type of analysis. More task types are on the [roadmap](docs/roadmap.md). A separate two-week spike would be made to test if a small application would keep working if its central server is lost. This is not implemented and no release depends on it.

## Experimental: the Trust Fabric

Alongside the network above, the workspace holds a **research layer** that explores building blocks whose
security does not rest on computational assumptions: secret sharing, a pool of one-time secret material,
one-time-pad transport with Wegman-Carter authentication, trust-aware routing across independent
administrative domains, and secret-shared computation. It is a different question from the one the
network answers (who may be trusted to compute and publish), and **nothing in the node, the command-line
tool, the browser extension or any release depends on it**. The crates are workspace members and are built
and tested with `cargo test --workspace`; none has been released, tagged or published separately.

| Crate | What it is | Main limit |
|---|---|---|
| `cybermesh-sharing` | Shamir sharing over GF(2^8), Reed-Solomon robust decoding, proactive refresh | Past its error bound the decoder can return a wrong secret silently; a dishonest dealer is not detected |
| `cybermesh-entropy` | Pool of pre-shared secret material, spent once and erased; a file-backed restore witness on another file system, required outside tests | A restored backup resurrects spent material unless the witness is outside what was restored; a rollback of the whole disk or virtual machine takes the witness too; provenance is the operator's claim |
| `cybermesh-trust` | One-time MACs, authenticated shares, trust policy and approvals | Pairwise symmetric tags: not publicly verifiable |
| `cybermesh-transport` | Information-theoretic sessions, handshake and resynchronisation | One secret byte per plaintext byte; handshake unproved; **not a TLS replacement** |
| `cybermesh-routing` | Min-cost routing over domain-disjoint paths, secret-flow limits | Independence is only what the domain labels say |
| `cybermesh-private-compute` | BGW-style computation on secret shares | Semi-honest only; simulated locally |
| `cybermesh-sim` | Deterministic simulator of routing and budgets | Simulated results, not measurements of real infrastructure |

**What this is not.** It is not audited, no human domain expert has reviewed it, and it is not ready to
protect real traffic: the [known-issues register](docs/trust-fabric/known-issues.md) lists three **critical**
open problems: backup restoration (only partly mitigated, for pools with a restore witness),
synchronisation between peers, and an unproved handshake. The security statements are made only inside the stated models; a bounded TLA+ model
of pool use and resynchronisation found, and then helped close, one real hole, and it is a bounded check,
not a proof. The [literature review](docs/trust-fabric/literature-review.md) records what the cited sources
say and what could not be read.

Start with [docs/trust-fabric/known-issues.md](docs/trust-fabric/known-issues.md), then
[limitations](docs/trust-fabric/limitations.md), [security profiles](docs/trust-fabric/security-profiles.md),
the [formal model](docs/trust-fabric/formal-model.md), the transport's
[security statement](docs/trust-fabric/security-statement.md) (a proof sketch, unreviewed), the
[Lean proofs](docs/trust-fabric/proofs-lean.md) of its forgery bound and a symbolic
[Tamarin model](docs/trust-fabric/proofs-tamarin.md) of the protocol and
[Kani harnesses](docs/trust-fabric/proofs-kani.md) for its encoders and offset arithmetic. The package
prepared for an outside review of the three critical issues starts at
[docs/trust-fabric/review.md](docs/trust-fabric/review.md); no outside review has taken place.

## Repository layout

| Path | Purpose |
|---|---|
| `crates/cybermesh-crypto` | Ed25519 identities, DSSE envelopes, strict canonical JSON, digests |
| `crates/cybermesh-protocol` | Versioned wire messages, governance-signed trust manifest, validation, replay cache, rate limiter |
| `crates/cybermesh-analysis` | Deterministic `DomainRiskAssessment` engine, evidence bundles, evaluation metrics |
| `crates/cybermesh-verifier` | Result binding, recomputation, conflict and fault detection, classification policy, reputation |
| `crates/cybermesh-intelligence` | Deterministic, multi-signed releases; appeals and corrections; rollback; offline verification |
| `crates/cybermesh-anchor` | RFC 9162 Merkle log and proofs, anchoring trait, local test chain, OpenTimestamps codec/client |
| `crates/cybermesh-network` | Permissioned libp2p gossipsub transport (Noise, allowlist, rate limits, bounded queues) |
| `crates/cybermesh-node` | Worker runtime with resource governor; coordinator and independent verifier runtimes |
| `crates/cybermesh-sharing`, `-entropy`, `-trust`, `-transport`, `-routing`, `-private-compute`, `-sim` | Experimental Trust Fabric research layer, unaudited and not used by the network (see above) |
| `formal/tla` | TLA+ model of pool use and resynchronisation, with a script that checks every configuration gives its expected result |
| `apps/cybermesh-cli` | `cybermesh` command-line tool |
| `apps/browser-extension` | Chromium MV3 extension (offline verification, warnings, strict mode) |
| `tests/` | End-to-end, adversarial and performance tests over real libp2p |
| `datasets/demo` | Demo evidence (synthetic feed, Majestic top-10k subset, brand table, hosting platforms) |
| `deploy/` | Dockerfile, Compose demo, hardened systemd unit, macOS `launchd` daemons |
| `vendor/if-watch` | Third-party `if-watch` 3.2.2 on the netlink 0.9 crates (drops `paste`); see its `VENDORED.md` |
| `docs/` | Architecture, protocol, threat model, privacy, anchoring, evaluation, operator guide, roadmap |

The proposed `cybermesh-core`, `cybermesh-consensus`, `cybermesh-reputation`, `cybermesh-worker` and dashboard packages were deliberately
not created as separate crates; see [docs/architecture.md](docs/architecture.md#crate-boundaries).

## Security

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md). Three independent internal
reviews (two security passes and one correctness review) were performed and their findings fixed; they are summarised in
[docs/security-review.md](docs/security-review.md). Further internal reviews of the CT monitoring code and of independent verifiers (v0.2.0) are
summarised there too. No external audit has been performed.

## Related VaultBytes projects

- [regaudit-fhe](https://github.com/BAder82t/regaudit-fhe): signed, checkable evidence for AI audits.
- [kem-cct-matrix](https://github.com/BAder82t/kem-cct-matrix): how clang's x86 cmov-converter turns constant-time HQC-128 code into secret-dependent branches.

All projects are listed in the [VaultBytes open-source index](https://github.com/BAder82t/vaultbytes-oss).

## Licence

Copyright © 2026 VaultBytes Innovations Ltd.

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). Demo data licences are listed in
[datasets/demo/evidence/NOTICE.md](datasets/demo/evidence/NOTICE.md).
