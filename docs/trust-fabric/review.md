# Trust Fabric: outside review package (known issues #1, #2 and #3)

Status: **Experimental, unaudited. Prepared for an independent review; no review has taken place.**
Known issues #1, #2 and #3 (`known-issues.md`) are open and Critical. Reviews inside the project cannot
close them, and no human domain expert has reviewed any of the Trust Fabric. This page is where a review
that can close them starts: what is asked, what exactly is under review, how to run every check, and how
to report.

## 1. What is asked

An independent review of the three Critical issues of the register, in two parts that can be reviewed
separately and by different people.

| # | Issue | Part | What the review is asked to conclude |
|---|---|---|---|
| 1 | Backup restoration can resurrect consumed secrets | B: `review-pad-consumption.md` | whether the restore witness and the transport's refusals keep used material from being used again in the supported scenarios, and what closing the issue still needs (the register's "What would close it") |
| 2 | Synchronisation between peers | B: `review-pad-consumption.md` | whether any synchronisation scenario reuses material, and whether what remains is availability only, which bears on its severity (`evidence-pad-consumption.md`, section 10) |
| 3 | Information-theoretic authenticated handshake | A: `review-transport.md` | whether the security statement and its proof sketch hold, and whether each machine check shows what the documents say it shows |

Part A is mostly cryptography and proofs: the security statement, the Lean proofs, the Tamarin model.
Part B is mostly storage, crash consistency and protocol state: the pools, the restore witness,
resynchronisation and catch-up. The parts meet in two assumptions of the security statement, A1 (no pool
is restored to an earlier state) and A3 (no position of a pool is used twice), which Part B is about.

The status of a Critical issue changes only on a written conclusion from a reviewer outside the project.
Until then the register keeps all three open and Critical, whatever the internal evidence says.

**If time is short**, the arguments the claims rest on most, and that nobody outside the project has read:

1. Part A, question 3: the forgery bound over all checks of a lane, and the step from a real adversary to
   the Lean model.
2. Part A, question 5: the zero-word term `W / 2^64`, which dominates the bound.
3. Part B, question 2: the order of the witness write, the cursor write and the use of the bytes, and
   what the platform's sync guarantees. Issue #1 rests on it.
4. Part B, question 5: whether the adversarial tests' oracle sees every use of pool material. The
   no-reuse results of the adversarial runs rest on it.
5. Part A, question 7: agreement on the handshake, given two mutation runs that ended inconclusive.

## 2. The review target

A review is of one commit of this repository. The request for a review names it by its full
40-character id, and comes with a **manifest**: the SHA-256 of every file in the scope below, read from
the commit's objects rather than from a working tree, with the commit and tree ids in its header.
`scripts/review-manifest.sh` builds it and checks it. Git names objects by SHA-1; the manifest's
digests do not depend on that.

```sh
git clone https://github.com/BAder82t/CyberMesh && cd CyberMesh
git checkout --detach COMMIT                    # the 40-character id from the request
git rev-parse HEAD                              # must print the same id
scripts/review-manifest.sh --check MANIFEST     # MANIFEST: the file that came with the request
```

`--check` rebuilds the manifest of the commit that the file names and fails on any difference. For an
archive of the commit without git: `grep -v '^#' MANIFEST | shasum -a 256 -c -` (or `sha256sum -c -`).

### Scope

| Path at the target commit | What it holds |
|---|---|
| `crates/cybermesh-entropy` | pools, the restore witness, claims, replenishment |
| `crates/cybermesh-transport` | handshake, records, resynchronisation, catch-up; the adversarial tests and the Kani harnesses |
| `crates/cybermesh-trust` | the one-time MAC (`src/mac.rs`); the rest of the crate (policy, approvals, authenticated shares) is listed for completeness and is not asked about |
| `formal/lean`, `formal/tamarin`, `formal/tla` | the Lean proofs, the Tamarin model and its generator, the TLA+ model |
| `docs/trust-fabric` | the documents both parts point to |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` | dependencies and the toolchain |
| `.github/workflows/` `ci.yml`, `kani.yml`, `lean.yml`, `tamarin.yml`, `tla.yml` | how CI runs the checks |
| `SECURITY.md` | how to report a vulnerability |
| `scripts/review-manifest.sh` | the scope list itself, and the manifest builder |

**Out of scope:** the rest of the repository (the network, the command-line tool, the browser extension,
releases), which does not depend on the Trust Fabric; and known issues #4 to #8, except where an
assumption of Part A or Part B rests on them (each part lists which).

## 3. Running the checks

From the root of a checkout of the target. Each part gives the expected results in full and says what a
pass does not show (Part A, sections 4 and 5; Part B, sections 4 and 5). Times are those recorded in the
documents, or measured when this package was prepared (the Rust tests), on a 14-core Apple M3 Max laptop
unless stated.

| Check | Part | Command | Time recorded |
|---|---|---|---|
| Rust tests | A, B | `cargo test --locked --workspace --all-features` | 268 s |
| Adversarial runs, 400 seeds per mode | B | `CM_ADVERSARY_RUNS=400 cargo test --locked -p cybermesh-transport --release --lib adversary_tests` | 2,076 s |
| TLA+ model, 45 configurations | A, B | `TLA2TOOLS=/path/to/tla2tools.jar formal/tla/run.sh --fast` | 918 s; 51 minutes for 44 configurations on a hosted 4-vCPU runner |
| TLA+ model, all 49 | A, B | `TLA2TOOLS=/path/to/tla2tools.jar formal/tla/run.sh` | the four left out of `--fast` took 410 to 551 s each; the whole run was not timed |
| Lean proofs | A | `cd formal/lean && lake exe cache get && ./check.sh` | not recorded; the download is several gigabytes |
| Tamarin model | A | `cd formal/tamarin && ./check.sh` | not recorded; CI allows 240 minutes |
| Kani harnesses | A, B | `cargo kani -p cybermesh-transport` (Kani 0.68.0) | 4 min 21 s, peak resident set 6.1 GB |

Tool versions are in Part A, section 7. A reviewer is asked to run the checks on a fresh checkout and
report any result that differs from the documents.

## 4. Reporting

* **A vulnerability** that could be used against anyone running the code: GitHub's private
  vulnerability reporting, as `SECURITY.md` describes. Nothing in a release uses the Trust Fabric, but
  the code is public.
* **Everything else:** a written report against the target commit. For each finding: the issue (#1, #2
  or #3) and the part; the file and line at the target commit, or the document and section; what is
  wrong; a counterexample or reproduction where there is one; and whether it changes a claim, an
  assumption or an expected result. Answers to the numbered questions of each part (Part A, section 6;
  Part B, section 6) are the most useful form.
* **A conclusion for each issue:** closed, open with a lower severity, or open as it is, and on what
  condition.

Findings are recorded in `known-issues.md` and in the evidence ledgers, with the reviewer's
classification. The status column of the register changes only on that conclusion, and then cites it.

## 5. What has been checked so far, and by whom

Only reviews inside the project, during development; their findings and the fixes are recorded in the
pull requests and the design documents. None of these reviews is independent, and none closes an issue.

CI runs the Rust tests on every pull request, with 12 seeds per mode of the adversarial runs; the 400-seed
runs of section 3 are run by hand. The Kani harnesses run when the three crates or the toolchain change.
The Lean, Tamarin and TLA+ checks run when their own files change, **not when the Rust code changes**:
the models are not derived from the code, and that they match it is an argument (Part A, section 5;
Part B, section 5). The four slowest TLA+ configurations run in a weekly scheduled job, not on pull
requests. Nothing on this page claims more than the parts do.
