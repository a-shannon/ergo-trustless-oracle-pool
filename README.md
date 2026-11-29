# Ergo Trustless Oracle Pool — Slashing Median Oracle & Optimistic Bonded Truth Machine

> **Economic skin-in-the-game oracles on Ergo Sigma v6 (`treeVersion = 3`): automatic outlier slashing across staked reporters and a UMA-style optimistic bonded truth machine readable via zero-contention `CONTEXT.dataInputs(0)`.**

[![CI](https://github.com/a-shannon/ergo-trustless-oracle-pool/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-trustless-oracle-pool/actions/workflows/ci.yml)
[![Interactive Simulator](https://img.shields.io/badge/Interactive-Oracle%20Lab-f59e0b)](https://a-shannon.github.io/ergo-trustless-oracle-pool/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why Skin-in-the-Game Oracles Matter

Basic oracle pools reward reporters for posting data, but often impose zero on-chain economic penalty on a malicious reporter who posts an extreme outlier to manipulate a price feed. Because Ergo supports multi-input atomic transitions and `CONTEXT.dataInputs(0)` reads, an Ergo L1 oracle can **mathematically verify the exact median in O(k) without sorting, slash manipulating outliers in the same transaction, and stream their confiscated ERG straight to honest reporters**.

---

## Three Plain-Purpose Contracts

| Contract | Plain Role | ErgoTree / Worst `ErgoBox` | Measured Sigma v6 Block Cost |
| :--- | :--- | ---: | ---: |
| **`SlashingMedianOracle`** | Singleton pool box (`poolNftId`) consuming `k` independent `StakedReporterBox` inputs (odd quorum `k >= minQuorum`, pairwise distinct non-identity reporter keys). Verifies the exact median in O(k), computes slash/reward accounting in `BigInt`, enforces two-sided bounds, and restricts permissionless rent refresh strictly to solo `INPUTS.size == 1 && OUTPUTS.size <= 2` (`creationInfo._1 > SELF.creationInfo._1`) — closing Gate 7 cross-contract co-spend hijacks! | **1,284 B / 1,409 B** | **3,753** (`0.38%` of 1M) combined across 1 pool + 5 reporter boxes! |
| **`StakedReporterBox`** | Individual reporter stake & price box (`reporterTokenId`). Reporters update prices unilaterally via non-identity `proveDlog(reporterPk)` (validating `R4` bounds) and settle atomically ONLY when co-spent with `SlashingMedianOracle` at `INPUTS(0)` that strictly advances `epochId` by `+1` in `OUTPUTS(0)`. | **412 B / 551 B** | **645** (`0.06%` of 1M) unilateral price update |
| **`OptimisticAssertionVault`** | UMA-style bonded truth machine (`assertionNftId`) for arbitrary 32-byte `claimHash` assertions. Enforces `R4 == SELF.id` anti-double-satisfaction receipt binding on all bond payouts, pairwise-distinct non-identity 2-of-3 arbitrators, bounded `bondErg`, and application-level rent freshness. | **877 B / 1,181 B** | **753** (`0.08%`, 0 sigs) Uncontested finalize<br>**767** (`0.08%`) Bonded dispute<br>**1,999** (`0.20%`) 2-of-3 ruling + 2× bond payout |

> **Verification:** All **3/3** contracts pass **`5/5`** `sigma-state 6.0.3` suites (`0 ERROR` on `ErgoTreeAstAnalyzer`, worst-case `ErgoBox <= 4,096 B`) and support `sbt "run node-parity <url>"` against an Ergo v6 node.

---

## Live Interactive Oracle Lab

Try the **[Trustless Oracle & Truth Machine Simulator](https://a-shannon.github.io/ergo-trustless-oracle-pool/)**:
1. **Slashing Median Pool:** Type any 5 reporter prices (try pushing Reporter #5 to `+50%`!) and watch the O(k) consensus median verifier slash the manipulator `-1.00 ERG` and redistribute `+0.25 ERG` to each honest reporter in real time.
2. **Optimistic Bonded Truth Machine:** Walk through both paths — Uncontested Finalize (0 sigs) vs Bonded Dispute → 2-of-3 Arbitration awarding `20 ERG` to the winner!

---

## Quick Start

```bash
# Run all Slashing Median Oracle & Optimistic Assertion tests
sbt test

# Compile all 3 contracts and print mainnet P2S addresses
sbt "run demo"

# Optional: Verify 3/3 byte-for-byte parity against a local Ergo v6 reference node
sbt "run node-parity http://127.0.0.1:9052"
```

## Scope & Honest Limitations

- Reference specification, executable Sigma v6 test suites, and educational simulator; **not** externally audited or deployed with live mainnet funds.
- **Collusion Bound:** A slashing median oracle resists `< 50%` corrupted stake/reporters; if `> 50%` of participating reporters collude simultaneously in one epoch, they can move the median. Production pools should pair slashing with stake minimums, epoch cooldowns, and governance rotation.
- **Arbitrator Assumption:** `OptimisticAssertionVault` uses a `2-of-3` (`atLeast(2, arbs)`) fallback committee only when a bonded dispute occurs; uncontested truths require zero arbitrator signatures.

## License

MIT — see [LICENSE](LICENSE).
