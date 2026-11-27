# Consensus Math & Security Design — `ergo-trustless-oracle-pool`

## 1. Exact O(k) On-Chain Median Without Sorting (`SlashingMedianOracle`)

Sorting arbitrary collections in ErgoScript costs O(k² log k) or requires fixed sorting networks. Instead, `SlashingMedianOracleScript` verifies a witness `proposedMed = OUTPUTS(0).R4(0)` across an odd quorum `k` in **three linear passes**:
```scala
val belowCnt = prices.filter({ (p: Long) => p < proposedMed }).size
val aboveCnt = prices.filter({ (p: Long) => p > proposedMed }).size
val hasExact = prices.exists({ (p: Long) => p == proposedMed })
val medianOk = hasExact && (belowCnt <= k / 2) && (aboveCnt <= k / 2)
```
For any odd `k`, this predicate holds **if and only if** `proposedMed` equals the unique exact middle element of the sorted price list—even when multiple reporters submit identical prices!

### Sybil & Mercy-Bypass Defenses
1. **Pairwise Distinct Reporter Keys:** `pks.forall(pk => pks.filter(_ == pk).size == 1)` prevents one compromised reporter holding two boxes from stuffing the quorum.
2. **Exact Outlier Slashing (`==` not `>=`):** Honest reporters enforce `outB.value >= inB.value + baseRew + slashShare`, whereas outliers enforce `outB.value == inB.value - slashPen`. An aggregator cannot grant "mercy" by leaving a malicious outlier unslashed.
3. **Integer Remainder Conservation:** `slashRem = totalSlash - slashShare * honestCnt` stays cleanly in the pool treasury (`expectedPoolVal = SELF.value - honestCnt * baseRew + slashRem`).

---

## 2. UMA-Style Optimistic Truth Machine (`OptimisticAssertionVault`)

State machine over `R5(0) = status`:
```text
  [0: Pending] ──(HEIGHT >= deadline, 0 sigs)──────────────► [2: ResolvedTrue]  (+bond -> Asserter)
       │
       └──(HEIGHT < deadline, +bondErg counter-bond)──► [1: Disputed]
                                                             │
                        ┌──(2-of-3 arbs, verdict=2)──────────┴──────────(2-of-3 arbs, verdict=3)──┐
                        ▼                                                                         ▼
               [2: ResolvedTrue]                                                        [3: ResolvedFalse]
             (+2*bond -> Asserter)                                                    (+2*bond -> Disputer)
```
In both terminal states (`2` or `3`), the singleton NFT box remains alive with `minBoxErg` carrying `(claimHash, finalStatus)` so any downstream prediction market, insurance vault, or bridge contract can read the settled truth via zero-contention `CONTEXT.dataInputs(0)` forever!
