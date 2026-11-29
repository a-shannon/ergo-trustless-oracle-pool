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

### Sybil, Mercy-Bypass & Cross-Contract Co-Spend Defenses
1. **Pairwise Distinct Non-Identity Reporter Keys:** `pks.forall(pk => pks.filter(_ == pk).size == 1)` plus `pk != groupGenerator.exp(0.toBigInt)` prevents Sybil double-submission and trivial identity-point spends.
2. **Exact Outlier Slashing (`==` not `>=`) in `BigInt`:** Honest reporters enforce `outB.value.toBigInt >= inB.value.toBigInt + baseRew + slashShare`, whereas outliers enforce `outB.value.toBigInt == inB.value.toBigInt - slashPen`, with two-sided parameter bounds (`tolBps ∈ [0, 10000]`, `slashPen >= 0`, `baseRew >= 0`).
3. **Solo Storage-Rent Refresh & Epoch-Increment Defense-in-Depth (Gate 7 & Gate 3):** `SlashingMedianOracle` restricts its permissionless rent-refresh branch strictly to **`INPUTS.size == 1 && OUTPUTS.size <= 2`** with `succ.creationInfo._1 > SELF.creationInfo._1` and `HEIGHT - 5 <= succ.creationInfo._1 <= HEIGHT`, while `StakedReporterBox` independently verifies `OUTPUTS(0).R4(1) == INPUTS(0).R4(1) + 1L` — preventing any 0-signature co-spend hijack against `StakedReporterBox` or external `INPUTS.exists(poolNftId)` lock boxes.
4. **Integer Remainder Conservation:** `slashRemBig = totalSlashBig - slashShareBig * honestCnt` stays cleanly in the pool treasury (`expectedPoolValBig = SELF.value - honestCnt * baseRew + slashRemBig`).

---

## 2. UMA-Style Optimistic Truth Machine (`OptimisticAssertionVault`, `877 B` ErgoTree · `1,181 B` worst `ErgoBox`)

State machine over `R5(0) = status` (with `INPUTS(0).id == SELF.id`, `R4 == SELF.id` anti-double-satisfaction receipt binding on all bond payouts, pairwise-distinct non-identity 2-of-3 arbitrators, and bounded `bondErg ∈ [minBoxErg, 4e16]`):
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
