package ergo.oracle

import org.ergoplatform.ErgoAddressEncoder
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.CAnyValue
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Staked Slashing Median Oracle Pool & UMA-Style Optimistic Bonded Truth Machine on Ergo Sigma v6 (`treeVersion = 3`).
  *
  * Three plain-purpose contracts verified directly by Ergo L1 consensus:
  *   1. `SlashingMedianOracleScript`:
  *        Singleton pool box (`poolNftId`) consuming `k` independent `StakedReporterBox`es (`k >= minQuorum`, odd),
  *        verifying the exact median in O(k) without on-chain sorting, rewarding honest reporters within
  *        `±slashToleranceBps`, and slashing manipulating outliers by `slashPenalty` (routing slashed ERG to honest reporters!).
  *   2. `StakedReporterBoxScript`:
  *        Individual reporter stake & price box (`reporterTokenId`). Reporters sign price updates unilaterally
  *        via `proveDlog(reporterPk)` (zero contention!), while epoch settlement is authorized strictly by co-spending
  *        with the authenticated `SlashingMedianOracle` singleton at `INPUTS(0)`.
  *   3. `OptimisticAssertionVaultScript`:
  *        UMA-style bonded truth machine (`assertionNftId`). Anyone asserts a 32-byte `claimHash` with a `bondErg` deposit:
  *        if unchallenged past `livenessDeadline`, it finalizes `ResolvedTrue` and refunds the bond; if disputed by a
  *        matching counter-bond, 2-of-3 arbitrators resolve `ResolvedTrue` or `ResolvedFalse` and award BOTH bonds to the honest side!
  */
object OracleContracts {

  val MinBoxErg: Long = 1_000_000L

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) =
    this.synchronized {
      VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
        implicit val IR: CompiletimeIRContext = new CompiletimeIRContext
        val compiler = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix)
        val compiled = compiler.compile(env, source)
        val prop     = compiled.buildTree.asSigmaProp
        val header   = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
        val tree     = ErgoTree.fromProposition(header, prop)
        val bytes    = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
        (tree, bytes)
      }
    }

  def p2sAddress(tree: ErgoTree, mainnet: Boolean): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    ErgoAddressEncoder(prefix).fromProposition(tree).get.toString
  }

  // =================================================================================================
  // 1. SLASHING MEDIAN ORACLE POOL (Singleton `poolNftId`, O(k) Exact Median + Outlier Slashing!)
  // =================================================================================================
  val SlashingMedianOracleScript: String =
    """{
      |  // tokens(0): (poolNftId, 1L)
      |  // R4: Coll(publishedMedian, epochId, lastEpochHeight, minQuorum, slashToleranceBps, slashPenalty, baseRewardPerHonest)
      |  // Protocol tx layout during Epoch Refresh:
      |  //   INPUTS(0)    = SELF (SlashingMedianOracle)
      |  //   INPUTS(1..k) = k StakedReporterBoxes (each carrying reporterTokenId, distinct reporterPk, R4 = Coll(price, epochId+1))
      |  //   OUTPUTS(0)   = updated SlashingMedianOracle (R4(0) = exact median, R4(1) = epochId + 1)
      |  //   OUTPUTS(1..k)= updated StakedReporterBoxes in 1-to-1 positional order
      |  val hasNft  = SELF.tokens.size == 1 && SELF.tokens(0)._1 == poolNftId && SELF.tokens(0)._2 == 1L
      |  val meta    = SELF.R4[Coll[Long]].getOrElse(Coll[Long]())
      |  val shapeOk = hasNft && meta.size == 7 && INPUTS(0).id == SELF.id && OUTPUTS.size >= 1
      |
      |  val epochId   = if (shapeOk) meta(1) else -1L
      |  val lastH     = if (shapeOk) meta(2) else -1L
      |  val minQuorum = if (shapeOk) meta(3) else 0L
      |  val tolBps    = if (shapeOk) meta(4) else -1L
      |  val slashPen  = if (shapeOk) meta(5) else -1L
      |  val baseRew   = if (shapeOk) meta(6) else -1L
      |  val stateOk   =
      |    shapeOk &&
      |    epochLength > 0L &&
      |    minBoxErg >= 1000000L &&
      |    epochId >= 0L && epochId < 9223372036854775807L &&
      |    lastH >= 0L &&
      |    minQuorum >= 1L && (minQuorum % 2L == 1L) &&
      |    tolBps >= 0L && tolBps <= 10000L &&
      |    slashPen >= 0L &&
      |    baseRew >= 0L
      |  val nextEpoch = if (stateOk) epochId + 1L else 0L
      |
      |  val succ       = OUTPUTS(0)
      |  val succMeta   = succ.R4[Coll[Long]].getOrElse(Coll[Long]())
      |  val succCoreOk =
      |    stateOk &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens == SELF.tokens &&
      |    succMeta.size == 7 &&
      |    // Application-level storage-rent freshness guard (prevents stale creationHeight griefing)
      |    succ.creationInfo._1 >= HEIGHT - 5 &&
      |    succ.creationInfo._1 <= HEIGHT
      |
      |  // Collect all StakedReporterBox inputs (positions 1..k)
      |  val k = INPUTS.size - 1
      |  val quorumOk =
      |    succCoreOk &&
      |    HEIGHT.toLong >= lastH &&
      |    (HEIGHT.toLong - lastH) >= epochLength &&
      |    k.toLong >= minQuorum &&
      |    (k % 2 == 1) && // odd quorum guarantees a unique exact median element!
      |    OUTPUTS.size >= 1 + k
      |
      |  val isEpochRefresh = if (quorumOk) {
      |    val proposedMed = succMeta(0)
      |    val repInputs   = INPUTS.slice(1, 1 + k)
      |    val repOutputs  = OUTPUTS.slice(1, 1 + k)
      |    val pairs       = repInputs.zip(repOutputs)
      |    val idPt        = groupGenerator.exp(0.toBigInt)
      |
      |    // Verify every reporter box carries authentic reporterTokenId, fresh nextEpoch, positive price, & valid reporterPk!
      |    val reportersValid = repInputs.forall({ (b: Box) =>
      |      val r4 = b.R4[Coll[Long]].getOrElse(Coll[Long]())
      |      b.tokens.size == 1 &&
      |      b.tokens(0)._1 == reporterTokenId &&
      |      b.tokens(0)._2 == 1L &&
      |      b.R5[GroupElement].isDefined &&
      |      b.R5[GroupElement].get != idPt &&
      |      r4.size == 2 &&
      |      r4(0) > 0L && r4(0) <= 100000000000000000L &&
      |      r4(1) == nextEpoch &&
      |      b.value.toBigInt >= minBoxErg.toBigInt + slashPen.toBigInt
      |    })
      |
      |    if (reportersValid && proposedMed > 0L && proposedMed <= 100000000000000000L) {
      |      // Enforce pairwise distinct reporter public keys (prevents Sybil double-submission!)
      |      val pks = repInputs.map({ (b: Box) => b.R5[GroupElement].get })
      |      val distinctPks = pks.forall({ (pk: GroupElement) =>
      |        pks.filter({ (other: GroupElement) => other == pk }).size == 1
      |      })
      |      if (distinctPks) {
      |        val prices = repInputs.map({ (b: Box) => b.R4[Coll[Long]].get(0) })
      |        // O(k) exact median proof with ZERO on-chain sorting!
      |        val belowCnt  = prices.filter({ (p: Long) => p < proposedMed }).size
      |        val aboveCnt  = prices.filter({ (p: Long) => p > proposedMed }).size
      |        val hasExact  = prices.exists({ (p: Long) => p == proposedMed })
      |        val medianOk  = hasExact && (belowCnt <= k / 2) && (aboveCnt <= k / 2)
      |
      |        // Classify each reporter as honest vs outlier (> tolBps deviation from exact median)
      |        val maxDiffBig = (proposedMed.toBigInt * tolBps.toBigInt) / 10000.toBigInt
      |        val honestCnt = prices.filter({ (p: Long) =>
      |          val d = if (p >= proposedMed) (p - proposedMed).toBigInt else (proposedMed - p).toBigInt
      |          d <= maxDiffBig
      |        }).size
      |        val slashCnt      = k - honestCnt
      |        val totalSlashBig = slashCnt.toBigInt * slashPen.toBigInt
      |        val slashShareBig = if (honestCnt > 0) totalSlashBig / honestCnt.toBigInt else 0.toBigInt
      |        val slashRemBig   = totalSlashBig - slashShareBig * honestCnt.toBigInt
      |
      |        // Enforce 1-to-1 reward for honest reporters and exact penalty slash for outliers!
      |        val payoutsOk = pairs.forall({ (io: (Box, Box)) =>
      |          val inB  = io._1
      |          val outB = io._2
      |          val p    = inB.R4[Coll[Long]].get(0)
      |          val d    = if (p >= proposedMed) (p - proposedMed).toBigInt else (proposedMed - p).toBigInt
      |          val isHonest       = d <= maxDiffBig
      |          val expectedValBig = if (isHonest) (inB.value.toBigInt + baseRew.toBigInt + slashShareBig) else (inB.value.toBigInt - slashPen.toBigInt)
      |          outB.propositionBytes == inB.propositionBytes &&
      |          outB.tokens == inB.tokens &&
      |          outB.R5[GroupElement].getOrElse(idPt) == inB.R5[GroupElement].get &&
      |          outB.R4[Coll[Long]].getOrElse(Coll[Long]()) == Coll(p, nextEpoch) &&
      |          (if (isHonest) outB.value.toBigInt >= expectedValBig else outB.value.toBigInt == expectedValBig)
      |        })
      |
      |        // Pool treasury pays baseRew * honestCnt and absorbs any tiny integer division remainder from slashing
      |        val expectedPoolValBig = SELF.value.toBigInt - (honestCnt.toBigInt * baseRew.toBigInt) + slashRemBig
      |        val expectedMeta       = Coll(proposedMed, nextEpoch, HEIGHT.toLong, minQuorum, tolBps, slashPen, baseRew)
      |
      |        medianOk &&
      |        honestCnt > 0 &&
      |        payoutsOk &&
      |        succ.value.toBigInt >= expectedPoolValBig &&
      |        succ.value >= minBoxErg &&
      |        succMeta == expectedMeta
      |      } else false
      |    } else false
      |  } else false
      |
      |  // Permissionless Solo Storage-Rent Refresh:
      |  //   - Gate 7: strictly INPUTS.size == 1 && OUTPUTS.size <= 2 so NO StakedReporterBox or external
      |  //     NftGatedTreasuryLock can ever be co-spent on this 0-sig branch!
      |  //   - Gate 3: creationInfo._1 strictly advances past SELF.creationInfo._1 (defeats EIP-39-legal stale height grief)
      |  val isRentRefresh =
      |    succCoreOk &&
      |    INPUTS.size == 1 &&
      |    OUTPUTS.size <= 2 &&
      |    succMeta == meta &&
      |    succ.value >= minBoxErg &&
      |    succ.value.toBigInt >= SELF.value.toBigInt - 2000000L.toBigInt &&
      |    succ.creationInfo._1 > SELF.creationInfo._1
      |
      |  sigmaProp(isEpochRefresh || isRentRefresh)
      |}""".stripMargin

  // =================================================================================================
  // 2. STAKED REPORTER BOX (Independent Price Updates via `proveDlog` + Pool-Authorized Settlement)
  // =================================================================================================
  val StakedReporterBoxScript: String =
    """{
      |  // tokens(0): (reporterTokenId, 1L)
      |  // R4: Coll(reportedPrice, targetEpochId)
      |  // R5: GroupElement (reporterPk)
      |  val reporterPkOpt = SELF.R5[GroupElement]
      |
      |  // Branch 0: Pool Epoch Settlement — co-spent with authenticated SlashingMedianOracle singleton at INPUTS(0)
      |  // Defense-in-depth (Gate 7): also verifies INPUTS(0) actually advances epochId by +1 in OUTPUTS(0)!
      |  val isPoolEpochSpend = if (
      |    INPUTS.size >= 2 &&
      |    OUTPUTS.size >= 2 &&
      |    INPUTS(0).tokens.size == 1 &&
      |    INPUTS(0).tokens(0)._1 == poolNftId &&
      |    INPUTS(0).tokens(0)._2 == 1L &&
      |    OUTPUTS(0).propositionBytes == INPUTS(0).propositionBytes &&
      |    OUTPUTS(0).tokens == INPUTS(0).tokens
      |  ) {
      |    val inMeta  = INPUTS(0).R4[Coll[Long]].getOrElse(Coll[Long]())
      |    val outMeta = OUTPUTS(0).R4[Coll[Long]].getOrElse(Coll[Long]())
      |    inMeta.size == 7 && outMeta.size == 7 && outMeta(1) == inMeta(1) + 1L
      |  } else false
      |
      |  // Branch 1: Reporter Unilateral Price Update / Stake Top-Up (must preserve reporterTokenId, non-identity reporterPk, valid R4!)
      |  val reporterProp = if (reporterPkOpt.isDefined && OUTPUTS.size >= 1) {
      |    val pk   = reporterPkOpt.get
      |    val out0 = OUTPUTS(0)
      |    val r4   = out0.R4[Coll[Long]].getOrElse(Coll[Long]())
      |    val ok =
      |      pk != groupGenerator.exp(0.toBigInt) &&
      |      out0.propositionBytes == SELF.propositionBytes &&
      |      out0.tokens == SELF.tokens &&
      |      out0.value >= SELF.value &&
      |      r4.size == 2 && r4(0) > 0L && r4(0) <= 100000000000000000L && r4(1) >= 0L &&
      |      out0.R5[GroupElement].getOrElse(groupGenerator.exp(0.toBigInt)) == pk
      |    sigmaProp(ok) && proveDlog(pk)
      |  } else sigmaProp(false)
      |
      |  sigmaProp(isPoolEpochSpend) || reporterProp
      |}""".stripMargin

  // =================================================================================================
  // 3. OPTIMISTIC ASSERTION VAULT (UMA-Style Bonded Truth Machine on Ergo eUTXO!)
  // =================================================================================================
  val OptimisticAssertionVaultScript: String =
    """{
      |  // tokens(0): (assertionNftId, 1L)
      |  // R4: claimHash (32B blake2b256 of asserted statement)
      |  // R5: Coll(status, livenessDeadline, bondErg)
      |  //     status: 0 = Pending (Asserted True) | 1 = Disputed | 2 = ResolvedTrue | 3 = ResolvedFalse
      |  // R6: Coll(asserterPayHash, disputerPayHash) (32B each; disputerPayHash = 0x00*32 while Pending)
      |  // R7: Coll[GroupElement] (3 pairwise-distinct, non-identity arbitrator public keys for 2-of-3 dispute ruling)
      |  val hasNft    = SELF.tokens.size == 1 && SELF.tokens(0)._1 == assertionNftId && SELF.tokens(0)._2 == 1L
      |  val claimHash = SELF.R4[Coll[Byte]].getOrElse(Coll[Byte]())
      |  val meta      = SELF.R5[Coll[Long]].getOrElse(Coll[Long]())
      |  val payHashes = SELF.R6[Coll[Coll[Byte]]].getOrElse(Coll[Coll[Byte]]())
      |  val arbs      = SELF.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]())
      |
      |  val idPt      = groupGenerator.exp(0.toBigInt)
      |  val shapeOk   =
      |    hasNft &&
      |    INPUTS(0).id == SELF.id &&
      |    claimHash.size == 32 &&
      |    meta.size == 3 &&
      |    payHashes.size == 2 &&
      |    payHashes(0).size == 32 &&
      |    payHashes(1).size == 32 &&
      |    arbs.size == 3 &&
      |    arbs(0) != arbs(1) && arbs(0) != arbs(2) && arbs(1) != arbs(2) &&
      |    arbs.forall({ (pk: GroupElement) => pk != idPt }) &&
      |    OUTPUTS.size >= 1
      |
      |  val status    = if (shapeOk) meta(0) else -1L
      |  val deadline  = if (shapeOk) meta(1) else 0L
      |  val bondErg   = if (shapeOk) meta(2) else 0L
      |  val asserterH = if (shapeOk) payHashes(0) else Coll[Byte]()
      |  val disputerH = if (shapeOk) payHashes(1) else Coll[Byte]()
      |  val stateOk   =
      |    shapeOk &&
      |    minBoxErg >= 1000000L &&
      |    (status == 0L || status == 1L) &&
      |    deadline > 0L &&
      |    bondErg >= minBoxErg &&
      |    bondErg <= 40000000000000000L
      |
      |  val succ       = OUTPUTS(0)
      |  val succR5     = succ.R5[Coll[Long]].getOrElse(Coll[Long]())
      |  val succR6     = succ.R6[Coll[Coll[Byte]]].getOrElse(Coll[Coll[Byte]]())
      |  val hasOut1    = OUTPUTS.size >= 2
      |  val out1       = if (hasOut1) OUTPUTS(1) else succ
      |  val succCoreOk =
      |    stateOk &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens == SELF.tokens &&
      |    succ.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == claimHash &&
      |    succR5.size == 3 &&
      |    succR6.size == 2 &&
      |    succ.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]()) == arbs &&
      |    // Application-level storage-rent freshness guard (prevents stale creationHeight griefing)
      |    succ.creationInfo._1 >= HEIGHT - 5 &&
      |    succ.creationInfo._1 <= HEIGHT
      |
      |  // Transition 0: Uncontested Finalize (status 0 -> 2 ResolvedTrue after livenessDeadline; asserter gets bond back w/ R4 == SELF.id!)
      |  val isUncontestedFinalize =
      |    succCoreOk &&
      |    status == 0L &&
      |    HEIGHT.toLong >= deadline &&
      |    hasOut1 &&
      |    succ.value >= minBoxErg &&
      |    succR5 == Coll(2L, deadline, bondErg) &&
      |    succR6 == payHashes &&
      |    blake2b256(out1.propositionBytes) == asserterH &&
      |    out1.value >= bondErg &&
      |    out1.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |
      |  // Transition 1: Dispute Challenge (status 0 -> 1 Disputed before deadline; challenger posts matching +bondErg!)
      |  val isDispute = if (succCoreOk && status == 0L && HEIGHT.toLong < deadline) {
      |    val challengerH = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
      |    challengerH.size == 32 &&
      |    succ.value.toBigInt >= SELF.value.toBigInt + bondErg.toBigInt &&
      |    succR5 == Coll(1L, deadline, bondErg) &&
      |    succR6 == Coll(asserterH, challengerH)
      |  } else false
      |
      |  // Transition 2: 2-of-3 Arbitrator Ruling (status 1 -> 2 ResolvedTrue OR 3 ResolvedFalse; winner takes 2 * bondErg w/ R4 == SELF.id!)
      |  val arbStateOk = if (succCoreOk && status == 1L && hasOut1) {
      |    val verdict   = getVar[Long](1).getOrElse(0L)
      |    val verdictOk = verdict == 2L || verdict == 3L
      |    val winPayH   = if (verdict == 2L) asserterH else disputerH
      |    verdictOk &&
      |    succ.value >= minBoxErg &&
      |    succR5 == Coll(verdict, deadline, bondErg) &&
      |    succR6 == payHashes &&
      |    blake2b256(out1.propositionBytes) == winPayH &&
      |    out1.value.toBigInt >= (2.toBigInt * bondErg.toBigInt) &&
      |    out1.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |  } else false
      |
      |  val arbVoteProp =
      |    if (arbStateOk) atLeast(2, arbs.map({ (pk: GroupElement) => proveDlog(pk) }))
      |    else sigmaProp(false)
      |
      |  sigmaProp(isUncontestedFinalize || isDispute) || arbVoteProp
      |}""".stripMargin

  def poolEnv(
      poolNftId: Array[Byte],
      reporterTokenId: Array[Byte],
      epochLength: Long = 30L,
      minBoxErg: Long = MinBoxErg
  ): ScriptEnv =
    Map(
      "poolNftId"       -> CAnyValue(poolNftId.toColl),
      "reporterTokenId" -> CAnyValue(reporterTokenId.toColl),
      "epochLength"     -> CAnyValue(epochLength),
      "minBoxErg"       -> CAnyValue(minBoxErg)
    )

  def reporterEnv(poolNftId: Array[Byte]): ScriptEnv =
    Map("poolNftId" -> CAnyValue(poolNftId.toColl))

  def assertionEnv(assertionNftId: Array[Byte], minBoxErg: Long = MinBoxErg): ScriptEnv =
    Map(
      "assertionNftId" -> CAnyValue(assertionNftId.toColl),
      "minBoxErg"      -> CAnyValue(minBoxErg)
    )
}
