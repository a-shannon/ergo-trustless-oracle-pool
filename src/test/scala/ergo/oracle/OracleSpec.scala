package ergo.oracle

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.crypto.Platform.Ecp
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.nio.{ByteBuffer, ByteOrder}
import scala.util.{Failure, Success, Try}

class OracleSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long           = 1_000_000L
  private val OneErg: Long              = 1_000_000_000L
  private val PoolNft: Array[Byte]      = Blake2b256.hash("SLASHING_ORACLE_POOL_NFT".getBytes("UTF-8"))
  private val ReporterTok: Array[Byte]  = Blake2b256.hash("STAKED_REPORTER_TOKEN".getBytes("UTF-8"))
  private val AssertionNft: Array[Byte] = Blake2b256.hash("OPTIMISTIC_ASSERTION_NFT".getBytes("UTF-8"))

  private def tok(id: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ id.toColl, 1L)
  private def txId(tag: String): ModifierId         = bytesToId(Blake2b256.hash(tag.getBytes("UTF-8")))
  private def be64(v: Long): Array[Byte]            = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

  private def geColl(pts: Seq[Ecp]): Constant[SCollection[SGroupElement.type]] =
    CollectionConstant[SGroupElement.type](
      Colls.fromArray(pts.map(p => CGroupElement(p): sigma.GroupElement).toArray),
      SGroupElement
    )

  private def bytesColl(arrs: Array[Byte]*): Constant[SCollection[SCollection[SByte.type]]] =
    CollectionConstant[SCollection[SByte.type]](
      Colls.fromArray(arrs.map(_.toColl).toArray),
      SCollection(SByte)
    )

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = Blake2b256.hash(be64(h.toLong)).toColl,
      timestamp = 1764500000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def p2pkTree(): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput.random().publicImage
    )

  private def verifyTx(
      inputs: IndexedSeq[ErgoBox],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      exts: IndexedSeq[ContextExtension] = IndexedSeq.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[(Boolean, Long)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val actualExts = if (exts.nonEmpty) exts else inputs.map(_ => ContextExtension.empty)
      val utx = new UnsignedErgoLikeTransaction(
        inputs.zip(actualExts).map { case (b, e) => new UnsignedInput(b.id, e) },
        IndexedSeq.empty,
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], idx: Int) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          inputs,
          tx,
          idx.toShort,
          actualExts(idx),
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover   = new SigmaPropProver(secrets)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val prs = inputs.indices.map { i =>
        val pres = prover.prove(inputs(i).ergoTree, ctxFor(utx, i), utx.messageToSign).get
        ProverResult(pres.proof, actualExts(i))
      }
      val stx = utx.toSigned(prs)
      var totalCost = 0L
      var allOk     = true
      inputs.indices.foreach { i =>
        val (ok, cost) = verifier.verify(inputs(i).ergoTree, ctxFor(stx, i), prs(i), stx.messageToSign).get
        if (!ok) allOk = false
        totalCost += cost
      }
      (allOk, totalCost)
    }
  }

  private def assertRejected(res: Try[(Boolean, Long)], label: String): Unit = res match {
    case Success((true, cost)) => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true (cost=$cost)")
    case Success((false, _))   => ()
    case Failure(_)            => ()
  }

  // =================================================================================================
  // SUITE 1: SlashingMedianOracle + StakedReporterBox (5-Reporter Quorum + Automatic Outlier Slashing!)
  // =================================================================================================
  "SlashingMedianOracle + StakedReporterBox (5-Reporter Slashing Quorum)" should
    "compute exact O(k) median, slash a manipulating outlier (-1 ERG), distribute slashed stake to 4 honest reporters, and reject false medians or Sybil keys" in {
      println("\n=== 1. SLASHING MEDIAN ORACLE POOL (5 Staked Reporters, 1 Malicious Outlier!) ===")
      val (poolTree, poolBytes) =
        OracleContracts.compileV6(OracleContracts.SlashingMedianOracleScript, OracleContracts.poolEnv(PoolNft, ReporterTok))
      val (repTree, repBytes) =
        OracleContracts.compileV6(OracleContracts.StakedReporterBoxScript, OracleContracts.reporterEnv(PoolNft))
      poolBytes.length should be < 4096
      repBytes.length should be < 4096

      val h0         = 2_800_000
      val hRefresh   = h0 + 30
      val tolBps     = 500L        // ±5% around median
      val slashPen   = OneErg      // 1.00 ERG slashed from any outlier!
      val baseRew    = 10_000_000L // 0.01 ERG base epoch reward per honest reporter
      val initStake  = 5L * OneErg
      val poolErg    = 50L * OneErg

      val poolBox = new ErgoBox(
        poolErg,
        poolTree,
        Colls.fromItems(tok(PoolNft)),
        Map(R4 -> LongArrayConstant(Array(100_000L, 1L, h0.toLong, 3L, tolBps, slashPen, baseRew))),
        txId("ORACLE_POOL_E1"),
        0.toShort,
        h0
      )

      // 5 independent reporters submit epoch #2 prices:
      //   R0=100,000 | R1=101,000 | R2=99,500 | R3=100,500 (4 HONEST!) | R4=150,000 (MALICIOUS +50% OUTLIER!)
      // Exact sorted prices: [99500, 100000, 100500, 101000, 150000] -> EXACT MEDIAN = 100,500!
      // R4 deviation = 49,500 > 5% (5,025) -> SLASHED -1.00 ERG -> +0.25 ERG bonus to each of the 4 honest reporters!
      val repSecs = (0 until 5).map(_ => DLogProverInput.random())
      val prices  = Seq(100_000L, 101_000L, 99_500L, 100_500L, 150_000L)
      val repBoxes = prices.zipWithIndex.map { case (p, i) =>
        new ErgoBox(
          initStake,
          repTree,
          Colls.fromItems(tok(ReporterTok)),
          Map(
            R4 -> LongArrayConstant(Array(p, 2L)),
            R5 -> GroupElementConstant(CGroupElement(repSecs(i).publicImage.value))
          ),
          txId(s"REP_$i"),
          i.toShort,
          h0 + 5
        )
      }

      // First verify unilateral reporter price update via proveDlog(reporterPk) works independently!
      val rep0Old = new ErgoBox(initStake, repTree, Colls.fromItems(tok(ReporterTok)), Map(R4 -> LongArrayConstant(Array(99_000L, 1L)), R5 -> repBoxes(0).additionalRegisters(R5)), txId("REP0_OLD"), 0.toShort, h0)
      val rep0Upd = new ErgoBoxCandidate(initStake, repTree, h0 + 5, Colls.fromItems(tok(ReporterTok)), repBoxes(0).additionalRegisters)
      val (okUpd, costUpd) = verifyTx(IndexedSeq(rep0Old), IndexedSeq(rep0Upd), h0 + 5, secrets = Seq(repSecs(0))).get
      okUpd shouldBe true
      println(f"[Reporter Unilateral Price Update] ErgoTree=${repBytes.length}%4d B | BlockCost=$costUpd%4d (${costUpd / 10000.0}%.2f%%)")

      // Now execute atomic 5-Reporter Epoch Refresh + Automatic Outlier Slashing!
      val exactMedian = 100_500L
      val slashShare  = slashPen / 4L // 0.25 ERG bonus to each of the 4 honest reporters!
      val succPool = new ErgoBoxCandidate(
        poolErg - 4L * baseRew,
        poolTree,
        hRefresh,
        Colls.fromItems(tok(PoolNft)),
        Map(R4 -> LongArrayConstant(Array(exactMedian, 2L, hRefresh.toLong, 3L, tolBps, slashPen, baseRew)))
      )
      val succReps = repBoxes.zipWithIndex.map { case (b, i) =>
        val nextVal = if (i < 4) (initStake + baseRew + slashShare) else (initStake - slashPen)
        new ErgoBoxCandidate(nextVal, repTree, hRefresh, Colls.fromItems(tok(ReporterTok)), b.additionalRegisters)
      }

      val (okRef, costRef) = verifyTx(poolBox +: repBoxes.toIndexedSeq, succPool +: succReps.toIndexedSeq, hRefresh).get
      okRef shouldBe true
      println(f"[SlashingMedianOracle 5-Rep Epoch] ErgoTree=${poolBytes.length}%4d B | TotalCost=$costRef%4d (${costRef / 10000.0}%.2f%% | Outlier -1 ERG -> 4 Honest +0.26 ERG each!)")

      // NEGATIVE 1: Fake median (aggregator tries to publish 101,000 instead of exact median 100,500) -> REJECTED!
      val badMedPool = new ErgoBoxCandidate(
        poolErg - 4L * baseRew, poolTree, hRefresh, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> LongArrayConstant(Array(101_000L, 2L, hRefresh.toLong, 3L, tolBps, slashPen, baseRew)))
      )
      assertRejected(verifyTx(poolBox +: repBoxes.toIndexedSeq, badMedPool +: succReps.toIndexedSeq, hRefresh), "Fake non-median price")

      // NEGATIVE 2: Mercy attack — aggregator forgets to slash malicious outlier R4 (leaves R4 with full initStake) -> REJECTED!
      val unslashedReps = succReps.updated(4, new ErgoBoxCandidate(initStake, repTree, hRefresh, Colls.fromItems(tok(ReporterTok)), repBoxes(4).additionalRegisters))
      assertRejected(verifyTx(poolBox +: repBoxes.toIndexedSeq, succPool +: unslashedReps.toIndexedSeq, hRefresh), "Failed to slash manipulating outlier")

      // NEGATIVE 3: Sybil duplicate reporterPk (two inputs share R0's public key) -> REJECTED!
      val sybilBox = new ErgoBox(initStake, repTree, Colls.fromItems(tok(ReporterTok)), Map(R4 -> LongArrayConstant(Array(100_000L, 2L)), R5 -> repBoxes(0).additionalRegisters(R5)), txId("SYBIL"), 9.toShort, h0 + 5)
      val sybilIns = IndexedSeq(poolBox, repBoxes(0), sybilBox, repBoxes(2))
      val sybilOuts = IndexedSeq(
        new ErgoBoxCandidate(poolErg - 3L * baseRew, poolTree, hRefresh, Colls.fromItems(tok(PoolNft)), Map(R4 -> LongArrayConstant(Array(100_000L, 2L, hRefresh.toLong, 3L, tolBps, slashPen, baseRew)))),
        new ErgoBoxCandidate(initStake + baseRew, repTree, hRefresh, Colls.fromItems(tok(ReporterTok)), repBoxes(0).additionalRegisters),
        new ErgoBoxCandidate(initStake + baseRew, repTree, hRefresh, Colls.fromItems(tok(ReporterTok)), sybilBox.additionalRegisters),
        new ErgoBoxCandidate(initStake + baseRew, repTree, hRefresh, Colls.fromItems(tok(ReporterTok)), repBoxes(2).additionalRegisters)
      )
      assertRejected(verifyTx(sybilIns, sybilOuts, hRefresh), "Sybil duplicate reporterPk")
    }

  // =================================================================================================
  // SUITE 2: OptimisticAssertionVault (UMA-Style Bonded Truth Machine)
  // =================================================================================================
  "OptimisticAssertionVault (UMA-Style Bonded Truth Machine)" should
    "finalize uncontested truth after liveness window, allow bonded dispute before deadline, and settle 2-of-3 arbitration awarding 2x bond to the winner" in {
      println("\n=== 2. OPTIMISTIC ASSERTION VAULT (UMA-Style Bonded Truth Machine) ===")
      val (tree, bytes) =
        OracleContracts.compileV6(OracleContracts.OptimisticAssertionVaultScript, OracleContracts.assertionEnv(AssertionNft))
      bytes.length should be < 4096

      val claimHash    = Blake2b256.hash("FACT:BTC_BLOCK_900000_CLOSED_ABOVE_100K".getBytes("UTF-8"))
      val asserterTree = p2pkTree()
      val disputerTree = p2pkTree()
      val asserterH    = Blake2b256.hash(asserterTree.bytes)
      val disputerH    = Blake2b256.hash(disputerTree.bytes)
      val arbSecs      = (0 until 3).map(_ => DLogProverInput.random())
      val arbPks       = arbSecs.map(_.publicImage.value)

      val h0       = 2_900_000
      val deadline = h0 + 720L
      val bondErg  = 10L * OneErg
      val carryErg = OracleContracts.MinBoxErg

      val pendingBox = new ErgoBox(
        carryErg + bondErg,
        tree,
        Colls.fromItems(tok(AssertionNft)),
        Map(
          R4 -> ByteArrayConstant(claimHash),
          R5 -> LongArrayConstant(Array(0L, deadline, bondErg)),
          R6 -> bytesColl(asserterH, new Array[Byte](32)),
          R7 -> geColl(arbPks)
        ),
        txId("ASSERT_PENDING"),
        0.toShort,
        h0
      )

      // PATH A: Uncontested Finalize at HEIGHT >= deadline -> status 0 -> 2 (ResolvedTrue) + 10 ERG bond refunded to Asserter!
      val finalTrueCand = new ErgoBoxCandidate(
        carryErg, tree, deadline.toInt, Colls.fromItems(tok(AssertionNft)),
        pendingBox.additionalRegisters.toMap.updated(R5, LongArrayConstant(Array(2L, deadline, bondErg)))
      )
      val asserterRefund = new ErgoBoxCandidate(bondErg, asserterTree, deadline.toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(pendingBox.id)))
      val (okFin, costFin) = verifyTx(IndexedSeq(pendingBox), IndexedSeq(finalTrueCand, asserterRefund), deadline.toInt).get
      okFin shouldBe true
      println(f"[Assertion Uncontested Finalize]   ErgoTree=${bytes.length}%4d B | BlockCost=$costFin%4d (${costFin / 10000.0}%.2f%%, 0 sigs!)")

      // NEGATIVE: Premature finalize 1 block early (deadline - 1) -> REJECTED!
      assertRejected(verifyTx(IndexedSeq(pendingBox), IndexedSeq(finalTrueCand, asserterRefund), deadline.toInt - 1), "Premature uncontested finalize")

      // PATH B: Challenger Disputes before deadline (+10 ERG counter-bond -> vault holds 20.001 ERG, status 0 -> 1 Disputed!)
      val disputedCand = new ErgoBoxCandidate(
        carryErg + 2L * bondErg,
        tree,
        h0 + 100,
        Colls.fromItems(tok(AssertionNft)),
        Map(
          R4 -> ByteArrayConstant(claimHash),
          R5 -> LongArrayConstant(Array(1L, deadline, bondErg)),
          R6 -> bytesColl(asserterH, disputerH),
          R7 -> geColl(arbPks)
        )
      )
      val disputeExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(disputerH)))
      val (okDisp, costDisp) = verifyTx(IndexedSeq(pendingBox), IndexedSeq(disputedCand), h0 + 100, IndexedSeq(disputeExt)).get
      okDisp shouldBe true
      println(f"[Assertion Bonded Dispute (+10E)]  BlockCost=$costDisp%4d (${costDisp / 10000.0}%.2f%%)")

      // PATH C: 2-of-3 Arbitrators rule ResolvedFalse (status 1 -> 3) -> Honest Disputer wins BOTH bonds (20 ERG)!
      val disputedBox = disputedCand.toBox(txId("ASSERT_DISPUTED"), 0.toShort)
      val finalFalseCand = new ErgoBoxCandidate(
        carryErg, tree, h0 + 200, Colls.fromItems(tok(AssertionNft)),
        disputedBox.additionalRegisters.toMap.updated(R5, LongArrayConstant(Array(3L, deadline, bondErg)))
      )
      val disputerWins20 = new ErgoBoxCandidate(2L * bondErg, disputerTree, h0 + 200, Colls.emptyColl, Map(R4 -> ByteArrayConstant(disputedBox.id)))
      val arbExt         = ContextExtension(Map(1.toByte -> LongConstant(3L))) // verdict = 3 (ResolvedFalse)

      val (okArb, costArb) = verifyTx(
        IndexedSeq(disputedBox),
        IndexedSeq(finalFalseCand, disputerWins20),
        h0 + 200,
        IndexedSeq(arbExt),
        secrets = Seq(arbSecs(0), arbSecs(2)) // 2-of-3 arbitrators sign!
      ).get
      okArb shouldBe true
      println(f"[Assertion 2-of-3 Arb Ruling]      BlockCost=$costArb%4d (${costArb / 10000.0}%.2f%% | Liar slashed, Disputer wins 20 ERG!)")

      // NEGATIVE: Single rogue arbitrator (1-of-3) CANNOT settle dispute -> REJECTED!
      assertRejected(
        verifyTx(IndexedSeq(disputedBox), IndexedSeq(finalFalseCand, disputerWins20), h0 + 200, IndexedSeq(arbExt), secrets = Seq(arbSecs(0))),
        "1-of-3 single arbitrator insufficient"
      )
    }
}
