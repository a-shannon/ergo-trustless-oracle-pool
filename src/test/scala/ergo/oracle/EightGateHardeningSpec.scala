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

class EightGateHardeningSpec extends AnyFlatSpec with Matchers {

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
  // SUITE 1 (GATE 7 CRITICAL + GATE 3 + GATE 1): SlashingMedianOracle + StakedReporterBox
  // =================================================================================================
  "SlashingMedianOracle + StakedReporterBox (8-Gate Hardening)" should
    "block Gate 7 0-sig co-spend drain of StakedReporterBoxes & companion LockBoxes, reject EIP-39-legal stale creationHeight, and allow solo rent refresh" in {
      val (poolTree, _) = OracleContracts.compileV6(OracleContracts.SlashingMedianOracleScript, OracleContracts.poolEnv(PoolNft, ReporterTok))
      val (repTree, _)  = OracleContracts.compileV6(OracleContracts.StakedReporterBoxScript, OracleContracts.reporterEnv(PoolNft))

      val h0        = 2_800_000
      val tolBps    = 500L
      val slashPen  = OneErg
      val baseRew   = 10_000_000L
      val initStake = 5L * OneErg
      val poolErg   = 50L * OneErg

      val poolBox = new ErgoBox(
        poolErg, poolTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> LongArrayConstant(Array(100_000L, 1L, h0.toLong, 3L, tolBps, slashPen, baseRew))),
        txId("POOL_8G"), 0.toShort, h0
      )
      val repSecs = (0 until 3).map(_ => DLogProverInput.random())
      val repBoxes = repSecs.zipWithIndex.map { case (sec, i) =>
        new ErgoBox(
          initStake, repTree, Colls.fromItems(tok(ReporterTok)),
          Map(R4 -> LongArrayConstant(Array(100_000L, 2L)), R5 -> GroupElementConstant(CGroupElement(sec.publicImage.value))),
          txId(s"REP_8G_$i"), i.toShort, h0 + 1
        )
      }

      // 1) GATE 7 CRITICAL EXPLOIT: 0-sig, 0-capital co-spend [SlashingMedianOracle, StakedReporterBox_0..2]
      //    taking permissionless top-up/refresh branch on pool to steal 100% of reporter stakes & reporterTokenIds!
      val attackerTree = p2pkTree()
      val hijackPoolOut = new ErgoBoxCandidate(
        poolErg + 10_000_000L, poolTree, h0 + 5, Colls.fromItems(tok(PoolNft)),
        poolBox.additionalRegisters
      )
      val attackerLoot = new ErgoBoxCandidate(
        3L * initStake - 10_000_000L, attackerTree, h0 + 5,
        Colls.fromItems(tok(ReporterTok), tok(ReporterTok), tok(ReporterTok))
      )
      assertRejected(
        verifyTx(poolBox +: repBoxes.toIndexedSeq, IndexedSeq(hijackPoolOut, attackerLoot), h0 + 5),
        "GATE 7 CRITICAL: 0-sig co-spend drain of all StakedReporterBoxes via pool top-up/refresh"
      )

      // 2) GATE 7 CRITICAL EXPLOIT #2: External companion NftGatedTreasuryLock unlocked by INPUTS.exists(poolNftId)
      val (lockTree, _) = OracleContracts.compileV6(
        "{ sigmaProp(INPUTS.exists({ (b: Box) => b.tokens.size > 0 && b.tokens(0)._1 == poolNftId })) }",
        OracleContracts.reporterEnv(PoolNft)
      )
      val lockBox = new ErgoBox(100L * OneErg, lockTree, Colls.emptyColl, Map.empty, txId("EXT_LOCK"), 0.toShort, h0)
      val lockLoot = new ErgoBoxCandidate(100L * OneErg - 10_000_000L, attackerTree, h0 + 5)
      assertRejected(
        verifyTx(IndexedSeq(poolBox, lockBox), IndexedSeq(hijackPoolOut, lockLoot), h0 + 5),
        "GATE 7 CRITICAL: 0-sig co-spend drain of external NftGatedTreasuryLock via pool refresh"
      )

      // 3) GATE 3: EIP-39-legal stale creationHeight == SELF.creationHeight on solo rent refresh MUST BE REJECTED!
      //    Both at h0 + 3 (within 5 blocks!) AND at h0 + 100!
      val staleRefresh3 = new ErgoBoxCandidate(poolErg - 1_000_000L, poolTree, h0, Colls.fromItems(tok(PoolNft)), poolBox.additionalRegisters)
      val feeOut3       = new ErgoBoxCandidate(1_000_000L, p2pkTree(), h0 + 3)
      assertRejected(verifyTx(IndexedSeq(poolBox), IndexedSeq(staleRefresh3, feeOut3), h0 + 3), "EIP-39-legal stale creationHeight == SELF.creationHeight at +3 blocks")

      val staleRefresh100 = new ErgoBoxCandidate(poolErg - 1_000_000L, poolTree, h0, Colls.fromItems(tok(PoolNft)), poolBox.additionalRegisters)
      val feeOut100       = new ErgoBoxCandidate(1_000_000L, p2pkTree(), h0 + 100)
      assertRejected(verifyTx(IndexedSeq(poolBox), IndexedSeq(staleRefresh100, feeOut100), h0 + 100), "EIP-39-legal stale creationHeight == SELF.creationHeight at +100 blocks")

      // Positive: Solo INPUTS.size == 1 rent refresh advancing creationHeight to h0 + 100 SUCCEEDS!
      val validRefresh = new ErgoBoxCandidate(poolErg - 1_000_000L, poolTree, h0 + 100, Colls.fromItems(tok(PoolNft)), poolBox.additionalRegisters)
      val resRef = verifyTx(IndexedSeq(poolBox), IndexedSeq(validRefresh, feeOut100), h0 + 100)
      resRef.isSuccess shouldBe true
      resRef.get._1 shouldBe true

      // 4) GATE 1: Negative slashPen (rewards malicious outliers!) MUST BE REJECTED!
      val negSlashPool = new ErgoBox(
        poolErg, poolTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> LongArrayConstant(Array(100_000L, 1L, h0.toLong, 3L, tolBps, -OneErg, baseRew))),
        txId("POOL_NEGSLASH"), 0.toShort, h0
      )
      val hRefresh = h0 + 30
      val negSlashSucc = new ErgoBoxCandidate(
        poolErg - 3L * baseRew, poolTree, hRefresh, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> LongArrayConstant(Array(100_000L, 2L, hRefresh.toLong, 3L, tolBps, -OneErg, baseRew)))
      )
      val repOuts = repBoxes.map(b => new ErgoBoxCandidate(initStake + baseRew, repTree, hRefresh, Colls.fromItems(tok(ReporterTok)), b.additionalRegisters))
      assertRejected(verifyTx(negSlashPool +: repBoxes.toIndexedSeq, negSlashSucc +: repOuts.toIndexedSeq, hRefresh), "negative slashPen")

      // 5) GATE 1: StakedReporterBox unilateral update with identity pk == G^0 or price == 0 rejected
      val idRep = new ErgoBox(
        initStake, repTree, Colls.fromItems(tok(ReporterTok)),
        Map(R4 -> LongArrayConstant(Array(100_000L, 1L)), R5 -> GroupElementConstant(CGroupElement(CryptoConstants.dlogGroup.identity))),
        txId("ID_REP"), 0.toShort, h0
      )
      val idRepOut = new ErgoBoxCandidate(initStake, repTree, h0 + 1, Colls.fromItems(tok(ReporterTok)), idRep.additionalRegisters)
      assertRejected(verifyTx(IndexedSeq(idRep), IndexedSeq(idRepOut), h0 + 1), "identity GroupElement reporterPk bypass")

      val zeroPriceOut = new ErgoBoxCandidate(
        initStake, repTree, h0 + 1, Colls.fromItems(tok(ReporterTok)),
        Map(R4 -> LongArrayConstant(Array(0L, 2L)), R5 -> repBoxes(0).additionalRegisters(R5))
      )
      assertRejected(verifyTx(IndexedSeq(repBoxes(0)), IndexedSeq(zeroPriceOut), h0 + 1, secrets = Seq(repSecs(0))), "reporter unilateral update with price == 0")
    }

  // =================================================================================================
  // SUITE 2 (GATE 1, 4, 7): OptimisticAssertionVault — Double-Satisfaction, Duplicate/Identity Arbs & Bounds
  // =================================================================================================
  "OptimisticAssertionVault (8-Gate Hardening)" should
    "block cross-protocol double-satisfaction (require R4==SELF.id), duplicate/identity arbitrators, and zero/negative bondErg" in {
      val (tree, _) = OracleContracts.compileV6(OracleContracts.OptimisticAssertionVaultScript, OracleContracts.assertionEnv(AssertionNft))

      val claimHash    = Blake2b256.hash("FACT:HARDENING_CHECK".getBytes("UTF-8"))
      val asserterTree = p2pkTree()
      val disputerTree = p2pkTree()
      val asserterH    = Blake2b256.hash(asserterTree.bytes)
      val disputerH    = Blake2b256.hash(disputerTree.bytes)
      val arbSecs      = (0 until 3).map(_ => DLogProverInput.random())
      val arbPks       = arbSecs.map(_.publicImage.value)
      val h0           = 2_900_000
      val deadline     = h0 + 720L
      val bondErg      = 10L * OneErg
      val carryErg     = OracleContracts.MinBoxErg

      val pendingBox = new ErgoBox(
        carryErg + bondErg, tree, Colls.fromItems(tok(AssertionNft)),
        Map(
          R4 -> ByteArrayConstant(claimHash),
          R5 -> LongArrayConstant(Array(0L, deadline, bondErg)),
          R6 -> bytesColl(asserterH, new Array[Byte](32)),
          R7 -> geColl(arbPks)
        ),
        txId("ASS_PEND_8G"), 0.toShort, h0
      )

      // 1) GATE 4/7 HIGH: Unbound payout (missing R4 == SELF.id) enables cross-protocol double-satisfaction -> MUST BE REJECTED!
      val finalTrueCand = new ErgoBoxCandidate(
        carryErg, tree, deadline.toInt, Colls.fromItems(tok(AssertionNft)),
        pendingBox.additionalRegisters.toMap.updated(R5, LongArrayConstant(Array(2L, deadline, bondErg)))
      )
      val unboundPayout = new ErgoBoxCandidate(bondErg, asserterTree, deadline.toInt) // NO R4 == SELF.id!
      assertRejected(verifyTx(IndexedSeq(pendingBox), IndexedSeq(finalTrueCand, unboundPayout), deadline.toInt), "double-satisfaction: payout missing R4 == SELF.id")

      // 2) GATE 1 CRITICAL: Duplicate arbitrator key in R7 allows 1-of-3 single arbitrator to settle dispute!
      val dupArbDisputed = new ErgoBox(
        carryErg + 2L * bondErg, tree, Colls.fromItems(tok(AssertionNft)),
        Map(
          R4 -> ByteArrayConstant(claimHash),
          R5 -> LongArrayConstant(Array(1L, deadline, bondErg)),
          R6 -> bytesColl(asserterH, disputerH),
          R7 -> geColl(Seq(arbPks(0), arbPks(0), arbPks(2))) // arb0 duplicated!
        ),
        txId("ASS_DUP_ARB"), 0.toShort, h0 + 10
      )
      val dupFinal = new ErgoBoxCandidate(
        carryErg, tree, h0 + 20, Colls.fromItems(tok(AssertionNft)),
        dupArbDisputed.additionalRegisters.toMap.updated(R5, LongArrayConstant(Array(3L, deadline, bondErg)))
      )
      val dupWin = new ErgoBoxCandidate(2L * bondErg, disputerTree, h0 + 20, Colls.emptyColl, Map(R4 -> ByteArrayConstant(dupArbDisputed.id)))
      val arbExt = ContextExtension(Map(1.toByte -> LongConstant(3L)))
      assertRejected(
        verifyTx(IndexedSeq(dupArbDisputed), IndexedSeq(dupFinal, dupWin), h0 + 20, IndexedSeq(arbExt), secrets = Seq(arbSecs(0))),
        "duplicate arbitrator key allows 1-of-3 quorum bypass"
      )

      // 3) GATE 1 CRITICAL: Identity arbitrator key (G^0) in R7 allows 1-of-3 or 0-of-3 bypass!
      val idArbDisputed = new ErgoBox(
        carryErg + 2L * bondErg, tree, Colls.fromItems(tok(AssertionNft)),
        Map(
          R4 -> ByteArrayConstant(claimHash),
          R5 -> LongArrayConstant(Array(1L, deadline, bondErg)),
          R6 -> bytesColl(asserterH, disputerH),
          R7 -> geColl(Seq(CryptoConstants.dlogGroup.identity, arbPks(1), arbPks(2)))
        ),
        txId("ASS_ID_ARB"), 0.toShort, h0 + 10
      )
      val idFinal = new ErgoBoxCandidate(
        carryErg, tree, h0 + 20, Colls.fromItems(tok(AssertionNft)),
        idArbDisputed.additionalRegisters.toMap.updated(R5, LongArrayConstant(Array(3L, deadline, bondErg)))
      )
      val idWin = new ErgoBoxCandidate(2L * bondErg, disputerTree, h0 + 20, Colls.emptyColl, Map(R4 -> ByteArrayConstant(idArbDisputed.id)))
      assertRejected(
        verifyTx(IndexedSeq(idArbDisputed), IndexedSeq(idFinal, idWin), h0 + 20, IndexedSeq(arbExt), secrets = Seq(arbSecs(1))),
        "identity arbitrator GroupElement quorum bypass"
      )

      // 4) GATE 1: Zero/negative bondErg on dispute MUST BE REJECTED!
      val negBondBox = new ErgoBox(
        carryErg + bondErg, tree, Colls.fromItems(tok(AssertionNft)),
        Map(
          R4 -> ByteArrayConstant(claimHash),
          R5 -> LongArrayConstant(Array(0L, deadline, -OneErg)),
          R6 -> bytesColl(asserterH, new Array[Byte](32)),
          R7 -> geColl(arbPks)
        ),
        txId("ASS_NEGBOND"), 0.toShort, h0
      )
      val negDispCand = new ErgoBoxCandidate(
        carryErg + bondErg - OneErg, tree, h0 + 10, Colls.fromItems(tok(AssertionNft)),
        Map(
          R4 -> ByteArrayConstant(claimHash),
          R5 -> LongArrayConstant(Array(1L, deadline, -OneErg)),
          R6 -> bytesColl(asserterH, disputerH),
          R7 -> geColl(arbPks)
        )
      )
      assertRejected(
        verifyTx(IndexedSeq(negBondBox), IndexedSeq(negDispCand), h0 + 10, IndexedSeq(ContextExtension(Map(0.toByte -> ByteArrayConstant(disputerH))))),
        "negative bondErg drain on dispute"
      )
    }

  // =================================================================================================
  // GATE 5: Worst-Case Serialized ErgoBox <= 4,096 B for ALL 3 Contracts
  // =================================================================================================
  "Gate 5 (Worst-Case ErgoBox Serialization)" should "stay strictly <= 4,096 B for every TRUSTLESS-ORACLE-POOL contract" in {
    val (poolTree, poolBytes) = OracleContracts.compileV6(OracleContracts.SlashingMedianOracleScript, OracleContracts.poolEnv(PoolNft, ReporterTok))
    val (repTree, repBytes)   = OracleContracts.compileV6(OracleContracts.StakedReporterBoxScript, OracleContracts.reporterEnv(PoolNft))
    val (assTree, assBytes)   = OracleContracts.compileV6(OracleContracts.OptimisticAssertionVaultScript, OracleContracts.assertionEnv(AssertionNft))

    val worstPool = new ErgoBox(
      Long.MaxValue / 2L, poolTree, Colls.fromItems(tok(PoolNft)),
      Map(R4 -> LongArrayConstant(Array(Long.MaxValue / 2L, Long.MaxValue - 1L, Int.MaxValue.toLong, 101L, 10000L, OneErg, OneErg))),
      txId("WORST_POOL"), Short.MaxValue, Int.MaxValue
    )
    val worstRep = new ErgoBox(
      Long.MaxValue / 2L, repTree, Colls.fromItems(tok(ReporterTok)),
      Map(R4 -> LongArrayConstant(Array(Long.MaxValue / 2L, Long.MaxValue - 1L)), R5 -> GroupElementConstant(DLogProverInput.random().publicImage.value)),
      txId("WORST_REP"), Short.MaxValue, Int.MaxValue
    )
    val worstAss = new ErgoBox(
      Long.MaxValue / 2L, assTree, Colls.fromItems(tok(AssertionNft)),
      Map(
        R4 -> ByteArrayConstant(Blake2b256.hash("MAX_CLAIM".getBytes("UTF-8"))),
        R5 -> LongArrayConstant(Array(3L, Int.MaxValue.toLong, 40_000_000_000_000_000L)),
        R6 -> bytesColl(Blake2b256.hash("A".getBytes("UTF-8")), Blake2b256.hash("D".getBytes("UTF-8"))),
        R7 -> geColl((0 until 3).map(_ => DLogProverInput.random().publicImage.value))
      ),
      txId("WORST_ASS"), Short.MaxValue, Int.MaxValue
    )

    val pLen = ErgoBox.sigmaSerializer.toBytes(worstPool).length
    val rLen = ErgoBox.sigmaSerializer.toBytes(worstRep).length
    val aLen = ErgoBox.sigmaSerializer.toBytes(worstAss).length
    println(f"[Gate 5 ORACLE] SlashingMedianOracle:     ErgoTree=${poolBytes.length}%4d B | WorstErgoBox=$pLen%4d B (<= 4096)")
    println(f"[Gate 5 ORACLE] StakedReporterBox:        ErgoTree=${repBytes.length}%4d B | WorstErgoBox=$rLen%4d B (<= 4096)")
    println(f"[Gate 5 ORACLE] OptimisticAssertionVault: ErgoTree=${assBytes.length}%4d B | WorstErgoBox=$aLen%4d B (<= 4096)")
    pLen should be <= 4096
    rLen should be <= 4096
    aLen should be <= 4096
  }
}
