package ergo.oracle

import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}
import java.time.Duration

/**
  * CLI for `ergo-trustless-oracle-pool`:
  *   - `demo`: compiles all 3 Sigma v6 oracle & truth-machine contracts and prints mainnet P2S addresses.
  *   - `node-parity <nodeBaseUrl>`: verifies 3/3 byte-for-byte parity against an official Ergo v6 reference node.
  */
object OracleApp {

  def main(args: Array[String]): Unit = {
    args.headOption.getOrElse("demo").toLowerCase match {
      case "demo"        => runDemo()
      case "node-parity" => runNodeParity(args.drop(1))
      case other =>
        System.err.println(s"Unknown command: $other (expected demo | node-parity <url>)")
        sys.exit(1)
    }
  }

  private def runDemo(): Unit = {
    println("============================================================================================")
    println("  ERGO TRUSTLESS ORACLE POOL — SLASHING MEDIAN & OPTIMISTIC TRUTH MACHINE (Sigma v6)")
    println("============================================================================================")
    val poolNft = Blake2b256.hash("SLASHING_ORACLE_POOL_NFT_V1".getBytes("UTF-8"))
    val repTok  = Blake2b256.hash("STAKED_REPORTER_TOKEN_V1".getBytes("UTF-8"))
    val assNft  = Blake2b256.hash("OPTIMISTIC_ASSERTION_NFT_V1".getBytes("UTF-8"))

    val specs = Seq(
      "SlashingMedianOracle"     -> OracleContracts.compileV6(OracleContracts.SlashingMedianOracleScript, OracleContracts.poolEnv(poolNft, repTok)),
      "StakedReporterBox"        -> OracleContracts.compileV6(OracleContracts.StakedReporterBoxScript, OracleContracts.reporterEnv(poolNft)),
      "OptimisticAssertionVault" -> OracleContracts.compileV6(OracleContracts.OptimisticAssertionVaultScript, OracleContracts.assertionEnv(assNft))
    )
    specs.foreach { case (name, (tree, bytes)) =>
      println(f"  [$name%-26s] ErgoTree = ${bytes.length}%4d B | Mainnet P2S: ${OracleContracts.p2sAddress(tree, mainnet = true).take(28)}...")
    }
  }

  private def jsonString(s: String): String =
    "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "") + "\""

  private def runNodeParity(args: Array[String]): Unit = {
    val nodeUrl = args.headOption.getOrElse("http://127.0.0.1:9052").stripSuffix("/")
    val pHex    = Base16.encode(Blake2b256.hash("SLASHING_ORACLE_POOL_NFT_V1".getBytes("UTF-8")))
    val rHex    = Base16.encode(Blake2b256.hash("STAKED_REPORTER_TOKEN_V1".getBytes("UTF-8")))
    val aHex    = Base16.encode(Blake2b256.hash("OPTIMISTIC_ASSERTION_NFT_V1".getBytes("UTF-8")))

    val poolSrc =
      s"""{
         |  val poolNftId       = fromBase16("$pHex")
         |  val reporterTokenId = fromBase16("$rHex")
         |  val epochLength     = 30L
         |  val minBoxErg       = 1000000L
         |${OracleContracts.SlashingMedianOracleScript.stripPrefix("{")}""".stripMargin

    val repSrc =
      s"""{
         |  val poolNftId = fromBase16("$pHex")
         |${OracleContracts.StakedReporterBoxScript.stripPrefix("{")}""".stripMargin

    val assSrc =
      s"""{
         |  val assertionNftId = fromBase16("$aHex")
         |  val minBoxErg      = 1000000L
         |${OracleContracts.OptimisticAssertionVaultScript.stripPrefix("{")}""".stripMargin

    val contracts = Seq("SlashingMedianOracle" -> poolSrc, "StakedReporterBox" -> repSrc, "OptimisticAssertionVault" -> assSrc)
    val client    = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
    contracts.foreach { case (name, src) =>
      val (localTree, localBytes) = OracleContracts.compileV6(src)
      val localHex                = Base16.encode(localBytes)
      val localAddr               = OracleContracts.p2sAddress(localTree, mainnet = false)

      val req1 = HttpRequest
        .newBuilder(URI.create(s"$nodeUrl/script/p2sAddress"))
        .timeout(Duration.ofSeconds(10))
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(s"""{"source": ${jsonString(src)}, "treeVersion": 3}"""))
        .build()
      val res1 = client.send(req1, HttpResponse.BodyHandlers.ofString())
      require(res1.statusCode() == 200, s"/script/p2sAddress HTTP ${res1.statusCode()}: ${res1.body()}")
      val nodeAddr = """"address"\s*:\s*"([^"]+)"""".r.findFirstMatchIn(res1.body()).get.group(1)

      val req2 = HttpRequest.newBuilder(URI.create(s"$nodeUrl/script/addressToTree/$nodeAddr")).GET().build()
      val res2 = client.send(req2, HttpResponse.BodyHandlers.ofString())
      require(res2.statusCode() == 200, s"/script/addressToTree HTTP ${res2.statusCode()}: ${res2.body()}")
      val nodeTreeHex = """"tree"\s*:\s*"([0-9a-fA-F]+)"""".r.findFirstMatchIn(res2.body()).get.group(1)

      val exact = nodeTreeHex.equalsIgnoreCase(localHex) && nodeAddr == localAddr
      println(f"  [$name%-26s] exactByteMatch=$exact%-5s | bytes=${localBytes.length}%4d | testnetP2S=${nodeAddr.take(24)}...")
      require(exact, s"Parity mismatch for $name!")
    }
    println("ALL 3/3 TRUSTLESS ORACLE CONTRACTS VERIFIED 100% BYTE-FOR-BYTE AGAINST OFFICIAL ERGO v6 REFERENCE NODE!")
  }
}
