package digital.shear.shear_privacy_vpn.rpt

import java.math.BigInteger
import java.util.Locale

/**
 * The node catalog: one exit, shown as ShearVPN. Copied from spv/nodes.json (a unit test
 * checks the two stay the same). Each node is pinned by its ElGamal public key: the
 * client only completes a hello with the holder of that key, so a wrong host behind
 * the name cannot pose as the node.
 */
internal class NodeEntry(val country: String, val label: String, val host: String, val port: Int, val publicHex: String) {
    val public: BigInteger by lazy { ElGamal.importPublic(hex(publicHex)) }
}

internal object Nodes {
    val SHEARVPN = NodeEntry(
        country = "FI",
        label = "ShearVPN",
        host = "p2p.shear.digital",
        port = 44044,
        publicHex = "d791b27329ea785c7077e756829ed6c3a1bbd0ae3d04e1780ed530dd9e2b6a7e304562fba69807a63734472eec857a96" +
            "4f1e723d03c36899a80699a0b92716824875025df7eb69f7a3c4ec6c7a87015a5e37b281354051269e10fcaa4e331bcf" +
            "5acfd8871cefb6e3076b8ddb3f02a3aa3d88e9bbc7729d97858029f93be041e32a5efb8cc325a4e6fcaf18b590f67d18" +
            "0def90fe98d3eca34b1de8f68c11db9348fb58d995fe33c072de6f2e107ce71b8a097c8d549c3f8c7bd8f6ef7f5b5226" +
            "c764dbeac4599914fe6c3882f41357ca89bbe5745b49dd072529ddbd5baa990a81891ba2a804125c1da3cfbf118779ef" +
            "2c85eba5161cd22222bc32bb5be69181",
    )

    val CATALOG: List<NodeEntry> = listOf(SHEARVPN)

    fun forCountry(country: String, catalog: List<NodeEntry> = CATALOG): NodeEntry? {
        val c = country.uppercase(Locale.ROOT)
        return catalog.firstOrNull { it.country == c }
    }
}

internal fun hex(s: String): ByteArray {
    require(s.length % 2 == 0) { "odd hex" }
    return ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
}

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }
