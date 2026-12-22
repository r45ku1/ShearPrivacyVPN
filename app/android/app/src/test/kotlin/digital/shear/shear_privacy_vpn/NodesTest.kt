package digital.shear.shear_privacy_vpn

import digital.shear.shear_privacy_vpn.rpt.Nodes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

class NodesTest {
    @Test
    fun theCatalogIsSpvNodesJson() {
        val nodes = Repo.json("spv/nodes.json")["nodes"] as List<*>
        assertEquals(Nodes.CATALOG.size, nodes.size)
        val n = nodes[0] as Map<*, *>
        val k = Nodes.SHEARVPN
        assertEquals(n["country"], k.country)
        assertEquals(n["label"], k.label)
        assertEquals(n["host"], k.host)
        assertEquals((n["port"] as Long).toInt(), k.port)
        assertEquals(n["public"], k.publicHex)
        k.public // a malformed key would throw here
    }

    @Test
    fun shearVpnOnly() {
        assertSame(Nodes.SHEARVPN, Nodes.forCountry("fi"))
        assertNull(Nodes.forCountry("SE"))
        assertNull(Nodes.forCountry(""))
    }
}
