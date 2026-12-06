package com.devchat.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Inet6Address
import java.net.InetAddress

class DevChatNetworkFilterTest {
    @Test
    fun wifiAndEthernetAllowLocalDiscoveryWithoutInternet() {
        assertTrue(
            DevChatAndroidBridge.isNetworkEligibleForDiscovery(
                isWifi = true,
                isEthernet = false,
                isCellular = false,
                isVpn = false,
                hasInternet = false,
            ),
        )
        assertTrue(
            DevChatAndroidBridge.isNetworkEligibleForDiscovery(
                isWifi = false,
                isEthernet = true,
                isCellular = false,
                isVpn = false,
                hasInternet = false,
            ),
        )
        assertFalse(
            DevChatAndroidBridge.isNetworkEligibleForDiscovery(
                isWifi = false,
                isEthernet = false,
                isCellular = true,
                isVpn = false,
                hasInternet = false,
            ),
        )
        assertTrue(
            DevChatAndroidBridge.isNetworkEligibleForDiscovery(
                isWifi = false,
                isEthernet = false,
                isCellular = true,
                isVpn = false,
                hasInternet = true,
            ),
        )
    }

    @Test
    fun localOnlyWifiDoesNotClaimInternet() {
        assertEquals(
            "Wi-Fi Local-Only (wlan0)",
            DevChatAndroidBridge.formatTransportDescription(
                isWifi = true,
                isEthernet = false,
                isCellular = false,
                isVpn = false,
                hasInternet = false,
                ifaceName = "wlan0",
            ),
        )
        assertEquals(
            "Wi-Fi (wlan0)",
            DevChatAndroidBridge.formatTransportDescription(
                isWifi = true,
                isEthernet = false,
                isCellular = false,
                isVpn = false,
                hasInternet = true,
                ifaceName = "wlan0",
            ),
        )
    }

    @Test
    fun recognizesHotspotAndExcludesCellularAndTunnelNames() {
        assertTrue(DevChatAndroidBridge.isHotspotOrLocalLanInterfaceName("ap0"))
        assertTrue(DevChatAndroidBridge.isHotspotOrLocalLanInterfaceName("swlan0"))
        assertTrue(DevChatAndroidBridge.isHotspotOrLocalLanInterfaceName("wlan1"))
        assertTrue(DevChatAndroidBridge.isHotspotOrLocalLanInterfaceName("eth0"))
        assertFalse(DevChatAndroidBridge.isHotspotOrLocalLanInterfaceName("rmnet0"))
        assertFalse(DevChatAndroidBridge.isHotspotOrLocalLanInterfaceName("tun0"))
        assertFalse(DevChatAndroidBridge.isHotspotOrLocalLanInterfaceName("lo"))
    }

    @Test
    fun selectsUsableIpv4AndGlobalIpv6WhileExcludingLoopbackLinkLocalAndMulticast() {
        val addresses = listOf(
            InetAddress.getByName("127.0.0.1"),
            InetAddress.getByName("0.0.0.0"),
            InetAddress.getByName("224.0.0.251"),
            InetAddress.getByName("169.254.10.2"),
            InetAddress.getByName("fe80::1234"),
            InetAddress.getByName("192.168.43.1"),
            InetAddress.getByName("2001:db8::42"),
        )
        val (ipv4, ipv6) = DevChatAndroidBridge.selectUsableAddresses(addresses)
        assertEquals("192.168.43.1", ipv4)
        assertNotNull(ipv6)
        assertEquals(InetAddress.getByName("2001:db8::42"), InetAddress.getByName(ipv6!!))
        assertFalse(ipv6.contains("%"))

        val scopedGlobal = Inet6Address.getByAddress(
            null,
            InetAddress.getByName("2001:db8::99").address,
            3,
        )
        val (_, strippedV6) = DevChatAndroidBridge.selectUsableAddresses(listOf(scopedGlobal))
        assertNotNull(strippedV6)
        assertFalse(strippedV6!!.contains("%"))
        assertEquals(InetAddress.getByName("2001:db8::99"), InetAddress.getByName(strippedV6))

        val linkLocalOnly = listOf(
            InetAddress.getByName("fe80::1"),
            InetAddress.getByName("169.254.1.1"),
            InetAddress.getByName("::1"),
        )
        val (noneV4, noneV6) = DevChatAndroidBridge.selectUsableAddresses(linkLocalOnly)
        assertNull(noneV4)
        assertNull(noneV6)
    }
}
