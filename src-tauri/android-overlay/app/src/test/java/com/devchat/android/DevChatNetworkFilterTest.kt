package com.devchat.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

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
}
