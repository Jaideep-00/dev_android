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
}
