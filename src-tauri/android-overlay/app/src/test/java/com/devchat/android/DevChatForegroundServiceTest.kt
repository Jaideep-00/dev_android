package com.devchat.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DevChatForegroundServiceTest {
    @Test
    fun foregroundServiceStateTransitionsRespectBackgroundAndIdleRules() {
        // Stopping when already inactive is a no-op so idle services are never touched unnecessarily.
        val idleStop = DevChatAndroidBridge.transitionForegroundServiceState(
            requestedActive = false,
            appInForeground = true,
            currentlyActive = false,
        )
        assertFalse(idleStop.nextActive)
        assertEquals(DevChatAndroidBridge.FgsAction.NONE, idleStop.action)

        // Starting while in foreground activates the service.
        val fgStart = DevChatAndroidBridge.transitionForegroundServiceState(
            requestedActive = true,
            appInForeground = true,
            currentlyActive = false,
        )
        assertTrue(fgStart.nextActive)
        assertEquals(DevChatAndroidBridge.FgsAction.START_OR_UPDATE, fgStart.action)

        // Updating progress while already active and now backgrounded is permitted.
        val bgUpdateExisting = DevChatAndroidBridge.transitionForegroundServiceState(
            requestedActive = true,
            appInForeground = false,
            currentlyActive = true,
        )
        assertTrue(bgUpdateExisting.nextActive)
        assertEquals(DevChatAndroidBridge.FgsAction.START_OR_UPDATE, bgUpdateExisting.action)

        // Attempting to cold-start a new service while backgrounded reports blocked instead of crashing.
        val bgColdStart = DevChatAndroidBridge.transitionForegroundServiceState(
            requestedActive = true,
            appInForeground = false,
            currentlyActive = false,
        )
        assertFalse(bgColdStart.nextActive)
        assertEquals(DevChatAndroidBridge.FgsAction.BLOCKED_BACKGROUND, bgColdStart.action)

        // Stopping an active service transitions cleanly to STOP.
        val activeStop = DevChatAndroidBridge.transitionForegroundServiceState(
            requestedActive = false,
            appInForeground = false,
            currentlyActive = true,
        )
        assertFalse(activeStop.nextActive)
        assertEquals(DevChatAndroidBridge.FgsAction.STOP, activeStop.action)
    }

    @Test
    fun detachOnlyAbortsPendingRequestsWhenTrackedActivityIsFinishing() {
        assertFalse(
            DevChatAndroidBridge.shouldAbortPendingRequestsOnDetach(
                isSameTrackedActivity = true,
                isActivityFinishing = false,
            ),
        )
        assertFalse(
            DevChatAndroidBridge.shouldAbortPendingRequestsOnDetach(
                isSameTrackedActivity = false,
                isActivityFinishing = true,
            ),
        )
        assertTrue(
            DevChatAndroidBridge.shouldAbortPendingRequestsOnDetach(
                isSameTrackedActivity = true,
                isActivityFinishing = true,
            ),
        )
    }
}
