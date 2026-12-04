// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BrowserDesktopSiteTest {
    @Test
    fun desktopUserAgentReplacesAndroidPlatformAndRemovesMobileAndWebViewTokens() {
        val mobileUa =
            "Mozilla/5.0 (Linux; Android 16; SM-S901B Build/BP2A.250605.031.A3; wv) " +
                "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/158.0.8127.46 " +
                "Mobile Safari/537.36"
        val desktopUa = BrowserDesktopSiteController.desktopUserAgent(mobileUa)
        assertEquals(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) " +
                "Chrome/158.0.8127.46 Safari/537.36",
            desktopUa,
        )
        assertFalse(desktopUa.contains("Android"))
        assertFalse(desktopUa.contains("Mobile"))
        assertFalse(desktopUa.contains("; wv"))
        assertTrue(desktopUa.contains("X11; Linux x86_64"))
    }
}
