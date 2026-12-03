// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PasskeyPrivilegedCallersTest {
    @Test
    fun `the served callers are this build and the system browser`() {
        val trusted = PasskeyPrivilegedCallers.trustedPackages(OWN_PACKAGE)

        assertEquals(OWN_PACKAGE, trusted.first())
        assertTrue(CHROME_PACKAGE in trusted)
    }

    @Test
    fun `the allowlist names the caller and its certificate`() {
        val allowlist = JSONObject(PasskeyPrivilegedCallers.allowlist(CHROME_PACKAGE, listOf(FINGERPRINT)))

        val entry = allowlist.getJSONArray(APPS_KEY).getJSONObject(0)
        assertEquals(TYPE_ANDROID, entry.getString(TYPE_KEY))
        val info = entry.getJSONObject(INFO_KEY)
        assertEquals(CHROME_PACKAGE, info.getString(PACKAGE_NAME_KEY))
        val signature = info.getJSONArray(SIGNATURES_KEY).getJSONObject(0)
        assertEquals(BUILD_RELEASE, signature.getString(BUILD_KEY))
        assertEquals(FINGERPRINT, signature.getString(FINGERPRINT_KEY))
    }

    private companion object {
        private const val OWN_PACKAGE = "fi.refineid.android"
        private const val CHROME_PACKAGE = "com.android.chrome"
        private const val APPS_KEY = "apps"
        private const val TYPE_KEY = "type"
        private const val TYPE_ANDROID = "android"
        private const val INFO_KEY = "info"
        private const val PACKAGE_NAME_KEY = "package_name"
        private const val SIGNATURES_KEY = "signatures"
        private const val BUILD_KEY = "build"
        private const val BUILD_RELEASE = "release"
        private const val FINGERPRINT_KEY = "cert_fingerprint_sha256"

        /** A digest in the colon-separated upper-case form the allowlist carries. */
        private const val FINGERPRINT =
            "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:" +
                "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
    }
}
