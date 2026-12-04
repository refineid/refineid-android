// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.browser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

internal class BrowserAddressTest {
    @Test
    fun siteRootKeepsTheHostAlone() {
        val address = BrowserAddress.of("https://example.fi")

        assertEquals("example.fi", address?.host)
        assertEquals("", address?.rest)
        assertEquals("example.fi", address?.text)
    }

    @Test
    fun pathStaysOutOfTheHost() {
        val address = BrowserAddress.of("https://example.fi/identify?lang=fi#top")

        assertEquals("example.fi", address?.host)
        assertEquals("/identify?lang=fi#top", address?.rest)
    }

    @Test
    fun theWwwPrefixStaysWithTheHost() {
        val address = BrowserAddress.of("https://www.example.fi/login")

        assertEquals("www.example.fi", address?.host)
        assertEquals("www.example.fi/login", address?.text)
    }

    @Test
    fun aPortStaysWithTheHost() {
        val address = BrowserAddress.of("https://example.fi:8443/login")

        assertEquals("example.fi:8443", address?.host)
        assertEquals("/login", address?.rest)
    }

    @Test
    fun aQueryWithoutAPathStaysOutOfTheHost() {
        val address = BrowserAddress.of("https://example.fi?q=1")

        assertEquals("example.fi", address?.host)
        assertEquals("?q=1", address?.rest)
    }

    @Test
    fun userInformationIsRefused() {
        // The host answers here, whatever the part before the @ says.
        assertNull(BrowserAddress.of("https://suomi.fi@example.fi/login"))
        assertNull(BrowserAddress.of("https://@example.fi/login"))
    }

    @Test
    fun anAddressTheWebViewWouldReadDifferentlyIsRefused() {
        // A backslash ends the authority for the platform's reader.
        assertNull(BrowserAddress.of("https://example.fi\\@example.com/login"))
    }

    @Test
    fun theLoopbackNameIsReachableWithoutTls() {
        val address = BrowserAddress.of("http://localhost:8099/?auto=reg")

        assertEquals("localhost:8099", address?.host)
        assertEquals("/?auto=reg", address?.rest)
    }

    @Test
    fun plainHttpIsRefusedAnywhereButLoopback() {
        assertNull(BrowserAddress.of("http://127.0.0.1:8099/"))
        assertNull(BrowserAddress.of("http://localhost.example.fi/"))
        assertNull(BrowserAddress.of("http://localhost@example.fi/"))
    }

    @Test
    fun anythingButHttpsWithAHostIsRefused() {
        assertNull(BrowserAddress.of(""))
        assertNull(BrowserAddress.of("http://example.fi/"))
        assertNull(BrowserAddress.of("https://"))
        assertNull(BrowserAddress.of("https:///login"))
        assertNull(BrowserAddress.of("https://:8443/login"))
    }
}
