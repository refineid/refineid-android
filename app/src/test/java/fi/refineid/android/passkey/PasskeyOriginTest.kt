// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PasskeyOriginTest {
    @Test
    fun `an https origin covers its own host and the domains under it`() {
        val origin = requireNotNull(PasskeyOrigin.of("https://login.example.test"))
        assertTrue(origin.covers(requireNotNull(RelyingPartyId.of("example.test"))))
        assertTrue(origin.covers(requireNotNull(RelyingPartyId.of("login.example.test"))))
        assertFalse(origin.covers(requireNotNull(RelyingPartyId.of("other.test"))))
    }

    @Test
    fun `the host loses its port, path and case`() {
        val origin = requireNotNull(PasskeyOrigin.of("https://Example.Test:8443/sign-in?next=1"))
        assertEquals("example.test", origin.host)
    }

    @Test
    fun `plain http is an origin only on the loopback name`() {
        assertEquals("localhost", requireNotNull(PasskeyOrigin.of("http://localhost:8099/probe")).host)
        assertNull(PasskeyOrigin.of("http://example.test"))
    }

    @Test
    fun `a name that only begins with the loopback name is another site`() {
        assertNull(PasskeyOrigin.of("http://localhost.example.test"))
        assertNull(PasskeyOrigin.of("http://localhostevil.test:8099"))
    }

    @Test
    fun `an address carrying user information names no site`() {
        assertNull(PasskeyOrigin.of("https://example.test@evil.test"))
        assertNull(PasskeyOrigin.of("http://localhost@evil.test"))
    }

    @Test
    fun `a port that is not a number is refused`() {
        assertNull(PasskeyOrigin.of("https://example.test:eighty"))
        assertNull(PasskeyOrigin.of("https://example.test:"))
    }

    @Test
    fun `a host with an empty label or a port out of range is refused`() {
        assertNull(PasskeyOrigin.of("https://.example.test"))
        assertNull(PasskeyOrigin.of("https://example..test"))
        assertNull(PasskeyOrigin.of("https://example.test:0"))
        assertNull(PasskeyOrigin.of("https://example.test:65536"))
    }

    @Test
    fun `a value that is not a web origin is refused`() {
        assertNull(PasskeyOrigin.of(null))
        assertNull(PasskeyOrigin.of(""))
        assertNull(PasskeyOrigin.of("ftp://example.test"))
        assertNull(PasskeyOrigin.of("example.test"))
        assertNull(PasskeyOrigin.of("https://"))
    }
}
