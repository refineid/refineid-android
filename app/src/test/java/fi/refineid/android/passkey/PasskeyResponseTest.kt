// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class PasskeyResponseTest {
    @Test
    fun `a registration response names the credential and carries the attestation`() {
        val credentialId = "derived-credential".toByteArray(Charsets.UTF_8)
        val attestationObject = "attestation".toByteArray(Charsets.UTF_8)
        val json =
            JSONObject(
                PasskeyResponse.creation(
                    credentialId = credentialId,
                    attestationObject = attestationObject,
                    authenticatorData = AUTHENTICATOR_DATA,
                    publicKeySpki = PUBLIC_KEY_SPKI,
                    publicKeyAlgorithm = COSE_ALGORITHM_ES384,
                    serializedClientData = CLIENT_DATA,
                ),
            )
        assertEquals("public-key", json.getString("type"))
        assertEquals(PasskeyResponse.encodeBase64Url(credentialId), json.getString("id"))
        assertEquals(PasskeyResponse.encodeBase64Url(credentialId), json.getString("rawId"))
        assertEquals("platform", json.getString("authenticatorAttachment"))
        val response = json.getJSONObject("response")
        assertEquals(
            PasskeyResponse.encodeBase64Url(attestationObject),
            response.getString("attestationObject"),
        )
        assertEquals(CLIENT_DATA, String(decode(response.getString("clientDataJSON")), Charsets.UTF_8))
        assertTrue(decode(response.getString("authenticatorData")).contentEquals(AUTHENTICATOR_DATA))
        assertEquals(COSE_ALGORITHM_ES384, response.getInt("publicKeyAlgorithm"))
        assertEquals("internal", response.getJSONArray("transports").getString(0))
    }

    @Test
    fun `an assertion without a stored handle omits it`() {
        val json =
            JSONObject(
                PasskeyResponse.assertion(
                    credentialId = "derived-credential".toByteArray(Charsets.UTF_8),
                    authenticatorData = "authenticator-data".toByteArray(Charsets.UTF_8),
                    signature = "signature".toByteArray(Charsets.UTF_8),
                    serializedClientData = CLIENT_DATA,
                    userHandle = null,
                ),
            )
        assertEquals("platform", json.getString("authenticatorAttachment"))
        assertFalse(json.getJSONObject("response").has("userHandle"))
    }

    @Test
    fun `an assertion with a stored handle returns it`() {
        val handle = "account-handle".toByteArray(Charsets.UTF_8)
        val json =
            JSONObject(
                PasskeyResponse.assertion(
                    credentialId = "derived-credential".toByteArray(Charsets.UTF_8),
                    authenticatorData = "authenticator-data".toByteArray(Charsets.UTF_8),
                    signature = "signature".toByteArray(Charsets.UTF_8),
                    serializedClientData = CLIENT_DATA,
                    userHandle = handle,
                ),
            )
        assertTrue(
            decode(json.getJSONObject("response").getString("userHandle")).contentEquals(handle),
        )
    }

    private fun decode(text: String): ByteArray = Base64.getUrlDecoder().decode(text)

    private companion object {
        private val AUTHENTICATOR_DATA = "authenticator-data".toByteArray(Charsets.UTF_8)
        private val PUBLIC_KEY_SPKI = "public-key-spki".toByteArray(Charsets.UTF_8)

        private const val CLIENT_DATA =
            "{\"type\":\"webauthn.create\",\"challenge\":\"challenge\"," +
                "\"origin\":\"https://example.test\",\"crossOrigin\":false}"
    }
}
