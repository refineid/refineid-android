// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class PasskeyRequestOptionsTest {
    private val origin = requireNotNull(PasskeyOrigin.of("https://login.example.test"))

    @Test
    fun `a create request keeps its site, handle and algorithm`() {
        val options =
            requireNotNull(
                PasskeyRequestOptions.creation(
                    createJson(listOf(PasskeyAlgorithm.RS256.coseId)),
                    origin,
                ),
            )
        try {
            assertEquals("example.test", options.relyingPartyId.value)
            assertEquals(USER_HANDLE, String(options.copyUserId(), Charsets.UTF_8))
            assertEquals(listOf(PasskeyAlgorithm.RS256), options.algorithms)
        } finally {
            options.close()
        }
    }

    @Test
    fun `a create request offering only an algorithm this card cannot sign is refused`() {
        val unsupported = UNSUPPORTED_COSE_ALGORITHM
        assertNull(PasskeyRequestOptions.creation(createJson(listOf(unsupported)), origin))
    }

    @Test
    fun `a relying party the origin does not cover is refused`() {
        assertNull(
            PasskeyRequestOptions.creation(
                createJson(listOf(PasskeyAlgorithm.RS256.coseId), rpId = "other.test"),
                origin,
            ),
        )
    }

    @Test
    fun `a get request keeps its site and the credential identifiers it allows`() {
        val options =
            requireNotNull(
                PasskeyRequestOptions.assertion(
                    """{"rpId":"example.test",""" +
                        """"allowCredentials":[{"type":"public-key","id":"${base64Url(CREDENTIAL)}"}],""" +
                        """"challenge":"$CHALLENGE"}""",
                    origin,
                ),
            )
        assertEquals("example.test", options.relyingPartyId.value)
        assertEquals(1, options.allowedCredentialIds.size)
        assertTrue(options.allowedCredentialIds.single().contentEquals(CREDENTIAL.toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun `a get request without a relying party uses the origin host`() {
        val options =
            requireNotNull(
                PasskeyRequestOptions.assertion("""{"allowCredentials":[],"challenge":"$CHALLENGE"}""", origin),
            )
        assertEquals("login.example.test", options.relyingPartyId.value)
        assertTrue(options.allowedCredentialIds.isEmpty())
    }

    @Test
    fun `a create request keeps the credentials the site already holds`() {
        val options =
            requireNotNull(
                PasskeyRequestOptions.creation(
                    createJson(
                        listOf(PasskeyAlgorithm.ES384.coseId),
                        excluded = listOf(base64Url(CREDENTIAL)),
                    ),
                    origin,
                ),
            )
        try {
            assertEquals(1, options.excludedCredentialIds.size)
            assertTrue(options.excludedCredentialIds.single().contentEquals(CREDENTIAL.toByteArray(Charsets.UTF_8)))
        } finally {
            options.close()
        }
    }

    @Test
    fun `a create request with an excluded credential it cannot read is refused`() {
        assertNull(
            PasskeyRequestOptions.creation(
                createJson(listOf(PasskeyAlgorithm.ES384.coseId), excluded = listOf("")),
                origin,
            ),
        )
    }

    @Test
    fun `a get request with a credential list it cannot read is refused`() {
        val undecodable = getJson("""{"type":"public-key","id":"%%%"}""")
        val notAPasskey = getJson("""{"type":"phone","id":"${base64Url(CREDENTIAL)}"}""")
        assertNull(PasskeyRequestOptions.assertion(undecodable, origin))
        assertNull(PasskeyRequestOptions.assertion(notAPasskey, origin))
    }

    private fun getJson(credential: String): String =
        """{"rpId":"example.test","allowCredentials":[$credential],"challenge":"$CHALLENGE"}"""

    @Test
    fun `a credential list of the wrong type is refused instead of read as absent`() {
        assertNull(
            PasskeyRequestOptions.assertion(
                """{"rpId":"example.test","allowCredentials":"anything","challenge":"$CHALLENGE"}""",
                origin,
            ),
        )
    }

    @Test
    fun `a create request whose excluded list or parameters are of the wrong type is refused`() {
        val excluded =
            """{"rp":{"id":"example.test"},"user":{"id":"${base64Url(USER_HANDLE)}"},""" +
                """"challenge":"$CHALLENGE","excludeCredentials":{},""" +
                """"pubKeyCredParams":[{"type":"public-key","alg":${PasskeyAlgorithm.ES384.coseId}}]}"""
        val parameters =
            """{"rp":{"id":"example.test"},"user":{"id":"${base64Url(USER_HANDLE)}"},""" +
                """"challenge":"$CHALLENGE","pubKeyCredParams":"es384"}"""
        assertNull(PasskeyRequestOptions.creation(excluded, origin))
        assertNull(PasskeyRequestOptions.creation(parameters, origin))
    }

    @Test
    fun `a member of the wrong JSON type is refused instead of coerced`() {
        val booleanUserId =
            """{"rp":{"id":"example.test"},"user":{"id":true},"challenge":"$CHALLENGE",""" +
                """"pubKeyCredParams":[{"type":"public-key","alg":${PasskeyAlgorithm.ES384.coseId}}]}"""
        assertNull(PasskeyRequestOptions.assertion("""{"rpId":1234,"challenge":"$CHALLENGE"}""", origin))
        assertNull(PasskeyRequestOptions.creation(booleanUserId, origin))
    }

    @Test
    fun `malformed options are refused`() {
        assertNull(PasskeyRequestOptions.creation("{", origin))
        assertNull(PasskeyRequestOptions.assertion("""{"rpId":"other.test"}""", origin))
    }

    private fun createJson(
        algorithms: List<Int>,
        rpId: String = "example.test",
        excluded: List<String> = emptyList(),
    ): String =
        """{"rp":{"id":"$rpId","name":"Example"},""" +
            """"user":{"id":"${base64Url(USER_HANDLE)}","name":"probe","displayName":"Probe"},""" +
            """"challenge":"$CHALLENGE","attestation":"none",""" +
            """"pubKeyCredParams":[""" +
            algorithms.joinToString(separator = ",") { algorithm ->
                """{"type":"public-key","alg":$algorithm}"""
            } +
            "]" +
            excludedJson(excluded) +
            "}"

    private fun excludedJson(excluded: List<String>): String =
        if (excluded.isEmpty()) {
            ""
        } else {
            ""","excludeCredentials":[""" +
                excluded.joinToString(separator = ",") { id -> """{"type":"public-key","id":"$id"}""" } +
                "]"
        }

    private fun base64Url(text: String): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray(Charsets.UTF_8))

    private companion object {
        /** ES256, which neither card key profile can sign. */
        const val UNSUPPORTED_COSE_ALGORITHM = -7
        const val USER_HANDLE = "account-handle"
        const val CREDENTIAL = "derived-credential"
        const val CHALLENGE = "challenge"
    }
}
