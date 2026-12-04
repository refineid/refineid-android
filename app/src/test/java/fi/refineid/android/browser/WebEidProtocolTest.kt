// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.browser

import fi.refineid.android.core.AuthenticationSigningAlgorithm
import fi.refineid.android.core.NativeCardKeyProfile
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

class WebEidProtocolTest {
    @Test
    fun parseStatusRequestAcceptsOptionalLibraryVersion() {
        val parsed =
            WebEidProtocol.parse(
                JSONObject()
                    .put("action", "web-eid:status")
                    .put("libraryVersion", "2.2.0")
                    .toString(),
            )
        assertTrue(parsed is WebEidParseResult.Valid)
        val status = (parsed as WebEidParseResult.Valid).request as WebEidRequest.Status
        assertEquals("2.2.0", status.libraryVersion)

        val response = JSONObject(WebEidProtocol.formatStatusSuccess(status.libraryVersion))
        assertEquals("web-eid:status-success", response.getString("action"))
        assertEquals("2.2.0", response.getString("library"))
        assertEquals(WebEidProtocol.COMPATIBLE_PROTOCOL_VERSION, response.getString("extension"))
        assertEquals(WebEidProtocol.COMPATIBLE_PROTOCOL_VERSION, response.getString("nativeApp"))
    }

    @Test
    fun parseAuthenticateRequestValidatesChallengeNonceAndClampsTimeout() {
        val nonce = VALID_NONCE_44
        val parsed =
            WebEidProtocol.parse(
                JSONObject()
                    .put("action", "web-eid:authenticate")
                    .put("challengeNonce", nonce)
                    .put("options", JSONObject().put("userInteractionTimeout", EXCESSIVE_TIMEOUT_MS))
                    .toString(),
            )
        assertTrue(parsed is WebEidParseResult.Valid)
        val auth = (parsed as WebEidParseResult.Valid).request as WebEidRequest.Authenticate
        assertEquals(nonce, auth.challengeNonce.value)
        assertEquals(WebEidProtocol.MAX_USER_INTERACTION_TIMEOUT_MS, auth.timeoutMilliseconds)
    }

    @Test
    fun parseRejectsMalformedTruncatedOversizedAndInvalidNonceInputs() {
        assertTrue(WebEidProtocol.parse("") is WebEidParseResult.Invalid)
        assertTrue(WebEidProtocol.parse("{not-json") is WebEidParseResult.Invalid)
        assertTrue(
            WebEidProtocol.parse("a".repeat(WebEidProtocol.MAX_MESSAGE_CHARS + 1)) is WebEidParseResult.Invalid,
        )
        assertTrue(
            WebEidProtocol.parse(JSONObject().put("action", "web-eid:unknown").toString())
                is WebEidParseResult.Invalid,
        )

        val tooShort =
            WebEidProtocol.parse(
                JSONObject()
                    .put("action", "web-eid:authenticate")
                    .put("challengeNonce", "A".repeat(WebEidProtocol.MIN_CHALLENGE_NONCE_LENGTH - 1))
                    .toString(),
            )
        assertTrue(tooShort is WebEidParseResult.Invalid)
        assertEquals(WebEidAction.AUTHENTICATE, (tooShort as WebEidParseResult.Invalid).action)
        assertEquals(WebEidErrorCode.NATIVE_INVALID_ARGUMENT, tooShort.code)

        val tooLong =
            WebEidProtocol.parse(
                JSONObject()
                    .put("action", "web-eid:authenticate")
                    .put("challengeNonce", "A".repeat(WebEidProtocol.MAX_CHALLENGE_NONCE_LENGTH + 1))
                    .toString(),
            )
        assertTrue(tooLong is WebEidParseResult.Invalid)

        val badChars =
            WebEidProtocol.parse(
                JSONObject()
                    .put("action", "web-eid:authenticate")
                    .put("challengeNonce", "A".repeat(WebEidProtocol.MIN_CHALLENGE_NONCE_LENGTH - 1) + " ")
                    .toString(),
            )
        assertTrue(badChars is WebEidParseResult.Invalid)
    }

    @Test
    fun originFormatsCanonicalHttpsAndOmitsDefaultPort() {
        val defaultPort = WebEidOrigin.from(checkNotNull(BrowserOrigin.of("TARA.RIA.EE.", HTTPS_DEFAULT_PORT)))
        assertNotNull(defaultPort)
        assertEquals("https://tara.ria.ee", defaultPort?.value)

        val customPort = WebEidOrigin.from(checkNotNull(BrowserOrigin.of("tara.ria.ee", CUSTOM_HTTPS_PORT)))
        assertNotNull(customPort)
        assertEquals("https://tara.ria.ee:8443", customPort?.value)

        val withPath = BrowserOrigin.of("tara.ria.ee/login", HTTPS_DEFAULT_PORT)
        assertNull(withPath?.let(WebEidOrigin::from))
    }

    @Test
    fun buildAuthenticationPayloadConcatenatesOriginAndNonceDigests() {
        val origin = checkNotNull(WebEidOrigin.from(checkNotNull(BrowserOrigin.of("tara.ria.ee", HTTPS_DEFAULT_PORT))))
        val nonce = checkNotNull(WebEidChallengeNonce.of(VALID_NONCE_44))

        val es384 = checkNotNull(WebEidProtocol.resolveAuthAlgorithm(NativeCardKeyProfile.ECDSA_P384))
        assertEquals(AuthenticationSigningAlgorithm.ECDSA_P384_SHA384, es384.signingAlgorithm)
        assertEquals("ES384", es384.jwsName)

        val expectedSha384 =
            MessageDigest.getInstance("SHA-384").digest(origin.value.toByteArray(StandardCharsets.UTF_8)) +
                MessageDigest.getInstance("SHA-384").digest(nonce.value.toByteArray(StandardCharsets.UTF_8))
        val actualSha384 = WebEidProtocol.buildAuthenticationPayload(origin, nonce, es384)
        assertArrayEquals(expectedSha384, actualSha384)

        val rs256 = checkNotNull(WebEidProtocol.resolveAuthAlgorithm(NativeCardKeyProfile.RSA_3072))
        assertEquals(AuthenticationSigningAlgorithm.RSA_PKCS1_SHA256, rs256.signingAlgorithm)
        assertEquals("RS256", rs256.jwsName)

        val expectedSha256 =
            MessageDigest.getInstance("SHA-256").digest(origin.value.toByteArray(StandardCharsets.UTF_8)) +
                MessageDigest.getInstance("SHA-256").digest(nonce.value.toByteArray(StandardCharsets.UTF_8))
        val actualSha256 = WebEidProtocol.buildAuthenticationPayload(origin, nonce, rs256)
        assertArrayEquals(expectedSha256, actualSha256)

        assertNull(WebEidProtocol.resolveAuthAlgorithm(NativeCardKeyProfile.ECDSA_P256))
        assertNull(WebEidProtocol.resolveAuthAlgorithm(NativeCardKeyProfile.RSA_2048))
    }

    @Test
    fun formatAuthenticateSuccessAndFailureMatchWireSchema() {
        val cert = "synthetic-cert-der".toByteArray(StandardCharsets.US_ASCII)
        val sig = "synthetic-raw-sig".toByteArray(StandardCharsets.US_ASCII)
        val appVersion = "https://refineid.fi/releases/android/26.12.4"

        val success =
            JSONObject(
                WebEidProtocol.formatAuthenticateSuccess(
                    certificateDer = cert,
                    jwsAlgorithm = "ES384",
                    signatureBytes = sig,
                    appVersionUri = appVersion,
                ),
            )
        assertEquals("web-eid:authenticate-success", success.getString("action"))
        assertEquals(Base64.getEncoder().encodeToString(cert), success.getString("unverifiedCertificate"))
        assertEquals("ES384", success.getString("algorithm"))
        assertEquals(Base64.getEncoder().encodeToString(sig), success.getString("signature"))
        assertEquals("web-eid:1.0", success.getString("format"))
        assertEquals(appVersion, success.getString("appVersion"))

        val failure =
            JSONObject(
                WebEidProtocol.formatFailure(
                    action = WebEidAction.AUTHENTICATE,
                    code = WebEidErrorCode.USER_CANCELLED,
                    message = "User cancelled",
                ),
            )
        assertEquals("web-eid:authenticate-failure", failure.getString("action"))
        val error = failure.getJSONObject("error")
        assertEquals("ERR_WEBEID_USER_CANCELLED", error.getString("code"))
        assertEquals("User cancelled", error.getString("message"))
    }

    private companion object {
        const val VALID_NONCE_44 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop01"
        const val HTTPS_DEFAULT_PORT = 443
        const val CUSTOM_HTTPS_PORT = 8443
        const val EXCESSIVE_TIMEOUT_MS = 999_999L
    }
}
