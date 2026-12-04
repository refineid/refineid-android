// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.browser

import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.AuthenticationSignFailure
import fi.refineid.android.core.AuthenticationSignResult
import fi.refineid.android.core.AuthenticationSigningAlgorithm
import fi.refineid.android.core.NativeAuthenticationCertificate
import fi.refineid.android.core.NativeAuthenticationSignature
import fi.refineid.android.core.NativeCardKeyProfile
import fi.refineid.android.core.Pin1Submission
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.SignatureException
import java.util.Base64
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

class BrowserWebEidCoordinatorTest {
    @Test
    fun statusRepliesImmediatelyWithoutTouchingCard() {
        val coordinator =
            BrowserWebEidCoordinator(
                cardService = FakeCardService { null },
                signatureOperation = FakeSignatureOperation { _, _ -> error("must not sign") },
                originAuthority = BrowserOriginAuthority(),
                appVersionUri = APP_VERSION_URI,
                onConsentNeeded = { _, _, _ -> error("must not ask consent") },
            )
        try {
            val reply = CompletableFuture<String>()
            coordinator.handleMessage(
                rawMessage = JSONObject().put("action", "web-eid:status").put("libraryVersion", "2.2.0").toString(),
                origin = ORIGIN_TARA,
                reply = reply::complete,
            )
            val json = JSONObject(reply.get(WAIT_SECONDS, TimeUnit.SECONDS))
            assertEquals("web-eid:status-success", json.getString("action"))
            assertEquals("2.2.0", json.getString("library"))
            assertEquals(WebEidProtocol.COMPATIBLE_PROTOCOL_VERSION, json.getString("extension"))
            assertEquals(WebEidProtocol.COMPATIBLE_PROTOCOL_VERSION, json.getString("nativeApp"))
        } finally {
            coordinator.close()
        }
    }

    @Test
    fun authenticateSignsExpectedPayloadAfterConsentAndReturnsToken() {
        val certBytes = "synthetic-estonian-auth-cert".toByteArray(StandardCharsets.US_ASCII)
        val rawSigBytes = "synthetic-ecdsa-p384-raw-signature".toByteArray(StandardCharsets.US_ASCII)
        var capturedAlgorithm: AuthenticationSigningAlgorithm? = null
        var capturedMessage: ByteArray? = null
        var consentCount = 0

        val coordinator =
            BrowserWebEidCoordinator(
                cardService =
                    FakeCardService {
                        NativeAuthenticationCertificate(NativeCardKeyProfile.ECDSA_P384, certBytes.copyOf())
                    },
                signatureOperation =
                    FakeSignatureOperation { algorithm, message ->
                        capturedAlgorithm = algorithm
                        capturedMessage = message.copyOf()
                        NativeAuthenticationSignature(algorithm, rawSigBytes.copyOf())
                    },
                originAuthority = BrowserOriginAuthority(),
                appVersionUri = APP_VERSION_URI,
                onConsentNeeded = { _, proceed, _ ->
                    consentCount++
                    proceed()
                },
            )
        try {
            val reply = CompletableFuture<String>()
            coordinator.handleMessage(
                rawMessage = authenticateRequestJson(VALID_NONCE),
                origin = ORIGIN_TARA,
                reply = reply::complete,
            )
            val json = JSONObject(reply.get(WAIT_SECONDS, TimeUnit.SECONDS))
            assertEquals("web-eid:authenticate-success", json.getString("action"))
            assertEquals("ES384", json.getString("algorithm"))
            assertEquals("web-eid:1.0", json.getString("format"))
            assertEquals(APP_VERSION_URI, json.getString("appVersion"))
            assertEquals(Base64.getEncoder().encodeToString(certBytes), json.getString("unverifiedCertificate"))
            assertEquals(Base64.getEncoder().encodeToString(rawSigBytes), json.getString("signature"))
            assertEquals(1, consentCount)
            assertEquals(AuthenticationSigningAlgorithm.ECDSA_P384_SHA384, capturedAlgorithm)

            val expectedPayload =
                WebEidProtocol.buildAuthenticationPayload(
                    origin = checkNotNull(WebEidOrigin.from(ORIGIN_TARA)),
                    challengeNonce = checkNotNull(WebEidChallengeNonce.of(VALID_NONCE)),
                    algorithm = checkNotNull(WebEidProtocol.resolveAuthAlgorithm(NativeCardKeyProfile.ECDSA_P384)),
                )
            assertArrayEquals(expectedPayload, capturedMessage)
        } finally {
            coordinator.close()
        }
    }

    @Test
    fun authenticateRejectsInsecureNullOrigin() {
        val coordinator =
            BrowserWebEidCoordinator(
                cardService = FakeCardService { null },
                signatureOperation = FakeSignatureOperation { _, _ -> error("must not sign") },
                originAuthority = BrowserOriginAuthority(),
                appVersionUri = APP_VERSION_URI,
                onConsentNeeded = { _, _, _ -> error("must not ask consent") },
            )
        try {
            val reply = CompletableFuture<String>()
            coordinator.handleMessage(
                rawMessage = authenticateRequestJson(VALID_NONCE),
                origin = null,
                reply = reply::complete,
            )
            val json = JSONObject(reply.get(WAIT_SECONDS, TimeUnit.SECONDS))
            assertEquals("web-eid:authenticate-failure", json.getString("action"))
            assertEquals(WebEidErrorCode.CONTEXT_INSECURE.wireValue, json.getJSONObject("error").getString("code"))
        } finally {
            coordinator.close()
        }
    }

    @Test
    fun authenticateReturnsUserCancelledWhenConsentRefused() {
        val coordinator =
            BrowserWebEidCoordinator(
                cardService = FakeCardService { error("must not read card before consent") },
                signatureOperation = FakeSignatureOperation { _, _ -> error("must not sign") },
                originAuthority = BrowserOriginAuthority(),
                appVersionUri = APP_VERSION_URI,
                onConsentNeeded = { _, _, cancel -> cancel() },
            )
        try {
            val reply = CompletableFuture<String>()
            coordinator.handleMessage(
                rawMessage = authenticateRequestJson(VALID_NONCE),
                origin = ORIGIN_TARA,
                reply = reply::complete,
            )
            val json = JSONObject(reply.get(WAIT_SECONDS, TimeUnit.SECONDS))
            assertEquals("web-eid:authenticate-failure", json.getString("action"))
            assertEquals(WebEidErrorCode.USER_CANCELLED.wireValue, json.getJSONObject("error").getString("code"))
        } finally {
            coordinator.close()
        }
    }

    @Test
    fun authenticateRejectsConcurrentInteractiveRequestWithActionPending() {
        val consentEntered = CountDownLatch(1)
        var heldCancel: (() -> Unit)? = null
        val coordinator =
            BrowserWebEidCoordinator(
                cardService = FakeCardService { null },
                signatureOperation = FakeSignatureOperation { _, _ -> error("must not sign") },
                originAuthority = BrowserOriginAuthority(),
                appVersionUri = APP_VERSION_URI,
                onConsentNeeded = { _, _, cancel ->
                    heldCancel = cancel
                    consentEntered.countDown()
                },
            )
        try {
            val firstReply = CompletableFuture<String>()
            coordinator.handleMessage(authenticateRequestJson(VALID_NONCE), ORIGIN_TARA, firstReply::complete)
            assertEquals(true, consentEntered.await(WAIT_SECONDS, TimeUnit.SECONDS))

            val secondReply = CompletableFuture<String>()
            coordinator.handleMessage(authenticateRequestJson(VALID_NONCE), ORIGIN_TARA, secondReply::complete)
            val secondJson = JSONObject(secondReply.get(WAIT_SECONDS, TimeUnit.SECONDS))
            assertEquals(
                WebEidErrorCode.ACTION_PENDING.wireValue,
                secondJson.getJSONObject("error").getString("code"),
            )

            assertNotNull(heldCancel)
            heldCancel?.invoke()
            val firstJson = JSONObject(firstReply.get(WAIT_SECONDS, TimeUnit.SECONDS))
            assertEquals(
                WebEidErrorCode.USER_CANCELLED.wireValue,
                firstJson.getJSONObject("error").getString("code"),
            )
        } finally {
            coordinator.close()
        }
    }

    @Test
    fun authenticateRetriesCardReadAfterUnlock() {
        val certBytes = "synthetic-cert".toByteArray(StandardCharsets.US_ASCII)
        val sigBytes = "synthetic-sig".toByteArray(StandardCharsets.US_ASCII)
        var cardReads = 0
        var unlockRequests = 0

        val coordinator =
            BrowserWebEidCoordinator(
                cardService =
                    FakeCardService {
                        cardReads++
                        if (cardReads == 1) {
                            null
                        } else {
                            NativeAuthenticationCertificate(NativeCardKeyProfile.RSA_3072, certBytes.copyOf())
                        }
                    },
                signatureOperation =
                    FakeSignatureOperation { algorithm, _ ->
                        NativeAuthenticationSignature(algorithm, sigBytes.copyOf())
                    },
                originAuthority = BrowserOriginAuthority(setOf(ORIGIN_TARA)),
                appVersionUri = APP_VERSION_URI,
                onConsentNeeded = { _, _, _ -> error("already approved") },
                onCardNeeded = { retry, _ ->
                    unlockRequests++
                    retry()
                },
            )
        try {
            val reply = CompletableFuture<String>()
            coordinator.handleMessage(authenticateRequestJson(VALID_NONCE), ORIGIN_TARA, reply::complete)
            val json = JSONObject(reply.get(WAIT_SECONDS, TimeUnit.SECONDS))
            assertEquals("web-eid:authenticate-success", json.getString("action"))
            assertEquals("RS256", json.getString("algorithm"))
            assertEquals(1, unlockRequests)
            assertEquals(2, cardReads)
        } finally {
            coordinator.close()
        }
    }

    @Test
    fun authenticateMapsPinCancellationAndTimeoutErrors() {
        val certBytes = "synthetic-cert".toByteArray(StandardCharsets.US_ASCII)
        val cases =
            listOf(
                SignatureException("cancelled", CancellationException()) to WebEidErrorCode.USER_CANCELLED,
                SignatureException("timeout", TimeoutException()) to WebEidErrorCode.USER_TIMEOUT,
                SignatureException("card error") to WebEidErrorCode.NATIVE_FATAL,
            )
        for ((thrown, expectedCode) in cases) {
            val coordinator =
                BrowserWebEidCoordinator(
                    cardService =
                        FakeCardService {
                            NativeAuthenticationCertificate(NativeCardKeyProfile.ECDSA_P384, certBytes.copyOf())
                        },
                    signatureOperation = FakeSignatureOperation { _, _ -> throw thrown },
                    originAuthority = BrowserOriginAuthority(setOf(ORIGIN_TARA)),
                    appVersionUri = APP_VERSION_URI,
                    onConsentNeeded = { _, _, _ -> error("already approved") },
                )
            try {
                val reply = CompletableFuture<String>()
                coordinator.handleMessage(authenticateRequestJson(VALID_NONCE), ORIGIN_TARA, reply::complete)
                val json = JSONObject(reply.get(WAIT_SECONDS, TimeUnit.SECONDS))
                assertEquals(expectedCode.wireValue, json.getJSONObject("error").getString("code"))
            } finally {
                coordinator.close()
            }
        }
    }

    @Test
    fun originChangeCancelsPendingAuthenticateRequest() {
        val consentEntered = CountDownLatch(1)
        val coordinator =
            BrowserWebEidCoordinator(
                cardService = FakeCardService { null },
                signatureOperation = FakeSignatureOperation { _, _ -> error("must not sign") },
                originAuthority = BrowserOriginAuthority(),
                appVersionUri = APP_VERSION_URI,
                onConsentNeeded = { _, _, _ -> consentEntered.countDown() },
            )
        try {
            val reply = CompletableFuture<String>()
            coordinator.handleMessage(authenticateRequestJson(VALID_NONCE), ORIGIN_TARA, reply::complete)
            assertEquals(true, consentEntered.await(WAIT_SECONDS, TimeUnit.SECONDS))

            coordinator.cancelIfOriginChanged(ORIGIN_OTHER)
            val json = JSONObject(reply.get(WAIT_SECONDS, TimeUnit.SECONDS))
            assertEquals(
                WebEidErrorCode.USER_CANCELLED.wireValue,
                json.getJSONObject("error").getString("code"),
            )
        } finally {
            coordinator.close()
        }
    }

    @Test
    fun unsupportedSigningActionsReturnNativeFatal() {
        val coordinator =
            BrowserWebEidCoordinator(
                cardService = FakeCardService { null },
                signatureOperation = FakeSignatureOperation { _, _ -> error("must not sign") },
                originAuthority = BrowserOriginAuthority(),
                appVersionUri = APP_VERSION_URI,
                onConsentNeeded = { _, _, _ -> error("must not ask consent") },
            )
        try {
            val reply = CompletableFuture<String>()
            coordinator.handleMessage(
                rawMessage = JSONObject().put("action", "web-eid:get-signing-certificate").toString(),
                origin = ORIGIN_TARA,
                reply = reply::complete,
            )
            val json = JSONObject(reply.get(WAIT_SECONDS, TimeUnit.SECONDS))
            assertEquals("web-eid:get-signing-certificate-failure", json.getString("action"))
            assertEquals(WebEidErrorCode.NATIVE_FATAL.wireValue, json.getJSONObject("error").getString("code"))
        } finally {
            coordinator.close()
        }
    }

    private fun authenticateRequestJson(nonce: String): String =
        JSONObject()
            .put("action", "web-eid:authenticate")
            .put("challengeNonce", nonce)
            .toString()

    private class FakeCardService(
        private val provideCert: () -> NativeAuthenticationCertificate?,
    ) : AuthenticationCardService {
        override fun requestAuthenticationCertificate(onResult: (NativeAuthenticationCertificate?) -> Unit) {
            onResult(provideCert())
        }

        override fun signAuthenticationMessage(
            algorithm: AuthenticationSigningAlgorithm,
            pin1: Pin1Submission,
            message: ByteArray,
        ): AuthenticationSignResult {
            pin1.close()
            return AuthenticationSignResult.Failure(AuthenticationSignFailure.TRANSPORT_ERROR)
        }

        override fun signAuthenticationDigest(
            algorithm: AuthenticationSigningAlgorithm,
            pin1: Pin1Submission,
            digest: ByteArray,
        ): AuthenticationSignResult {
            pin1.close()
            return AuthenticationSignResult.Failure(AuthenticationSignFailure.TRANSPORT_ERROR)
        }
    }

    private class FakeSignatureOperation(
        private val onSign: (AuthenticationSigningAlgorithm, ByteArray) -> NativeAuthenticationSignature,
    ) : CardSignatureOperation {
        override fun sign(
            algorithm: AuthenticationSigningAlgorithm,
            message: ByteArray,
        ): NativeAuthenticationSignature = onSign(algorithm, message)
    }

    private companion object {
        const val APP_VERSION_URI = "https://refineid.fi/releases/android/26.12.4"
        const val VALID_NONCE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop01"
        const val HTTPS_PORT = 443
        const val WAIT_SECONDS = 5L
        val ORIGIN_TARA = checkNotNull(BrowserOrigin.of("tara.ria.ee", HTTPS_PORT))
        val ORIGIN_OTHER = checkNotNull(BrowserOrigin.of("www.eesti.ee", HTTPS_PORT))
    }
}
