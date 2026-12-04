// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.browser

import fi.refineid.android.core.AuthenticationSigningAlgorithm
import fi.refineid.android.core.NativeCardKeyProfile
import org.json.JSONException
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

/**
 * Pure-Kotlin Web eID v2.x browser-extension wire protocol and authentication
 * token assembly. Every untrusted page message crosses [WebEidRequest.parse]
 * once; origins are never taken from page JSON and cross [WebEidOrigin.from]
 * only from the browser-verified [BrowserOrigin].
 */
internal object WebEidProtocol {
    const val COMPATIBLE_PROTOCOL_VERSION = "2.6.0"
    const val AUTH_TOKEN_FORMAT = "web-eid:1.0"
    const val APP_VERSION_URI_PREFIX = "https://refineid.fi/releases/android/"

    const val MAX_MESSAGE_CHARS = 8192
    const val MAX_ORIGIN_LENGTH = 256
    const val MIN_CHALLENGE_NONCE_LENGTH = 44
    const val MAX_CHALLENGE_NONCE_LENGTH = 128
    const val DEFAULT_USER_INTERACTION_TIMEOUT_MS = 120_000L
    const val MIN_USER_INTERACTION_TIMEOUT_MS = 1_000L
    const val MAX_USER_INTERACTION_TIMEOUT_MS = 300_000L

    private const val ACTION_KEY = "action"
    private const val CHALLENGE_NONCE_KEY = "challengeNonce"
    private const val LIBRARY_VERSION_KEY = "libraryVersion"
    private const val OPTIONS_KEY = "options"
    private const val USER_INTERACTION_TIMEOUT_KEY = "userInteractionTimeout"

    private const val LIBRARY_KEY = "library"
    private const val EXTENSION_KEY = "extension"
    private const val NATIVE_APP_KEY = "nativeApp"
    private const val UNVERIFIED_CERTIFICATE_KEY = "unverifiedCertificate"
    private const val ALGORITHM_KEY = "algorithm"
    private const val SIGNATURE_KEY = "signature"
    private const val FORMAT_KEY = "format"
    private const val APP_VERSION_KEY = "appVersion"
    private const val ERROR_KEY = "error"
    private const val ERROR_CODE_KEY = "code"
    private const val ERROR_MESSAGE_KEY = "message"

    private const val ACK_SUFFIX = "-ack"
    private const val SUCCESS_SUFFIX = "-success"
    private const val FAILURE_SUFFIX = "-failure"

    private const val JWS_ALGORITHM_ES384 = "ES384"
    private const val JWS_ALGORITHM_RS256 = "RS256"
    private const val JCA_DIGEST_SHA256 = "SHA-256"
    private const val JCA_DIGEST_SHA384 = "SHA-384"
    private const val MAX_LIBRARY_VERSION_LENGTH = 64

    fun parse(rawMessage: String): WebEidParseResult {
        if (rawMessage.isEmpty() || rawMessage.length > MAX_MESSAGE_CHARS) {
            return WebEidParseResult.Invalid(
                action = null,
                code = WebEidErrorCode.NATIVE_INVALID_ARGUMENT,
                message = "Web eID message size is out of range",
            )
        }
        val json =
            try {
                JSONObject(rawMessage)
            } catch (_: JSONException) {
                return WebEidParseResult.Invalid(
                    action = null,
                    code = WebEidErrorCode.NATIVE_INVALID_ARGUMENT,
                    message = "Malformed Web eID JSON payload",
                )
            }
        val actionWire = json.optString(ACTION_KEY, "")
        val action =
            WebEidAction.fromWire(actionWire)
                ?: return WebEidParseResult.Invalid(
                    action = null,
                    code = WebEidErrorCode.NATIVE_INVALID_ARGUMENT,
                    message = "Unknown Web eID action",
                )
        return when (action) {
            WebEidAction.STATUS -> parseStatus(json)

            WebEidAction.AUTHENTICATE -> parseAuthenticate(json)

            WebEidAction.GET_SIGNING_CERTIFICATE,
            WebEidAction.SIGN,
            -> WebEidParseResult.Valid(WebEidRequest.Unsupported(action))
        }
    }

    private fun parseStatus(json: JSONObject): WebEidParseResult {
        val rawVersion =
            if (json.has(LIBRARY_VERSION_KEY) && !json.isNull(LIBRARY_VERSION_KEY)) {
                json.opt(LIBRARY_VERSION_KEY) as? String
            } else {
                null
            }
        val sanitized =
            rawVersion
                ?.trim()
                ?.takeIf { it.isNotEmpty() && it.length <= MAX_LIBRARY_VERSION_LENGTH && it.all(::isAsciiPrintable) }
        return WebEidParseResult.Valid(WebEidRequest.Status(libraryVersion = sanitized))
    }

    private fun parseAuthenticate(json: JSONObject): WebEidParseResult {
        val rawNonce = json.opt(CHALLENGE_NONCE_KEY) as? String
        val nonce =
            WebEidChallengeNonce.of(rawNonce)
                ?: return WebEidParseResult.Invalid(
                    action = WebEidAction.AUTHENTICATE,
                    code = WebEidErrorCode.NATIVE_INVALID_ARGUMENT,
                    message = "Invalid challengeNonce",
                )
        val timeoutMs = parseTimeout(json.optJSONObject(OPTIONS_KEY))
        return WebEidParseResult.Valid(
            WebEidRequest.Authenticate(
                challengeNonce = nonce,
                timeoutMilliseconds = timeoutMs,
            ),
        )
    }

    private fun parseTimeout(options: JSONObject?): Long {
        if (options == null || !options.has(USER_INTERACTION_TIMEOUT_KEY)) {
            return DEFAULT_USER_INTERACTION_TIMEOUT_MS
        }
        val raw = options.opt(USER_INTERACTION_TIMEOUT_KEY)
        val numeric = (raw as? Number)?.toDouble() ?: return DEFAULT_USER_INTERACTION_TIMEOUT_MS
        if (!numeric.isFinite() || numeric <= 0.0) {
            return DEFAULT_USER_INTERACTION_TIMEOUT_MS
        }
        val millis = numeric.toLong()
        return millis.coerceIn(MIN_USER_INTERACTION_TIMEOUT_MS, MAX_USER_INTERACTION_TIMEOUT_MS)
    }

    fun resolveAuthAlgorithm(profile: NativeCardKeyProfile): WebEidAuthAlgorithm? =
        when (profile) {
            NativeCardKeyProfile.ECDSA_P384 -> {
                WebEidAuthAlgorithm(
                    signingAlgorithm = AuthenticationSigningAlgorithm.ECDSA_P384_SHA384,
                    jwsName = JWS_ALGORITHM_ES384,
                    jcaDigestName = JCA_DIGEST_SHA384,
                )
            }

            NativeCardKeyProfile.RSA_3072 -> {
                WebEidAuthAlgorithm(
                    signingAlgorithm = AuthenticationSigningAlgorithm.RSA_PKCS1_SHA256,
                    jwsName = JWS_ALGORITHM_RS256,
                    jcaDigestName = JCA_DIGEST_SHA256,
                )
            }

            NativeCardKeyProfile.RSA_2048,
            NativeCardKeyProfile.ECDSA_P256,
            -> {
                null
            }
        }

    /**
     * Computes `H(UTF8(origin)) || H(UTF8(challengeNonce))` per Web eID v1.0.
     * The card authentication signer then hashes this concatenation once more
     * with `H` before signing the resulting digest.
     */
    fun buildAuthenticationPayload(
        origin: WebEidOrigin,
        challengeNonce: WebEidChallengeNonce,
        algorithm: WebEidAuthAlgorithm,
    ): ByteArray {
        val digest = MessageDigest.getInstance(algorithm.jcaDigestName)
        val originHash = digest.digest(origin.value.toByteArray(StandardCharsets.UTF_8))
        digest.reset()
        val nonceHash = digest.digest(challengeNonce.value.toByteArray(StandardCharsets.UTF_8))
        val combined = ByteArray(originHash.size + nonceHash.size)
        System.arraycopy(originHash, 0, combined, 0, originHash.size)
        System.arraycopy(nonceHash, 0, combined, originHash.size, nonceHash.size)
        originHash.fill(0)
        nonceHash.fill(0)
        return combined
    }

    fun formatAck(action: WebEidAction): String =
        JSONObject()
            .put(ACTION_KEY, action.wireValue + ACK_SUFFIX)
            .toString()

    fun formatStatusSuccess(libraryVersion: String?): String =
        JSONObject()
            .put(ACTION_KEY, WebEidAction.STATUS.wireValue + SUCCESS_SUFFIX)
            .put(LIBRARY_KEY, libraryVersion ?: COMPATIBLE_PROTOCOL_VERSION)
            .put(EXTENSION_KEY, COMPATIBLE_PROTOCOL_VERSION)
            .put(NATIVE_APP_KEY, COMPATIBLE_PROTOCOL_VERSION)
            .toString()

    fun formatAuthenticateSuccess(
        certificateDer: ByteArray,
        jwsAlgorithm: String,
        signatureBytes: ByteArray,
        appVersionUri: String,
    ): String {
        val encoder = Base64.getEncoder()
        return JSONObject()
            .put(ACTION_KEY, WebEidAction.AUTHENTICATE.wireValue + SUCCESS_SUFFIX)
            .put(UNVERIFIED_CERTIFICATE_KEY, encoder.encodeToString(certificateDer))
            .put(ALGORITHM_KEY, jwsAlgorithm)
            .put(SIGNATURE_KEY, encoder.encodeToString(signatureBytes))
            .put(FORMAT_KEY, AUTH_TOKEN_FORMAT)
            .put(APP_VERSION_KEY, appVersionUri)
            .toString()
    }

    fun formatFailure(
        action: WebEidAction,
        code: WebEidErrorCode,
        message: String,
    ): String {
        val errorObject =
            JSONObject()
                .put(ERROR_CODE_KEY, code.wireValue)
                .put(ERROR_MESSAGE_KEY, message)
        return JSONObject()
            .put(ACTION_KEY, action.wireValue + FAILURE_SUFFIX)
            .put(ERROR_KEY, errorObject)
            .toString()
    }

    private fun isAsciiPrintable(ch: Char): Boolean = ch in ' '..'~'
}

internal enum class WebEidAction(
    val wireValue: String,
) {
    STATUS("web-eid:status"),
    AUTHENTICATE("web-eid:authenticate"),
    GET_SIGNING_CERTIFICATE("web-eid:get-signing-certificate"),
    SIGN("web-eid:sign"),
    ;

    companion object {
        fun fromWire(value: String): WebEidAction? = entries.firstOrNull { it.wireValue == value }
    }
}

internal enum class WebEidErrorCode(
    val wireValue: String,
) {
    CONTEXT_INSECURE("ERR_WEBEID_CONTEXT_INSECURE"),
    USER_CANCELLED("ERR_WEBEID_USER_CANCELLED"),
    USER_TIMEOUT("ERR_WEBEID_USER_TIMEOUT"),
    ACTION_PENDING("ERR_WEBEID_ACTION_PENDING"),
    NATIVE_INVALID_ARGUMENT("ERR_WEBEID_NATIVE_INVALID_ARGUMENT"),
    NATIVE_FATAL("ERR_WEBEID_NATIVE_FATAL"),
    UNKNOWN_ERROR("ERR_WEBEID_UNKNOWN_ERROR"),
}

internal enum class WebEidTraceOutcome {
    STATUS_OK,
    AUTHENTICATE_OK,
    INVALID_ARGUMENT,
    CONTEXT_INSECURE,
    ACTION_PENDING,
    USER_CANCELLED,
    USER_TIMEOUT,
    UNSUPPORTED_ACTION,
    UNSUPPORTED_KEY,
    CARD_UNAVAILABLE,
    NATIVE_FATAL,
}

internal data class WebEidAuthAlgorithm(
    val signingAlgorithm: AuthenticationSigningAlgorithm,
    val jwsName: String,
    val jcaDigestName: String,
)

/**
 * Canonical HTTPS origin derived exclusively from the browser-verified
 * [BrowserOrigin]. Never constructed from untrusted page JSON.
 */
internal class WebEidOrigin private constructor(
    val value: String,
) {
    override fun equals(other: Any?): Boolean = other is WebEidOrigin && other.value == value

    override fun hashCode(): Int = value.hashCode()

    override fun toString(): String = value

    companion object {
        private const val HTTPS_PREFIX = "https://"
        private const val DISALLOWED_HOST_CHARS = "/?#@\\"

        fun from(origin: BrowserOrigin): WebEidOrigin? {
            val hostPart = origin.host
            if (hostPart.isEmpty() || hostPart.any(::isDisallowedHostChar)) {
                return null
            }
            val formatted = HTTPS_PREFIX + origin.displayName
            if (formatted.length > WebEidProtocol.MAX_ORIGIN_LENGTH) {
                return null
            }
            return WebEidOrigin(formatted)
        }

        private fun isDisallowedHostChar(ch: Char): Boolean = ch <= ' ' || ch in DISALLOWED_HOST_CHARS
    }
}

/** Validated Web eID challenge nonce (44..128 Base64/Base64URL ASCII characters). */
internal class WebEidChallengeNonce private constructor(
    val value: String,
) {
    override fun equals(other: Any?): Boolean = other is WebEidChallengeNonce && other.value == value

    override fun hashCode(): Int = value.hashCode()

    override fun toString(): String = "WebEidChallengeNonce([redacted])"

    companion object {
        fun of(raw: String?): WebEidChallengeNonce? {
            if (raw == null) return null
            if (raw.length !in WebEidProtocol.MIN_CHALLENGE_NONCE_LENGTH..WebEidProtocol.MAX_CHALLENGE_NONCE_LENGTH) {
                return null
            }
            if (!raw.all(::isNonceChar)) {
                return null
            }
            return WebEidChallengeNonce(raw)
        }

        private fun isNonceChar(ch: Char): Boolean =
            ch in 'A'..'Z' ||
                ch in 'a'..'z' ||
                ch in '0'..'9' ||
                ch == '+' ||
                ch == '/' ||
                ch == '=' ||
                ch == '-' ||
                ch == '_'
    }
}

internal sealed interface WebEidRequest {
    data class Status(
        val libraryVersion: String?,
    ) : WebEidRequest

    data class Authenticate(
        val challengeNonce: WebEidChallengeNonce,
        val timeoutMilliseconds: Long,
    ) : WebEidRequest

    data class Unsupported(
        val action: WebEidAction,
    ) : WebEidRequest
}

internal sealed interface WebEidParseResult {
    data class Valid(
        val request: WebEidRequest,
    ) : WebEidParseResult

    data class Invalid(
        val action: WebEidAction?,
        val code: WebEidErrorCode,
        val message: String,
    ) : WebEidParseResult
}
