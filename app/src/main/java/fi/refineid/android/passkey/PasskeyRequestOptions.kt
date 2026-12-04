// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.util.Base64

/** A create request's options, checked once at the border. */
internal class PasskeyCreationOptions internal constructor(
    val relyingPartyId: RelyingPartyId,
    private val ownedUserId: ByteArray,
    val algorithms: List<PasskeyAlgorithm>,
    /** The credentials the site says it already holds, which this card must not enroll again. */
    val excludedCredentialIds: List<ByteArray>,
) : AutoCloseable {
    fun copyUserId(): ByteArray = ownedUserId.copyOf()

    override fun close() {
        ownedUserId.fill(0)
    }

    override fun toString(): String = "PasskeyCreationOptions(rp=" + relyingPartyId + ", algorithms=" + algorithms + ")"
}

/** A get request's options, checked once at the border. */
internal class PasskeyAssertionOptions internal constructor(
    val relyingPartyId: RelyingPartyId,
    val allowedCredentialIds: List<ByteArray>,
) {
    override fun toString(): String = "PasskeyAssertionOptions(credentials=" + allowedCredentialIds.size + ")"
}

/**
 * The WebAuthn options Credential Manager delivers as JSON. The challenge is
 * not read here: the platform already hashed the client data and hands that
 * hash to the provider, so only the relying party, the account handle and
 * the offered algorithms matter to this authenticator.
 */
internal object PasskeyRequestOptions {
    private const val RELYING_PARTY_KEY = "rp"
    private const val RELYING_PARTY_NAME_KEY = "name"
    private const val RELYING_PARTY_ID_KEY = "id"
    private const val USER_KEY = "user"
    private const val USER_ID_KEY = "id"
    private const val PARAMETERS_KEY = "pubKeyCredParams"
    private const val ALGORITHM_KEY = "alg"
    private const val CREDENTIAL_TYPE_KEY = "type"
    private const val PUBLIC_KEY_TYPE = "public-key"
    private const val ALLOWED_CREDENTIALS_KEY = "allowCredentials"
    private const val EXCLUDED_CREDENTIALS_KEY = "excludeCredentials"
    private const val CREDENTIAL_ID_KEY = "id"
    private const val RELYING_PARTY_IDENTIFIER_KEY = "rpId"
    private const val NO_ALGORITHM = Int.MIN_VALUE

    /** WebAuthn caps the account handle at 64 bytes. */
    private const val MAXIMUM_USER_ID_LENGTH = 64

    /** A create request, or null when its options name no site or no algorithm this card can sign. */
    fun creation(
        json: String,
        origin: PasskeyOrigin,
    ): PasskeyCreationOptions? =
        try {
            val root = JSONObject(json)
            val relyingPartyId =
                relyingPartyId(
                    stringValue(root.optJSONObject(RELYING_PARTY_KEY), RELYING_PARTY_ID_KEY),
                    origin,
                )
                    ?: return null
            val userId = decodeBase64Url(stringValue(root.optJSONObject(USER_KEY), USER_ID_KEY)) ?: return null
            if (userId.size > MAXIMUM_USER_ID_LENGTH) {
                userId.fill(0)
                return null
            }
            val algorithms = algorithms(array(root, PARAMETERS_KEY))
            if (algorithms.isEmpty()) {
                userId.fill(0)
                return null
            }
            val excluded = credentialIds(array(root, EXCLUDED_CREDENTIALS_KEY))
            if (excluded == null) {
                userId.fill(0)
                return null
            }
            PasskeyCreationOptions(relyingPartyId, userId, algorithms, excluded)
        } catch (_: JSONException) {
            null
        }

    /** A get request, or null when its options name no site or offer a malformed credential list. */
    fun assertion(
        json: String,
        origin: PasskeyOrigin,
    ): PasskeyAssertionOptions? =
        try {
            val root = JSONObject(json)
            val relyingPartyId =
                relyingPartyId(stringValue(root, RELYING_PARTY_IDENTIFIER_KEY), origin) ?: return null
            val allowed = credentialIds(array(root, ALLOWED_CREDENTIALS_KEY)) ?: return null
            PasskeyAssertionOptions(relyingPartyId, allowed)
        } catch (_: JSONException) {
            null
        }

    /**
     * A member's value when it is a string. An absent or null member is none; a
     * number or a boolean is refused, because reading it as text would invent one.
     */
    private fun stringValue(
        member: JSONObject?,
        key: String,
    ): String? {
        if (member == null || !member.has(key) || member.isNull(key)) {
            return null
        }
        return member.opt(key) as? String ?: throw JSONException(key)
    }

    /**
     * The named member as an array. An absent member is no array; a member that is
     * present in another type is refused, because reading it as absent would turn a
     * malformed list into "any credential".
     */
    private fun array(
        root: JSONObject,
        key: String,
    ): JSONArray? {
        if (!root.has(key) || root.isNull(key)) {
            return null
        }
        return root.optJSONArray(key) ?: throw JSONException(key)
    }

    /** The request's relying party, or the origin's host when it names none. */
    private fun relyingPartyId(
        raw: String?,
        origin: PasskeyOrigin,
    ): RelyingPartyId? {
        val candidate = if (raw.isNullOrEmpty()) origin.host else raw
        val relyingPartyId = RelyingPartyId.of(candidate.lowercase()) ?: return null
        return if (origin.covers(relyingPartyId)) relyingPartyId else null
    }

    /** The offered algorithms this card can satisfy, first offer first. */
    private fun algorithms(parameters: JSONArray?): List<PasskeyAlgorithm> {
        if (parameters == null) {
            return emptyList()
        }
        val offered = LinkedHashSet<PasskeyAlgorithm>()
        for (index in 0 until parameters.length()) {
            val parameter = parameters.optJSONObject(index) ?: continue
            if (stringValue(parameter, CREDENTIAL_TYPE_KEY).equals(PUBLIC_KEY_TYPE, ignoreCase = true)) {
                val algorithm = (parameter.opt(ALGORITHM_KEY) as? Number)?.toInt() ?: NO_ALGORITHM
                PasskeyAlgorithm.forCoseId(algorithm)?.let(offered::add)
            }
        }
        return offered.toList()
    }

    /**
     * The credential identifiers a request lists, or null when a listed entry is
     * not a public-key credential with an identifier: a list the provider cannot
     * read in full is not an empty list, which would allow any credential.
     */
    private fun credentialIds(credentials: JSONArray?): List<ByteArray>? {
        if (credentials == null) {
            return emptyList()
        }
        val identifiers = ArrayList<ByteArray>(credentials.length())
        for (index in 0 until credentials.length()) {
            val credential = credentials.optJSONObject(index) ?: return null
            if (!stringValue(credential, CREDENTIAL_TYPE_KEY).equals(PUBLIC_KEY_TYPE, ignoreCase = true)) {
                return null
            }
            identifiers.add(decodeBase64Url(stringValue(credential, CREDENTIAL_ID_KEY)) ?: return null)
        }
        return identifiers
    }

    private fun decodeBase64Url(text: String?): ByteArray? {
        if (text.isNullOrEmpty()) {
            return null
        }
        return try {
            Base64.getUrlDecoder().decode(text)
        } catch (_: IllegalArgumentException) {
            null
        }
    }
}
