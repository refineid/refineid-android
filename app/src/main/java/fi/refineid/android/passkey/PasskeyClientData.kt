// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import org.json.JSONException
import org.json.JSONObject
import java.security.MessageDigest

/**
 * The client data the browser bound this ceremony to. Credential Manager hashes
 * the client data it assembled and hands only the hash to the provider, so the
 * provider rebuilds the serialization and keeps the one whose hash matches.
 * The bytes returned to the platform are the bytes the card signed over.
 */
internal class PasskeyClientData private constructor(
    private val ownedJson: ByteArray,
) : AutoCloseable {
    /** The serialization the platform hashed. */
    fun serialized(): String = String(ownedJson, Charsets.UTF_8)

    override fun close() {
        ownedJson.fill(0)
    }

    override fun toString(): String = "PasskeyClientData(length=" + ownedJson.size + ")"

    /** Which ceremony the client data names. */
    enum class Kind private constructor(
        internal val type: String,
    ) {
        CREATE("webauthn.create"),
        GET("webauthn.get"),
    }

    companion object {
        private const val CHALLENGE_KEY = "challenge"
        private const val TYPE_KEY = "type"
        private const val ORIGIN_KEY = "origin"
        private const val CROSS_ORIGIN_KEY = "crossOrigin"
        private const val PACKAGE_KEY = "androidPackageName"
        private const val QUOTE = "\""
        private const val CROSS_ORIGIN_FALSE = "false"
        private const val SHA_256 = "SHA-256"

        /**
         * The client data for a request, or null when the request names no
         * challenge or the caller's origin is unknown. The platform accepts a
         * response only when its hash equals the one it computed, so a
         * serialization that matches nothing is refused rather than guessed at.
         */
        fun of(
            requestJson: String,
            origin: String?,
            callerPackage: String?,
            expected: ClientDataHash,
            kind: Kind,
        ): PasskeyClientData? {
            val challenge =
                try {
                    JSONObject(requestJson).optString(CHALLENGE_KEY).takeIf { it.isNotEmpty() }
                } catch (_: JSONException) {
                    null
                } ?: return null
            val declaredOrigin = origin?.takeIf { it.isNotEmpty() } ?: return null
            for (candidate in candidates(kind, challenge, declaredOrigin, callerPackage)) {
                val bytes = candidate.toByteArray(Charsets.UTF_8)
                if (expected.matches(bytes)) {
                    return PasskeyClientData(bytes)
                }
                bytes.fill(0)
            }
            return null
        }

        /**
         * The serializations the platform is known to assemble, most complete
         * first: cross-origin and package fields are optional members, in the
         * order the platform writes them.
         */
        private fun candidates(
            kind: Kind,
            challenge: String,
            origin: String,
            callerPackage: String?,
        ): List<String> {
            val head =
                member(TYPE_KEY, kind.type) + "," + member(CHALLENGE_KEY, challenge) + "," + member(ORIGIN_KEY, origin)
            val crossOrigin = "," + QUOTE + CROSS_ORIGIN_KEY + QUOTE + ":" + CROSS_ORIGIN_FALSE
            val packages = callerPackage?.let { "," + member(PACKAGE_KEY, it) }
            val optional = listOfNotNull(crossOrigin, packages)
            return buildList {
                add(json(head))
                optional.forEach { add(json(head + it)) }
                optional.forEach { first ->
                    optional.forEach { second ->
                        if (first !== second) add(json(head + first + second))
                    }
                }
            }.distinct()
        }

        private fun member(
            key: String,
            value: String,
        ): String = QUOTE + key + QUOTE + ":" + QUOTE + value + QUOTE

        private fun json(body: String): String = "{" + body + "}"
    }
}

/** Whether [bytes] are the client data the platform hashed. */
internal fun ClientDataHash.matches(bytes: ByteArray): Boolean =
    MessageDigest.getInstance("SHA-256").digest(bytes).contentEquals(copyBytes())
