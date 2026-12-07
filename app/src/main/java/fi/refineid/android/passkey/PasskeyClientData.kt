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
        private const val PATH_SEPARATOR = '/'
        private const val SCHEME_SEPARATOR = "://"
        private const val CROSS_ORIGIN_FALSE = "false"
        private const val CROSS_ORIGIN_MEMBER = ",\"" + CROSS_ORIGIN_KEY + "\":" + CROSS_ORIGIN_FALSE

        /**
         * The member Chromium appends to a share of the client data it hashes, to
         * discourage callers from comparing the serialization against a template.
         * It is a fixed string, so the serialization that carries it is rebuilt as
         * one of the candidates.
         */
        internal const val CHROMIUM_EXTRA_KEYS_MEMBER =
            ""","other_keys_can_be_added_here":"do not compare clientDataJSON """ +
                """against a template. See https://goo.gl/yabPex""" + QUOTE
        private const val HTTPS_PREFIX = "https://"
        private const val HTTP_PREFIX = "http://"
        private const val EQUALS_SIGN = '='
        private const val HYPHEN = '-'
        private const val UNDERSCORE = '_'
        private val FORBIDDEN_ORIGIN_CHARACTERS = setOf('"', '\\', ' ', '\t', '\n', '\r')

        /**
         * The client data for a request, or null when the request names no
         * challenge, the caller's origin is unknown, or no serialization this
         * provider can build is the one the platform hashed.
         *
         * The platform hands over only the hash of the client data it assembled,
         * so a candidate is returned only when its bytes hash back to that value:
         * the card signs the platform's hash, and client data that did not
         * produce it would make the response the relying party rejects.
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
                    JSONObject(requestJson).opt(CHALLENGE_KEY) as? String
                } catch (_: JSONException) {
                    null
                }?.takeIf { it.isNotEmpty() } ?: return null
            if (!challenge.isChallengeShaped()) return null
            val declaredOrigin = origin?.takeIf { it.isNotEmpty() } ?: return null
            if (!declaredOrigin.isOriginShaped()) return null
            for (candidate in candidates(kind, challenge, declaredOrigin, callerPackage)) {
                val bytes = candidate.toByteArray(Charsets.UTF_8)
                if (expected.matches(bytes)) {
                    return PasskeyClientData(bytes)
                }
                bytes.fill(0)
            }
            return null
        }

        /** A challenge is base64url in the request, and nothing else may reach the serialization. */
        private fun String.isChallengeShaped(): Boolean =
            all { character ->
                character in 'a'..'z' || character in 'A'..'Z' || character in '0'..'9' ||
                    character == EQUALS_SIGN || character == HYPHEN || character == UNDERSCORE
            }

        /** An origin is a web address with no quote, space or control character to escape. */
        private fun String.isOriginShaped(): Boolean =
            (startsWith(HTTPS_PREFIX) || startsWith(HTTP_PREFIX)) &&
                none { character -> character in FORBIDDEN_ORIGIN_CHARACTERS || character.code < ' '.code }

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
            val packages = callerPackage?.takeIf { it.isPackageShaped() }?.let { "," + member(PACKAGE_KEY, it) }
            val optional = listOfNotNull(CROSS_ORIGIN_MEMBER, packages, CHROMIUM_EXTRA_KEYS_MEMBER)
            val heads = origins(origin).map { head(it, kind, challenge) }
            return buildList {
                for (head in heads) {
                    orderings(optional).forEach { members ->
                        add(json(head + members.joinToString(separator = "")))
                    }
                }
            }.distinct()
        }

        /** Every ordering of every subset, because the hash covers the members as written. */
        private fun orderings(members: List<String>): List<List<String>> {
            val orderings = mutableListOf(emptyList<String>())
            members.forEachIndexed { index, member ->
                val rest = members.filterIndexed { other, _ -> other != index }
                orderings(rest).forEach { tail -> orderings.add(listOf(member) + tail) }
            }
            return orderings
        }

        /** A caller's package name is dotted identifiers, so it fits a JSON member as it stands. */
        private fun String.isPackageShaped(): Boolean =
            isNotEmpty() &&
                all { character ->
                    character in 'a'..'z' || character in 'A'..'Z' || character in '0'..'9' ||
                        character == '.' || character == '_'
                }

        /**
         * The declared origin and its canonical forms: the platform hashes the
         * origin it holds, which may omit or keep a path or a trailing separator
         * that the calling app reported.
         */
        private fun origins(declared: String): List<String> {
            val withoutTrailing = declared.trimEnd(PATH_SEPARATOR)
            val schemeEnd = withoutTrailing.indexOf(SCHEME_SEPARATOR)
            val authority =
                if (schemeEnd < 0) {
                    withoutTrailing.substringBefore(PATH_SEPARATOR)
                } else {
                    val head = withoutTrailing.substring(0, schemeEnd + SCHEME_SEPARATOR.length)
                    head + withoutTrailing.substring(head.length).substringBefore(PATH_SEPARATOR)
                }
            return listOf(declared, withoutTrailing, authority).filter { it.isNotEmpty() }.distinct()
        }

        /** The three required members, which every serialization states first. */
        private fun head(
            origin: String,
            kind: Kind,
            challenge: String,
        ): String =
            member(TYPE_KEY, kind.type) + "," + member(CHALLENGE_KEY, challenge) + "," + member(ORIGIN_KEY, origin)

        private fun member(
            key: String,
            value: String,
        ): String = QUOTE + key + QUOTE + ":" + QUOTE + value + QUOTE

        private fun json(body: String): String = "{" + body + "}"
    }
}

/** Whether [bytes] are the client data the platform hashed. */
internal fun ClientDataHash.matches(bytes: ByteArray): Boolean =
    MessageDigest.getInstance(CLIENT_DATA_DIGEST).digest(bytes).contentEquals(copyBytes())

/** The digest the platform hashes client data with. */
private const val CLIENT_DATA_DIGEST = "SHA-256"
