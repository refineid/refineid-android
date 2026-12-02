// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

/**
 * The origin Credential Manager reported for a privileged caller. It is the
 * only statement about which site asked, and every relying party identifier a
 * request names has to be this host or a domain under it.
 */
internal class PasskeyOrigin private constructor(
    val host: String,
) {
    /** Whether [relyingPartyId] is this host or a domain under it. */
    fun covers(relyingPartyId: RelyingPartyId): Boolean =
        host == relyingPartyId.value || host.endsWith(SEPARATOR + relyingPartyId.value)

    override fun equals(other: Any?): Boolean = other is PasskeyOrigin && other.host == host

    override fun hashCode(): Int = host.hashCode()

    override fun toString(): String = "PasskeyOrigin(host=$host)"

    companion object {
        private const val SECURE_SCHEME = "https://"
        private const val LOCAL_SCHEME = "http://"
        private const val LOOPBACK_HOST = "localhost"
        private const val SEPARATOR = "."
        private const val PATH_SEPARATOR = '/'
        private const val PORT_SEPARATOR = ':'
        private const val MAXIMUM_LENGTH = 512

        /**
         * An `https` origin, or `http` on the loopback name, which the platform
         * treats as trustworthy; anything else is not an origin a passkey may
         * be bound to.
         */
        fun of(raw: String?): PasskeyOrigin? {
            if (raw.isNullOrEmpty() || raw.length > MAXIMUM_LENGTH) {
                return null
            }
            val authority =
                when {
                    raw.startsWith(SECURE_SCHEME) -> {
                        raw.removePrefix(SECURE_SCHEME)
                    }

                    raw.startsWith(LOCAL_SCHEME) -> {
                        val unsecured = raw.removePrefix(LOCAL_SCHEME)
                        if (!unsecured.startsWith(LOOPBACK_HOST)) return null
                        unsecured
                    }

                    else -> {
                        return null
                    }
                }
            val host =
                authority
                    .substringBefore(PATH_SEPARATOR)
                    .substringBefore(PORT_SEPARATOR)
                    .lowercase()
            return if (host.isEmpty()) null else PasskeyOrigin(host)
        }
    }
}
