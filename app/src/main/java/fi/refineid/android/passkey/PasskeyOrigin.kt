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

    override fun toString(): String = "PasskeyOrigin"

    companion object {
        private const val SECURE_SCHEME = "https://"
        private const val LOCAL_SCHEME = "http://"
        private const val LOOPBACK_HOST = "localhost"
        private const val SEPARATOR = "."
        private const val PATH_SEPARATOR = '/'
        private const val PORT_SEPARATOR = ':'
        private const val HYPHEN = '-'
        private const val MAXIMUM_LENGTH = 512
        private const val USER_INFO_SEPARATOR = '@'
        private const val DIGIT_SEPARATOR = '0'
        private const val DIGIT_END = '9'
        private const val LABEL_SEPARATOR = '.'
        private const val MINIMUM_PORT = 1
        private const val MAXIMUM_PORT = 65535

        /**
         * An `https` origin, or `http` on the loopback name, which the platform
         * treats as trustworthy; anything else is not an origin a passkey may
         * be bound to.
         */
        fun of(raw: String?): PasskeyOrigin? {
            if (raw.isNullOrEmpty() || raw.length > MAXIMUM_LENGTH) {
                return null
            }
            val local =
                when {
                    raw.startsWith(SECURE_SCHEME) -> false
                    raw.startsWith(LOCAL_SCHEME) -> true
                    else -> return null
                }
            val authority =
                raw
                    .removePrefix(if (local) LOCAL_SCHEME else SECURE_SCHEME)
                    .substringBefore(PATH_SEPARATOR)
            // Whatever sits before an @ is shown by a browser but answered by the
            // host after it, so an address carrying user information names no site.
            if (authority.contains(USER_INFO_SEPARATOR)) return null
            val portStart = authority.indexOf(PORT_SEPARATOR)
            val host = (if (portStart < 0) authority else authority.substring(0, portStart)).lowercase()
            if (host.isEmpty() || !host.all { character -> character.isHostCharacter() }) return null
            if (host.split(LABEL_SEPARATOR).any { label -> label.isEmpty() }) return null
            if (portStart >= 0) {
                val port = authority.substring(portStart + 1)
                if (port.isEmpty() || !port.all { character -> character in DIGIT_SEPARATOR..DIGIT_END }) {
                    return null
                }
                if (port.toIntOrNull()?.let { number -> number in MINIMUM_PORT..MAXIMUM_PORT } != true) {
                    return null
                }
            }
            // Only the loopback name is served without TLS, and only as its whole
            // host: a longer name that begins with it is another site.
            if (local && host != LOOPBACK_HOST) return null
            return PasskeyOrigin(host)
        }

        private fun Char.isHostCharacter(): Boolean =
            this in 'a'..'z' || this in DIGIT_SEPARATOR..DIGIT_END || this == LABEL_SEPARATOR || this == HYPHEN
    }
}
