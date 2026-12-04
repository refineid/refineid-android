// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.browser

import java.net.URI
import java.net.URISyntaxException

/**
 * The address bar's reading of the page: the authority kept apart from the
 * path, query and fragment. The authority names who answers, port included;
 * the rest only names where in that site the holder is. An address cannot
 * carry user information, so the bar never names one site while the page
 * reached another.
 */
internal class BrowserAddress private constructor(
    /** The host as the site is served, with its port when one is stated. */
    val host: String,
    /** Everything after the authority: path, query and fragment; empty at the site root. */
    val rest: String,
) {
    /** The whole address on one line, host and rest joined. */
    val text: String
        get() = host + rest

    companion object {
        private const val HTTPS_SCHEME = "https"
        private const val LOOPBACK_SCHEME = "http"
        private const val LOOPBACK_HOST = "localhost"
        private const val NO_PORT = -1
        private const val PORT_SEPARATOR = ':'
        private const val QUERY_SEPARATOR = '?'
        private const val FRAGMENT_SEPARATOR = '#'

        /**
         * The address [url] names, or null when [url] is not an HTTPS address
         * with a host, or names user information the bar would have to hide.
         * The loopback name alone may be served without TLS, because the
         * platform trusts it as this device. The scheme is dropped because a
         * holder never types it; the host is kept whole because it is part of
         * the site's identity.
         */
        fun of(url: String): BrowserAddress? {
            val uri =
                try {
                    URI(url)
                } catch (_: URISyntaxException) {
                    return null
                }
            val secure = HTTPS_SCHEME.equals(uri.scheme, ignoreCase = true)
            val loopback =
                LOOPBACK_SCHEME.equals(uri.scheme, ignoreCase = true) &&
                    LOOPBACK_HOST.equals(uri.host, ignoreCase = true)
            if (!secure && !loopback) return null
            // Whatever sits before an @ is shown by a browser but answered by
            // the host, which is how an address bar lies about its site.
            if (uri.rawUserInfo != null) return null
            val host = uri.host?.takeIf { it.isNotEmpty() } ?: return null
            val authority =
                buildString {
                    append(host)
                    if (uri.port != NO_PORT) {
                        append(PORT_SEPARATOR)
                        append(uri.port)
                    }
                }
            val rest =
                buildString {
                    append(uri.rawPath ?: "")
                    uri.rawQuery?.let { query ->
                        append(QUERY_SEPARATOR)
                        append(query)
                    }
                    uri.rawFragment?.let { fragment ->
                        append(FRAGMENT_SEPARATOR)
                        append(fragment)
                    }
                }
            return BrowserAddress(authority, rest)
        }
    }
}
