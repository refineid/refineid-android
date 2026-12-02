// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.browser

/**
 * The address bar's reading of the page: the host kept apart from the path,
 * query and fragment, so the toolbar can set the host out from the rest. The
 * host is the one part of an address that names who answers; the rest only
 * names where in that site the holder is.
 */
internal class BrowserAddress private constructor(
    /** The host, without the `www.` a holder never types. */
    val host: String,
    /** Everything after the host: path, query and fragment; empty at the site root. */
    val rest: String,
) {
    /** The whole address on one line, host and rest joined. */
    val text: String
        get() = host + rest

    companion object {
        private const val HTTPS_PREFIX = "https://"
        private const val WWW_PREFIX = "www."
        private val AUTHORITY_END = charArrayOf('/', '?', '#')

        /**
         * The address [url] names, or null when [url] is not an HTTPS address
         * with a host. The scheme and the `www.` prefix are dropped because
         * they carry no meaning a holder reads; the port stays, because it
         * changes which service answers.
         */
        fun of(url: String): BrowserAddress? {
            if (!url.startsWith(HTTPS_PREFIX, ignoreCase = true)) return null
            val authorityAndRest = url.substring(HTTPS_PREFIX.length)
            val authorityEnd = authorityAndRest.indexOfFirst { it in AUTHORITY_END }
            val authority =
                if (authorityEnd < 0) authorityAndRest else authorityAndRest.substring(0, authorityEnd)
            val host = authority.removePrefixIgnoringCase(WWW_PREFIX)
            if (host.isEmpty()) return null
            val rest = if (authorityEnd < 0) "" else authorityAndRest.substring(authorityEnd)
            return BrowserAddress(host, rest)
        }

        private fun String.removePrefixIgnoringCase(prefix: String): String =
            if (startsWith(prefix, ignoreCase = true)) substring(prefix.length) else this
    }
}
