// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.ui

import android.webkit.WebSettings
import androidx.webkit.WebSettingsCompat
import androidx.webkit.WebViewFeature

/** The WebAuthn level the platform granted one WebView. */
internal enum class BrowserWebAuthenticationSupport {
    /** No WebAuthn: a page's `navigator.credentials` call finds no authenticator. */
    NONE,

    /** WebAuthn for sites that list this build in their asset links. */
    APP,

    /** WebAuthn for any site; the platform grants it to a privileged app only. */
    BROWSER,
}

/**
 * WebAuthn inside the embedded browser. The holder's card is a client
 * certificate authenticator, not a FIDO2 one, so this switch adds the
 * platform's credential provider as an authenticator beside the card; the
 * card is still presented through the client-certificate path and its PIN
 * still stays on the phone.
 *
 * The highest level is requested first and the granted level read back:
 * browser level covers any site but only a privileged app receives it, app
 * level covers sites that list this build in their asset links, and a
 * refused request leaves WebAuthn unavailable, exactly as an embedded
 * browser without the switch.
 */
internal object BrowserWebAuthentication {
    fun enable(settings: WebSettings): BrowserWebAuthenticationSupport {
        val browserLevel =
            request(settings, WebSettingsCompat.WEB_AUTHENTICATION_SUPPORT_FOR_BROWSER)
        if (browserLevel != BrowserWebAuthenticationSupport.NONE) return browserLevel
        return request(settings, WebSettingsCompat.WEB_AUTHENTICATION_SUPPORT_FOR_APP)
    }

    private fun request(
        settings: WebSettings,
        level: Int,
    ): BrowserWebAuthenticationSupport =
        try {
            if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_AUTHENTICATION)) {
                BrowserWebAuthenticationSupport.NONE
            } else {
                WebSettingsCompat.setWebAuthenticationSupport(settings, level)
                supportOf(WebSettingsCompat.getWebAuthenticationSupport(settings))
            }
        } catch (_: SecurityException) {
            // The provider refuses a level this build is not entitled to; the
            // browser then runs without WebAuthn instead of failing to open.
            BrowserWebAuthenticationSupport.NONE
        }

    private fun supportOf(level: Int): BrowserWebAuthenticationSupport =
        when (level) {
            WebSettingsCompat.WEB_AUTHENTICATION_SUPPORT_FOR_BROWSER -> BrowserWebAuthenticationSupport.BROWSER
            WebSettingsCompat.WEB_AUTHENTICATION_SUPPORT_FOR_APP -> BrowserWebAuthenticationSupport.APP
            else -> BrowserWebAuthenticationSupport.NONE
        }
}
