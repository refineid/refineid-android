// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.ui

import android.webkit.WebSettings
import android.webkit.WebView
import androidx.webkit.ScriptHandler
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature

/**
 * Toggles Desktop site mode on one embedded [WebView]: switches the User-Agent
 * to a desktop Linux Chrome string and overrides `<meta name="viewport">` to a
 * desktop width (`1024px`) so sites that hide ID-card login below mobile
 * breakpoints (such as `tara.ria.ee`'s `max-width: 800px` rule) render their
 * desktop authentication controls.
 */
internal class BrowserDesktopSiteController {
    private var viewportScript: ScriptHandler? = null

    fun apply(
        webView: WebView,
        enabled: Boolean,
        reload: Boolean = true,
    ) {
        release()
        if (enabled) {
            webView.settings.userAgentString =
                desktopUserAgent(WebSettings.getDefaultUserAgent(webView.context))
            if (WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
                viewportScript =
                    WebViewCompat.addDocumentStartJavaScript(
                        webView,
                        DESKTOP_VIEWPORT_SCRIPT,
                        setOf(ALL_ORIGINS_RULE),
                    )
            }
        } else {
            webView.settings.userAgentString = null
        }
        if (reload && !webView.url.isNullOrEmpty()) {
            webView.reload()
        }
    }

    fun release() {
        if (WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
            viewportScript?.remove()
        }
        viewportScript = null
    }

    companion object {
        private const val ALL_ORIGINS_RULE = "*"
        private const val DESKTOP_VIEWPORT_WIDTH_PX = 1024
        private const val DESKTOP_PLATFORM_TOKEN = "(X11; Linux x86_64)"
        private val ANDROID_PLATFORM_PATTERN = Regex("""\([^)]*Android[^)]*\)""")
        private val WEBVIEW_VERSION_PATTERN = Regex("""\bVersion/\S+\s+""")
        private val MOBILE_TOKEN_PATTERN = Regex("""\bMobile\s+""")

        private val DESKTOP_VIEWPORT_SCRIPT =
            """
            (function() {
              if (window.top !== window) {
                return;
              }
              var contentValue = "width=$DESKTOP_VIEWPORT_WIDTH_PX";
              function enforceViewport() {
                var head = document.head || document.documentElement;
                if (!head) {
                  return;
                }
                var metas = document.querySelectorAll('meta[name="viewport" i]');
                if (metas.length === 0) {
                  var meta = document.createElement("meta");
                  meta.setAttribute("name", "viewport");
                  meta.setAttribute("content", contentValue);
                  head.appendChild(meta);
                  return;
                }
                for (var i = 0; i < metas.length; i += 1) {
                  if (metas[i].getAttribute("content") !== contentValue) {
                    metas[i].setAttribute("content", contentValue);
                  }
                }
              }
              enforceViewport();
              document.addEventListener("DOMContentLoaded", enforceViewport, { once: true });
            })();
            """.trimIndent()

        fun desktopUserAgent(defaultUserAgent: String): String =
            defaultUserAgent
                .replace(ANDROID_PLATFORM_PATTERN, DESKTOP_PLATFORM_TOKEN)
                .replace(WEBVIEW_VERSION_PATTERN, "")
                .replace(MOBILE_TOKEN_PATTERN, "")
                .trim()
    }
}
