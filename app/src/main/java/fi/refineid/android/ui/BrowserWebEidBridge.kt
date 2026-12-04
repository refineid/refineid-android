// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.ui

import android.net.Uri
import android.os.Handler
import android.webkit.WebView
import androidx.webkit.JavaScriptReplyProxy
import androidx.webkit.WebMessageCompat
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import fi.refineid.android.browser.BrowserOrigin
import fi.refineid.android.browser.BrowserWebEidCoordinator
import fi.refineid.android.browser.WebEidAction
import fi.refineid.android.browser.WebEidErrorCode
import fi.refineid.android.browser.WebEidParseResult
import fi.refineid.android.browser.WebEidProtocol
import fi.refineid.android.browser.WebEidRequest
import fi.refineid.android.browser.WebEidTraceOutcome
import fi.refineid.android.diagnostics.AppTrace
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Installs the Web eID v2.x `window.postMessage` bridge into one embedded
 * [WebView] using AndroidX WebKit's origin-scoped document-start script and
 * `WebMessageListener`.
 *
 * Security boundaries:
 * - Both the script injection and the message listener are scoped to HTTPS origins.
 * - Only top-level frames (`isMainFrame == true`) are accepted; iframes are rejected.
 * - The relying party origin is taken exclusively from WebView's verified
 *   `sourceOrigin`, never from untrusted page JSON.
 */
internal object BrowserWebEidBridge {
    private const val JS_BRIDGE_NAME = "__refineidWebEid"
    private const val HTTPS_SCHEME = "https"
    private const val HTTPS_ORIGIN_RULE = "https://*"
    private const val DEFAULT_HTTPS_PORT = 443
    private const val UNSPECIFIED_URI_PORT = -1

    private val DOCUMENT_START_SCRIPT =
        """
        (function() {
          if (window.__refineidWebEidInstalled) {
            return;
          }
          if (window.top !== window || !window.isSecureContext || window.location.protocol !== "https:") {
            return;
          }
          var bridge = window.$JS_BRIDGE_NAME;
          if (!bridge || typeof bridge.postMessage !== "function") {
            return;
          }
          window.__refineidWebEidInstalled = true;
          var postMessage = window.postMessage.bind(window);
          var jsonStringify = JSON.stringify;
          var jsonParse = JSON.parse;
          var supportedActions = {
            "web-eid:status": true,
            "web-eid:authenticate": true,
            "web-eid:get-signing-certificate": true,
            "web-eid:sign": true
          };
          bridge.onmessage = function(event) {
            if (!event || typeof event.data !== "string") {
              return;
            }
            try {
              var reply = jsonParse(event.data);
              postMessage(reply, window.location.origin);
            } catch (_error) {
              // Ignore malformed native replies.
            }
          };
          window.addEventListener("message", function(event) {
            if (event.source !== window || event.origin !== window.location.origin) {
              return;
            }
            var data = event.data;
            if (!data || typeof data !== "object" || typeof data.action !== "string") {
              return;
            }
            if (!supportedActions[data.action]) {
              return;
            }
            postMessage({ action: data.action + "-ack" }, window.location.origin);
            try {
              bridge.postMessage(jsonStringify(data));
            } catch (_error) {
              postMessage({
                action: data.action + "-failure",
                error: {
                  code: "ERR_WEBEID_NATIVE_FATAL",
                  message: "Web eID bridge is unavailable"
                }
              }, window.location.origin);
            }
          });
        })();
        """.trimIndent()

    fun install(
        webView: WebView,
        coordinator: BrowserWebEidCoordinator,
        mainHandler: Handler,
        isActive: AtomicBoolean,
    ): Boolean {
        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            if (WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
                AppTrace.browserWebEidSupported(true)
                val allowedOrigins = setOf(HTTPS_ORIGIN_RULE)
                val runtime = BridgeRuntime(coordinator, mainHandler, isActive)
                val listener =
                    WebViewCompat.WebMessageListener { _, message, sourceOrigin, isMainFrame, replyProxy ->
                        handleWebMessage(
                            message = message,
                            sourceOrigin = sourceOrigin,
                            isMainFrame = isMainFrame,
                            replyProxy = replyProxy,
                            runtime = runtime,
                        )
                    }
                WebViewCompat.addWebMessageListener(
                    webView,
                    JS_BRIDGE_NAME,
                    allowedOrigins,
                    listener,
                )
                WebViewCompat.addDocumentStartJavaScript(webView, DOCUMENT_START_SCRIPT, allowedOrigins)
                return true
            }
        }
        AppTrace.browserWebEidSupported(false)
        return false
    }

    private class BridgeRuntime(
        val coordinator: BrowserWebEidCoordinator,
        val mainHandler: Handler,
        val isActive: AtomicBoolean,
    )

    private fun handleWebMessage(
        message: WebMessageCompat,
        sourceOrigin: Uri,
        isMainFrame: Boolean,
        replyProxy: JavaScriptReplyProxy,
        runtime: BridgeRuntime,
    ) {
        if (!runtime.isActive.get()) {
            return
        }
        val rawMessage = message.data ?: return
        if (!isMainFrame) {
            replyIfKnownAction(
                rawMessage = rawMessage,
                code = WebEidErrorCode.CONTEXT_INSECURE,
                message = "Web eID is only permitted in the top-level frame",
                runtime = runtime,
                replyProxy = replyProxy,
            )
            return
        }
        val browserOrigin = verifiedHttpsOrigin(sourceOrigin)
        runtime.coordinator.handleMessage(rawMessage, browserOrigin) { replyJson ->
            postReply(replyJson, runtime, replyProxy)
        }
    }

    fun uninstall(webView: WebView) {
        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            WebViewCompat.removeWebMessageListener(webView, JS_BRIDGE_NAME)
        }
    }

    fun verifiedHttpsOrigin(uri: Uri?): BrowserOrigin? {
        if (uri == null || !uri.scheme.equals(HTTPS_SCHEME, ignoreCase = true)) {
            return null
        }
        val port = if (uri.port == UNSPECIFIED_URI_PORT) DEFAULT_HTTPS_PORT else uri.port
        return BrowserOrigin.of(uri.host, port)
    }

    private fun replyIfKnownAction(
        rawMessage: String,
        code: WebEidErrorCode,
        message: String,
        runtime: BridgeRuntime,
        replyProxy: JavaScriptReplyProxy,
    ) {
        val action =
            when (val parsed = WebEidProtocol.parse(rawMessage)) {
                is WebEidParseResult.Valid -> {
                    when (val req = parsed.request) {
                        is WebEidRequest.Status -> WebEidAction.STATUS
                        is WebEidRequest.Authenticate -> WebEidAction.AUTHENTICATE
                        is WebEidRequest.Unsupported -> req.action
                    }
                }

                is WebEidParseResult.Invalid -> {
                    parsed.action
                }
            } ?: return
        AppTrace.browserWebEidCompleted(action, WebEidTraceOutcome.CONTEXT_INSECURE)
        val replyJson = WebEidProtocol.formatFailure(action, code, message)
        postReply(replyJson, runtime, replyProxy)
    }

    private fun postReply(
        replyJson: String,
        runtime: BridgeRuntime,
        replyProxy: JavaScriptReplyProxy,
    ) {
        runtime.mainHandler.post {
            if (
                runtime.isActive.get() &&
                WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)
            ) {
                replyProxy.postMessage(replyJson)
            }
        }
    }
}
