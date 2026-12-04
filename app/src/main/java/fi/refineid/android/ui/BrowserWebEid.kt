// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.ui

import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import fi.refineid.android.BuildConfig
import fi.refineid.android.browser.BrowserOriginAuthority
import fi.refineid.android.browser.BrowserPinCoordinator
import fi.refineid.android.browser.BrowserWebEidCoordinator
import fi.refineid.android.browser.WebEidProtocol
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.diagnostics.AppTrace
import fi.refineid.android.nfc.NfcReaderStatus
import java.util.concurrent.atomic.AtomicBoolean

/** Wires the card, the PIN coordinator and the Web eID bridge into the browser's coordinator. */
@Composable
internal fun rememberBrowserWebEidCoordinator(
    cardService: AuthenticationCardService,
    coordinator: BrowserPinCoordinator,
    originAuthority: BrowserOriginAuthority,
    isActive: AtomicBoolean,
    mainHandler: Handler,
    nfcStatus: NfcReaderStatus?,
    onPrepareAuthentication: ((() -> Unit, () -> Unit) -> Unit)?,
    onUnlockNeeded: (BrowserCardUnlockRequest) -> Unit,
    onConsentNeeded: (BrowserCertConsentRequest) -> Unit,
): BrowserWebEidCoordinator {
    val currentNfcStatus by rememberUpdatedState(nfcStatus)
    val currentPrepareAuthentication by rememberUpdatedState(onPrepareAuthentication)
    return remember(cardService, coordinator) {
        BrowserWebEidCoordinator(
            cardService = cardService,
            signatureOperation = coordinator,
            originAuthority = originAuthority,
            appVersionUri = WebEidProtocol.APP_VERSION_URI_PREFIX + BuildConfig.VERSION_NAME,
            onConsentNeeded = { origin, proceed, cancel ->
                val request = BrowserCertConsentRequest(origin = origin, proceed = proceed, cancel = cancel)
                if (!isActive.get()) {
                    request.cancel()
                } else if (Looper.myLooper() == Looper.getMainLooper()) {
                    onConsentNeeded(request)
                } else {
                    mainHandler.post {
                        if (isActive.get()) onConsentNeeded(request) else request.cancel()
                    }
                }
            },
            onCardNeeded = { retry, giveUp ->
                if (currentNfcStatus == null) {
                    giveUp()
                } else {
                    val request = BrowserCardUnlockRequest(retry = retry, giveUp = giveUp)
                    val dispatch = {
                        val prepare = currentPrepareAuthentication
                        if (!isActive.get()) {
                            request.giveUp()
                        } else if (prepare != null) {
                            prepare({ request.retry() }, { request.giveUp() })
                        } else {
                            onUnlockNeeded(request)
                        }
                    }
                    if (Looper.myLooper() == Looper.getMainLooper()) {
                        dispatch()
                    } else {
                        mainHandler.post(dispatch)
                    }
                }
            },
            onTrace = AppTrace::browserWebEidCompleted,
        )
    }
}
