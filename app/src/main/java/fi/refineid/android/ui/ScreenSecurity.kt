// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.ui

import android.os.Build
import android.view.View
import android.view.Window
import android.view.WindowManager
import androidx.compose.ui.window.SecureFlagPolicy
import fi.refineid.android.BuildConfig

/**
 * Screen-capture protection is enforced in production (release) builds and
 * disabled in debug builds so development and test tooling can capture
 * screenshots of card and PIN screens.
 */
internal object ScreenSecurity {
    val dialogPolicy: SecureFlagPolicy =
        if (BuildConfig.DEBUG) SecureFlagPolicy.SecureOff else SecureFlagPolicy.SecureOn

    fun configureWindow(window: Window) {
        if (!BuildConfig.DEBUG) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            window.decorView.contentSensitivity = View.CONTENT_SENSITIVITY_NOT_SENSITIVE
        }
    }
}
