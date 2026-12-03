// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import android.content.Context
import android.content.pm.PackageManager
import androidx.credentials.provider.CallingAppInfo
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/**
 * The privileged-caller allowlist this provider trusts: this build alone. A
 * WebView in this app asks Credential Manager on a page's behalf, so the
 * caller is this package with the certificate it is installed with, and no
 * other browser's fingerprint enters the list.
 */
internal object PasskeyPrivilegedCallers {
    private const val APPS_KEY = "apps"
    private const val TYPE_KEY = "type"
    private const val TYPE_ANDROID = "android"
    private const val INFO_KEY = "info"
    private const val PACKAGE_NAME_KEY = "package_name"
    private const val SIGNATURES_KEY = "signatures"
    private const val BUILD_KEY = "build"
    private const val BUILD_RELEASE = "release"
    private const val FINGERPRINT_KEY = "cert_fingerprint_sha256"
    private const val DIGEST_NAME = "SHA-256"
    private const val HEX_RADIX = 16
    private const val HEX_WIDTH = 2
    private const val FINGERPRINT_SEPARATOR = ":"
    private const val UNSIGNED_BYTE_MASK = 0xFF

    /**
     * The origin a privileged caller reports, or null when this build does not
     * trust it: the platform refuses the origin of a caller the allowlist does
     * not name by throwing, which is a refusal to serve, not a failure to handle.
     */
    fun origin(
        context: Context,
        caller: CallingAppInfo,
    ): String? {
        val fingerprint = signingFingerprint(context) ?: return null
        return try {
            caller.getOrigin(allowlist(context.packageName, fingerprint))
        } catch (_: IllegalStateException) {
            null
        }
    }

    /** The allowlist JSON naming one package and its signing certificate. */
    fun allowlist(
        packageName: String,
        fingerprint: String,
    ): String =
        JSONObject()
            .put(
                APPS_KEY,
                JSONArray().put(
                    JSONObject()
                        .put(TYPE_KEY, TYPE_ANDROID)
                        .put(
                            INFO_KEY,
                            JSONObject()
                                .put(PACKAGE_NAME_KEY, packageName)
                                .put(
                                    SIGNATURES_KEY,
                                    JSONArray().put(
                                        JSONObject()
                                            .put(BUILD_KEY, BUILD_RELEASE)
                                            .put(FINGERPRINT_KEY, fingerprint),
                                    ),
                                ),
                        ),
                ),
            ).toString()

    /** A certificate digest in the colon-separated upper-case form the API expects. */
    fun fingerprintOf(certificate: ByteArray): String =
        MessageDigest
            .getInstance(DIGEST_NAME)
            .digest(certificate)
            .joinToString(separator = FINGERPRINT_SEPARATOR) { byte ->
                (byte.toInt() and UNSIGNED_BYTE_MASK).toString(HEX_RADIX).uppercase().padStart(HEX_WIDTH, '0')
            }

    private fun signingFingerprint(context: Context): String? =
        try {
            val info =
                context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES,
                )
            val signingInfo = info.signingInfo ?: return null
            if (signingInfo.hasMultipleSigners()) {
                return null
            }
            signingInfo.apkContentsSigners.firstOrNull()?.let { certificate ->
                fingerprintOf(certificate.toByteArray())
            }
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }
}
