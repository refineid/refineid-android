// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import android.content.Context
import android.content.pm.PackageManager
import androidx.credentials.provider.CallingAppInfo
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/**
 * The privileged callers this provider serves: this build, and Chrome for
 * Android. A browser asks Credential Manager on a page's behalf, and the
 * platform discloses that page's origin only to a caller the provider names
 * with its package and signing certificate. The allowlist is therefore built
 * per caller from the certificates that package is installed with, which the
 * platform compares against the signer of the calling app, so no certificate is
 * shipped and a browser update keeps its trust.
 */
internal object PasskeyPrivilegedCallers {
    /** Chrome for Android, the system browser on a stock phone. */
    private const val CHROME_PACKAGE_NAME = "com.android.chrome"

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
        if (caller.packageName !in trustedPackages(context.packageName)) {
            return null
        }
        val fingerprints = signingFingerprints(context, caller.packageName)
        if (fingerprints.isEmpty()) {
            return null
        }
        return try {
            caller.getOrigin(allowlist(caller.packageName, fingerprints))
        } catch (_: IllegalStateException) {
            null
        }
    }

    /** The packages this provider serves: its own build and the system browser. */
    fun trustedPackages(ownPackageName: String): List<String> = listOf(ownPackageName, CHROME_PACKAGE_NAME)

    /** The allowlist JSON naming one package and every certificate it is installed with. */
    fun allowlist(
        packageName: String,
        fingerprints: List<String>,
    ): String {
        val signatures = JSONArray()
        fingerprints.forEach { fingerprint ->
            signatures.put(
                JSONObject()
                    .put(BUILD_KEY, BUILD_RELEASE)
                    .put(FINGERPRINT_KEY, fingerprint),
            )
        }
        return JSONObject()
            .put(
                APPS_KEY,
                JSONArray().put(
                    JSONObject()
                        .put(TYPE_KEY, TYPE_ANDROID)
                        .put(
                            INFO_KEY,
                            JSONObject()
                                .put(PACKAGE_NAME_KEY, packageName)
                                .put(SIGNATURES_KEY, signatures),
                        ),
                ),
            ).toString()
    }

    /** A certificate digest in the colon-separated upper-case form the API expects. */
    fun fingerprintOf(certificate: ByteArray): String =
        MessageDigest
            .getInstance(DIGEST_NAME)
            .digest(certificate)
            .joinToString(separator = FINGERPRINT_SEPARATOR) { byte ->
                (byte.toInt() and UNSIGNED_BYTE_MASK).toString(HEX_RADIX).uppercase().padStart(HEX_WIDTH, '0')
            }

    /**
     * Every certificate the named package is installed with, or an empty list when
     * it is absent. The platform compares against the signer the calling app was
     * installed with, which for a rotated key is the current signer and for a
     * multi-signed app is every signer, so both are named.
     */
    private fun signingFingerprints(
        context: Context,
        packageName: String,
    ): List<String> =
        try {
            val info =
                context.packageManager.getPackageInfo(
                    packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES,
                )
            val signingInfo = info.signingInfo ?: return emptyList()
            val current = signingInfo.apkContentsSigners?.asList() ?: emptyList()
            val history = signingInfo.signingCertificateHistory?.asList() ?: emptyList()
            (current + history)
                .map { certificate -> fingerprintOf(certificate.toByteArray()) }
                .distinct()
        } catch (_: PackageManager.NameNotFoundException) {
            emptyList()
        }
}
