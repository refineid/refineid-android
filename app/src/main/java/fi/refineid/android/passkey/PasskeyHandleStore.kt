// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import android.content.Context
import androidx.core.content.edit

/**
 * The one value a relying party supplies that a card cannot derive: the
 * account handle it registered. It is kept in this app's private storage,
 * keyed by the derived credential identifier, so any phone with the same card
 * and the same site finds it again after registration.
 */
internal class PasskeyHandleStore(
    context: Context,
) {
    private val preferences = context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)

    /** The stored handle for [credentialId], or null when the site supplied none. */
    fun read(credentialId: ByteArray): ByteArray? {
        val stored = preferences.getString(PasskeyResponse.encodeBase64Url(credentialId), null) ?: return null
        return try {
            java.util.Base64
                .getUrlDecoder()
                .decode(stored)
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /** Keeps the handle [userId] for [credentialId]; an empty handle stores nothing. */
    fun write(
        credentialId: ByteArray,
        userId: ByteArray,
    ) {
        if (userId.isEmpty()) {
            return
        }
        preferences.edit {
            putString(PasskeyResponse.encodeBase64Url(credentialId), PasskeyResponse.encodeBase64Url(userId))
        }
    }

    private companion object {
        const val PREFERENCES_NAME = "passkey-handles"
    }
}
