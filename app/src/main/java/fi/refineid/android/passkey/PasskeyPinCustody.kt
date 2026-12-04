// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import fi.refineid.android.core.AuthenticationCardReads
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.AuthenticationPinCache
import fi.refineid.android.core.Pin1Retention
import fi.refineid.android.core.Pin1Submission
import kotlinx.coroutines.runBlocking

/**
 * PIN 1 custody for passkey ceremonies. The browser a page runs in has already
 * asked for PIN 1, and the app holds it for the card while the counter read
 * pristine, so a ceremony uses that PIN instead of asking a second time. A PIN
 * the card accepts in a ceremony is held under the same rule, and digits the
 * card rejected are never offered again.
 */
internal class PasskeyPinCustody(
    private val cache: AuthenticationPinCache,
) {
    /** The card present now and the leave its counter gives, read before a PIN goes to it. */
    fun retention(service: AuthenticationCardService): Pin1Retention? =
        runBlocking {
            Pin1Retention.of(
                AuthenticationCardReads.identity(service),
                AuthenticationCardReads.pin1AttemptsLeft(service),
            )
        }

    /** A PIN 1 already held for the card behind [retention], or null when none is held. */
    fun held(retention: Pin1Retention): Pin1Submission? = cache.take(retention.card)

    /** Keeps digits the card just accepted; takes ownership of [digits]. */
    fun keep(
        retention: Pin1Retention?,
        digits: ByteArray,
    ) {
        if (retention == null) {
            digits.fill(0)
            return
        }
        cache.recordVerified(digits, retention)
    }

    /** Remembers digits the card rejected; takes ownership of [digits]. */
    fun reject(digits: ByteArray) {
        cache.recordRejected(digits)
    }
}
