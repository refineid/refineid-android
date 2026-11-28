// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationSignFailure
import fi.refineid.android.core.QualifiedSignFailure
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * A wrong PIN is the holder's to correct while the card allows at least the
 * floor; every other refusal ends the operation with its registered error
 * (RAPP v26.11.2 sections 10.2 and 10.3).
 */
class RappCardAnswerTest {
    private companion object {
        const val FLOOR = RappCardAnswer.MINIMUM_REMAINING_ATTEMPTS

        /** The last attempt the card allows, below the floor. */
        const val LAST_ATTEMPT = 1

        /** A blocked PIN's count. */
        const val BLOCKED = 0
    }

    private fun ends(answer: RappCardAnswer): RappCardFailure = (answer as RappCardAnswer.Ends).failure

    @Test
    fun aWrongPinAtTheFloorAsksAgainWithTheCount() {
        val answer = RappCardAnswer.of(AuthenticationSignFailure.WRONG_PIN, FLOOR) as RappCardAnswer.WrongPin
        assertEquals(FLOOR, answer.attemptsLeft)
        val qualified = RappCardAnswer.of(QualifiedSignFailure.WRONG_PIN, FLOOR) as RappCardAnswer.WrongPin
        assertEquals(FLOOR, qualified.attemptsLeft)
        assertEquals(FLOOR, RappCardAnswer.WrongPin.after(FLOOR)?.attemptsLeft)
    }

    @Test
    fun aWrongPinBelowTheFloorOrWithoutACountEndsAtTheFloor() {
        for (remaining in listOf(LAST_ATTEMPT, BLOCKED, null)) {
            assertEquals(
                RappCardFailure.RETRY_FLOOR,
                ends(RappCardAnswer.of(AuthenticationSignFailure.WRONG_PIN, remaining)),
            )
            assertEquals(
                RappCardFailure.RETRY_FLOOR,
                ends(RappCardAnswer.of(QualifiedSignFailure.WRONG_PIN, remaining)),
            )
        }
        for (remaining in listOf(LAST_ATTEMPT, BLOCKED)) {
            assertNull(RappCardAnswer.WrongPin.after(remaining))
        }
    }

    @Test
    fun unchangedEstonianPin2MapsToPin2ChangeRequired() {
        assertEquals(
            RappCardFailure.PIN2_CHANGE_REQUIRED,
            ends(RappCardAnswer.of(QualifiedSignFailure.PIN2_CHANGE_REQUIRED, null)),
        )
    }

    @Test
    fun aRefusalBeforeAnyVerificationEndsAtTheFloor() {
        assertEquals(
            RappCardFailure.RETRY_FLOOR,
            ends(RappCardAnswer.of(AuthenticationSignFailure.SAFETY_REFUSED, null)),
        )
        assertEquals(
            RappCardFailure.RETRY_FLOOR,
            ends(RappCardAnswer.of(QualifiedSignFailure.SAFETY_REFUSED, null)),
        )
    }

    @Test
    fun aBlockedAnswerNamesThePinItBlocks() {
        assertEquals(
            RappCardFailure.PIN1_BLOCKED,
            ends(RappCardAnswer.of(AuthenticationSignFailure.PIN_LOCKED, null)),
        )
        assertEquals(
            RappCardFailure.PIN2_BLOCKED,
            ends(RappCardAnswer.of(QualifiedSignFailure.PIN_LOCKED, null)),
        )
    }

    @Test
    fun aCardThatDidNotAnswerIsACardError() {
        for (failure in listOf(
            AuthenticationSignFailure.CARD_UNAVAILABLE,
            AuthenticationSignFailure.TRANSPORT_ERROR,
            AuthenticationSignFailure.BRIDGE_ERROR,
        )) {
            assertEquals(RappCardFailure.CARD_ERROR, ends(RappCardAnswer.of(failure, null)))
        }
        assertEquals(
            RappCardFailure.CARD_ERROR,
            ends(RappCardAnswer.of(QualifiedSignFailure.CERTIFICATE_MISMATCH, null)),
        )
    }

    @Test
    fun aKeyTheCardDoesNotHoldIsUnsupportedAndAnythingElseFails() {
        assertEquals(
            RappCardFailure.UNSUPPORTED,
            ends(RappCardAnswer.of(AuthenticationSignFailure.KEY_PROFILE_MISMATCH, null)),
        )
        assertEquals(
            RappCardFailure.UNSUPPORTED,
            ends(RappCardAnswer.of(QualifiedSignFailure.KEY_PROFILE_MISMATCH, null)),
        )
        assertEquals(
            RappCardFailure.OPERATION_FAILED,
            ends(RappCardAnswer.of(AuthenticationSignFailure.SIGNING_REJECTED, null)),
        )
        assertEquals(
            RappCardFailure.OPERATION_FAILED,
            ends(RappCardAnswer.of(QualifiedSignFailure.VERIFICATION_REJECTED, null)),
        )
    }

    @Test
    fun aPinThePhoneAlreadyKnewWrongIsAskedAgainWithoutACount() {
        assertNull(RappCardAnswer.WrongPin.ALREADY_REJECTED.attemptsLeft)
    }
}
