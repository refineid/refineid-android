// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.ui

import fi.refineid.android.R
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.ManageOutcome
import fi.refineid.android.core.NativePin1State
import fi.refineid.android.core.NativePin2State

internal enum class ManagementTask {
    CHANGE_PIN1,
    CHANGE_PIN2,
    RESET_PIN1,
    RESET_PIN2,
    ACTIVATE_CARD,
}

/**
 * The activation scheme a card's answer permits executing, or `null` when the
 * card has not answered or its activation scheme is unknown.
 */
internal fun executableActivationScheme(health: CredentialHealth?): CardManagementScheme? =
    when (val scheme = health?.activationScheme) {
        CardManagementScheme.PUK, CardManagementScheme.PRESET_PIN -> scheme
        CardManagementScheme.UNKNOWN, null -> null
    }

/**
 * The notice a PIN change the card answered but did not take shows: a blocked
 * PIN names the PUK reset, anything else is an error whose count the next
 * reading of the card puts in the banner.
 */
internal fun changeRefusalNotice(
    outcome: ManageOutcome,
    task: ManagementTask,
): Int =
    when {
        outcome !is ManageOutcome.Locked -> R.string.error
        task == ManagementTask.CHANGE_PIN1 -> R.string.pin1_blocked
        else -> R.string.pin2_blocked
    }

/**
 * The task a card's answer selects: activation while it awaits activation,
 * the reset of a locked PIN, Change PIN 2 when an EstEID 2025 initial PIN 2
 * still requires change before signing, otherwise the task already chosen.
 */
internal fun taskAfterAnswer(
    health: CredentialHealth?,
    current: ManagementTask,
): ManagementTask =
    when {
        health == null -> {
            current
        }

        health.activationNeeds.any -> {
            ManagementTask.ACTIVATE_CARD
        }

        health.pin1State is NativePin1State.Locked ||
            health.pin1State == NativePin1State.Remaining(0) -> {
            ManagementTask.RESET_PIN1
        }

        health.pin2State is NativePin2State.Locked ||
            health.pin2State == NativePin2State.Remaining(0) -> {
            ManagementTask.RESET_PIN2
        }

        health.pin2RequiresChangeBeforeSigning &&
            (current == ManagementTask.CHANGE_PIN1 || current == ManagementTask.ACTIVATE_CARD) -> {
            ManagementTask.CHANGE_PIN2
        }

        current == ManagementTask.ACTIVATE_CARD -> {
            ManagementTask.CHANGE_PIN1
        }

        else -> {
            current
        }
    }
