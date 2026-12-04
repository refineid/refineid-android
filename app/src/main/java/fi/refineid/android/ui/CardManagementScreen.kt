@file:Suppress(
    "CyclomaticComplexMethod",
    "FunctionName",
    "LongMethod",
    "LongParameterList",
    "MagicNumber",
    "MaxLineLength",
    "TooManyFunctions",
    "UnusedParameter",
    "ktlint:standard:function-naming",
)

package fi.refineid.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.InputTransformation
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import fi.refineid.android.R
import fi.refineid.android.core.ActivationReport
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.CardManagementFailure
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CardManagementService
import fi.refineid.android.core.CardPinLengths
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.FINEID_PIN_TRY_LIMIT
import fi.refineid.android.core.ManageOutcome
import fi.refineid.android.core.NativePin1State
import fi.refineid.android.core.NativePin2State
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.pinTryLimit
import fi.refineid.android.nfc.NfcCardWait
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus

private data class OutcomeNotice(
    val resId: Int,
    val arg: String? = null,
)

/** The notice a failed credential probe shows. */
private fun probeFailureNotice(kind: CardManagementFailure): OutcomeNotice =
    OutcomeNotice(
        when (kind) {
            CardManagementFailure.CARD_UNAVAILABLE -> R.string.unavailable
            else -> R.string.error
        },
    )

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun CardManagementScreen(
    cardManagementService: CardManagementService?,
    onConnectNfc: ((CanSubmission) -> Unit)? = null,
    nfcSnapshot: NfcReaderSnapshot? = null,
    onOpenOrganization: (Pin1Submission) -> Unit = { it.close() },
    isCardReady: Boolean = false,
    pinCache: fi.refineid.android.core.AuthenticationPinCache? = null,
    onPin1Changed: (() -> Unit)? = null,
    onPin2ChangeState: ((CardManagementService) -> ((Boolean) -> Unit))? = null,
    activationRequired: Boolean = false,
    onActivationSucceeded: (() -> Unit)? = null,
    reading: CardHealthReading = remember { CardHealthReading() },
) {
    val health = reading.health
    var isOperating by remember { mutableStateOf(false) }
    var selectedTask by
        remember(activationRequired) {
            mutableStateOf(
                taskAfterAnswer(
                    health,
                    if (activationRequired) ManagementTask.ACTIVATE_CARD else ManagementTask.CHANGE_PIN1,
                ),
            )
        }
    var outcomeNotice by remember { mutableStateOf(reading.failure?.let(::probeFailureNotice)) }
    var outcomeIsError by remember { mutableStateOf(reading.failure != null) }
    var showConfirmDialog by remember { mutableStateOf(false) }

    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current
    val currentPinState = remember { TextFieldState() }
    val newPinState = remember { TextFieldState() }
    val newPinConfirmState = remember { TextFieldState() }
    val newPin2State = remember { TextFieldState() }
    val newPin2ConfirmState = remember { TextFieldState() }
    val pukState = remember { TextFieldState() }
    val activationCodeState = remember { TextFieldState() }
    val canState = remember { TextFieldState() }

    fun clearEntries() {
        currentPinState.clearText()
        newPinState.clearText()
        newPinConfirmState.clearText()
        newPin2State.clearText()
        newPin2ConfirmState.clearText()
        pukState.clearText()
        activationCodeState.clearText()
    }

    DisposableEffect(Unit) {
        onDispose {
            clearEntries()
        }
    }

    fun probe() {
        val service = cardManagementService ?: return
        val updatePin2Change = onPin2ChangeState?.invoke(service)
        reading.probe(service) { result ->
            when (result) {
                is CardManagementResult.Success -> {
                    updatePin2Change?.invoke(result.value.pin2RequiresChangeBeforeSigning)
                    if (outcomeIsError && outcomeNotice?.resId == R.string.unavailable) {
                        outcomeNotice = null
                        outcomeIsError = false
                    }
                    selectedTask = taskAfterAnswer(result.value, selectedTask)
                }

                is CardManagementResult.Failure -> {
                    outcomeNotice = probeFailureNotice(result.kind)
                    outcomeIsError = true
                }
            }
        }
    }

    LaunchedEffect(isCardReady, nfcSnapshot?.tagGeneration) {
        if (isCardReady && !reading.isProbing && (!reading.hasAnswered || reading.failure != null)) {
            probe()
        }
    }

    val isActivationFlow =
        (activationRequired && (health == null || health.activationNeeds.any)) ||
            (health?.activationNeeds?.any == true) ||
            selectedTask == ManagementTask.ACTIVATE_CARD

    val needsPin1 = health?.activationNeeds?.pin1 ?: true
    val needsPin2 = health?.activationNeeds?.pin2 ?: true

    val currentPin = currentPinState.text.toString()
    val newPin = newPinState.text.toString()
    val newPinConfirm = newPinConfirmState.text.toString()
    val newPin2 = newPin2State.text.toString()
    val newPin2Confirm = newPin2ConfirmState.text.toString()
    val puk = pukState.text.toString()
    val activationCode = activationCodeState.text.toString()

    val pinLengths = health?.pinLengths ?: CardPinLengths.FINEID
    val pin1Bounds = pinLengths.pin1
    val pin2Bounds = pinLengths.pin2
    val pukBounds = pinLengths.puk
    val activationCodeBounds =
        health?.activationScheme?.activationEntryDigitCount?.let { it..it } ?: IntRange.EMPTY

    val targetBounds =
        if (selectedTask == ManagementTask.CHANGE_PIN2 || selectedTask == ManagementTask.RESET_PIN2) {
            pin2Bounds
        } else {
            pin1Bounds
        }

    val currentPinValid = targetBounds.contains(currentPin.length) && currentPin.all { it in '0'..'9' }
    val newPinValid = targetBounds.contains(newPin.length) && newPin.all { it in '0'..'9' }
    val confirmationValid = newPinValid && newPin == newPinConfirm
    val pinsDiffer = currentPin.isNotEmpty() && newPin.isNotEmpty() && currentPin != newPin
    val pukValid = pukBounds.contains(puk.length) && puk.all { it in '0'..'9' }

    val activationCodeValid =
        activationCodeBounds.contains(activationCode.length) && activationCode.all { it in '0'..'9' }

    val newPin1Valid = pin1Bounds.contains(newPin.length) && newPin.all { it in '0'..'9' }
    val newPin1ConfirmValid = newPin1Valid && newPin == newPinConfirm

    val newPin2Valid = pin2Bounds.contains(newPin2.length) && newPin2.all { it in '0'..'9' }
    val newPin2ConfirmValid = newPin2Valid && newPin2 == newPin2Confirm

    val retryLimit = health?.scheme?.pinTryLimit() ?: FINEID_PIN_TRY_LIMIT
    val pin1Attempts = health?.pin1State?.let { getAttempts(it, retryLimit) }
    val pin2Attempts = health?.pin2State?.let { getAttempts(it, retryLimit) }
    val pukAttempts = health?.pukState?.let { getAttempts(it, retryLimit) }

    val pukLocked = isLocked(health?.pukState, retryLimit)
    val pukLow = isLowAttempts(pukAttempts)
    val pukWarning = isWarningAttempts(pukAttempts, retryLimit)

    val pin1Locked = isLocked(health?.pin1State, retryLimit)
    val pin1Low = isLowAttempts(pin1Attempts)
    val pin1Warning = isWarningAttempts(pin1Attempts, retryLimit)

    val pin2Locked = isLocked(health?.pin2State, retryLimit)
    val pin2Low = isLowAttempts(pin2Attempts)
    val pin2Warning = isWarningAttempts(pin2Attempts, retryLimit)

    // A PUK the card reports blocked is not refused here: the card
    // answers for itself and spends nothing, and whether the holder's
    // code is a PUK or an activation PIN is never known, so the
    // recovery stays open. Only the last PUK try is refused.
    val isRefusedByPolicy =
        when (selectedTask) {
            ManagementTask.CHANGE_PIN1 -> pin1Locked || pin1Low
            ManagementTask.CHANGE_PIN2 -> pin2Locked || pin2Low
            ManagementTask.RESET_PIN1, ManagementTask.RESET_PIN2 -> pukLow
            ManagementTask.ACTIVATE_CARD -> false
        }

    val pukTask =
        selectedTask == ManagementTask.RESET_PIN1 ||
            selectedTask == ManagementTask.RESET_PIN2 ||
            selectedTask == ManagementTask.ACTIVATE_CARD

    val (guidanceMessage, guidanceTone) =
        when {
            pukTask && pukLocked -> {
                stringResource(R.string.puk_reported_blocked) to BannerTone.WARNING
            }

            selectedTask == ManagementTask.CHANGE_PIN1 && pin1Locked -> {
                stringResource(R.string.pin1_blocked) to BannerTone.INFO
            }

            selectedTask == ManagementTask.CHANGE_PIN1 && pin1Low -> {
                stringResource(R.string.refuse_low_attempts_pin) to BannerTone.CRITICAL
            }

            selectedTask == ManagementTask.CHANGE_PIN1 && pin1Warning -> {
                stringResource(
                    R.string.spent_attempts_notice,
                    stringResource(R.string.pin1),
                    pin1Attempts ?: 0,
                    retryLimit,
                ) to BannerTone.WARNING
            }

            selectedTask == ManagementTask.CHANGE_PIN2 && pin2Locked -> {
                stringResource(R.string.pin2_blocked) to BannerTone.INFO
            }

            selectedTask == ManagementTask.CHANGE_PIN2 && pin2Low -> {
                stringResource(R.string.refuse_low_attempts_pin) to BannerTone.CRITICAL
            }

            selectedTask == ManagementTask.CHANGE_PIN2 && health?.pin2RequiresChangeBeforeSigning == true -> {
                stringResource(R.string.pin2_change_required_before_signing) to BannerTone.WARNING
            }

            selectedTask == ManagementTask.CHANGE_PIN2 && pin2Warning -> {
                stringResource(
                    R.string.spent_attempts_notice,
                    stringResource(R.string.pin2),
                    pin2Attempts ?: 0,
                    retryLimit,
                ) to BannerTone.WARNING
            }

            (selectedTask == ManagementTask.RESET_PIN1 || selectedTask == ManagementTask.RESET_PIN2) && pukLow -> {
                stringResource(R.string.refuse_low_attempts_puk) to BannerTone.CRITICAL
            }

            (selectedTask == ManagementTask.RESET_PIN1 || selectedTask == ManagementTask.RESET_PIN2) && pukWarning -> {
                stringResource(R.string.spent_attempts_notice, "PUK", pukAttempts ?: 0, retryLimit) to
                    BannerTone.WARNING
            }

            selectedTask == ManagementTask.RESET_PIN1 && pin1Locked -> {
                stringResource(R.string.pin1_blocked) to BannerTone.INFO
            }

            selectedTask == ManagementTask.RESET_PIN2 && pin2Locked -> {
                stringResource(R.string.pin2_blocked) to BannerTone.INFO
            }

            else -> {
                null to null
            }
        }

    // Nothing goes to a readable card before it has answered with its
    // counters, so the retry floor above judges what the card said.
    val composedTask = selectedTask
    val awaitingAnswer = isCardReady && health == null
    val canExecute =
        !awaitingAnswer &&
            !isRefusedByPolicy &&
            when (composedTask) {
                ManagementTask.CHANGE_PIN1, ManagementTask.CHANGE_PIN2 -> {
                    currentPinValid && newPinValid && confirmationValid &&
                        pinsDiffer
                }

                ManagementTask.RESET_PIN1, ManagementTask.RESET_PIN2 -> {
                    pukValid && newPinValid && confirmationValid
                }

                ManagementTask.ACTIVATE_CARD -> {
                    executableActivationScheme(health) != null &&
                        activationCodeValid &&
                        (!needsPin1 || newPin1ConfirmValid) &&
                        (!needsPin2 || newPin2ConfirmValid) &&
                        (needsPin1 || needsPin2)
                }
            }

    val pin1Name = stringResource(R.string.pin1)
    val pin2Name = stringResource(R.string.pin2)

    fun executeOperation() {
        if (!canExecute || isOperating || cardManagementService == null) return
        val currentHealth = reading.health
        if (selectedTask != composedTask || currentHealth != health) return
        focusManager.clearFocus()
        keyboardController?.hide()

        when (composedTask) {
            ManagementTask.CHANGE_PIN1, ManagementTask.CHANGE_PIN2 -> {
                isOperating = true
                outcomeNotice = null
                val curBytes = currentPin.toByteArray(Charsets.US_ASCII)
                val newBytes = newPin.toByteArray(Charsets.US_ASCII)
                val isPin1 = composedTask == ManagementTask.CHANGE_PIN1
                val pinName = if (isPin1) pin1Name else pin2Name
                val updatePin2Change = if (!isPin1) onPin2ChangeState?.invoke(cardManagementService) else null
                if (isPin1) {
                    pinCache?.clear()
                    onPin1Changed?.invoke()
                }
                val callback: (CardManagementResult<ManageOutcome>) -> Unit = { result ->
                    isOperating = false
                    clearEntries()
                    when (result) {
                        is CardManagementResult.Success -> {
                            if (result.value is ManageOutcome.Succeeded) {
                                outcomeNotice = OutcomeNotice(R.string.pin_changed_success, pinName)
                                outcomeIsError = false
                                if (isPin1) {
                                    pinCache?.clear()
                                    onPin1Changed?.invoke()
                                } else {
                                    updatePin2Change?.invoke(false)
                                }
                            } else {
                                outcomeNotice = OutcomeNotice(changeRefusalNotice(result.value, composedTask))
                                outcomeIsError = true
                            }
                            probe()
                        }

                        is CardManagementResult.Failure -> {
                            outcomeNotice =
                                OutcomeNotice(
                                    if (result.kind == CardManagementFailure.SAFETY_REFUSED) {
                                        R.string.refuse_low_attempts_pin
                                    } else {
                                        R.string.error
                                    },
                                )
                            outcomeIsError = true
                        }
                    }
                }
                if (isPin1) {
                    cardManagementService.changePin1(curBytes, newBytes, callback)
                } else {
                    cardManagementService.changePin2(curBytes, newBytes, callback)
                }
            }

            ManagementTask.RESET_PIN1, ManagementTask.RESET_PIN2 -> {
                isOperating = true
                outcomeNotice = null
                val pukBytes = puk.toByteArray(Charsets.US_ASCII)
                val newBytes = newPin.toByteArray(Charsets.US_ASCII)
                val isPin1 = composedTask == ManagementTask.RESET_PIN1
                val pinName = if (isPin1) pin1Name else pin2Name
                val updatePin2Change = if (!isPin1) onPin2ChangeState?.invoke(cardManagementService) else null
                if (isPin1) {
                    pinCache?.clear()
                    onPin1Changed?.invoke()
                }
                val callback: (CardManagementResult<ManageOutcome>) -> Unit = { result ->
                    isOperating = false
                    clearEntries()
                    when (result) {
                        is CardManagementResult.Success -> {
                            if (result.value is ManageOutcome.Succeeded) {
                                outcomeNotice = OutcomeNotice(R.string.pin_reset_success, pinName)
                                outcomeIsError = false
                                if (isPin1) {
                                    pinCache?.clear()
                                    onPin1Changed?.invoke()
                                } else {
                                    updatePin2Change?.invoke(false)
                                }
                            } else {
                                outcomeNotice =
                                    OutcomeNotice(
                                        if (result.value is ManageOutcome.Locked) {
                                            R.string.puk_reported_blocked
                                        } else {
                                            R.string.error
                                        },
                                    )
                                outcomeIsError = true
                            }
                            probe()
                        }

                        is CardManagementResult.Failure -> {
                            outcomeNotice = OutcomeNotice(pukFailureNotice(result.kind))
                            outcomeIsError = true
                        }
                    }
                }
                if (isPin1) {
                    cardManagementService.unblockPin1(pukBytes, newBytes, callback)
                } else {
                    cardManagementService.unblockPin2(pukBytes, newBytes, callback)
                }
            }

            ManagementTask.ACTIVATE_CARD -> {
                val scheme = executableActivationScheme(currentHealth) ?: return
                isOperating = true
                outcomeNotice = null
                val requestedPin1 = needsPin1
                val requestedPin2 = needsPin2
                val codeBytes = activationCode.toByteArray(Charsets.US_ASCII)
                val new1Bytes =
                    if (requestedPin1) {
                        newPin.toByteArray(Charsets.US_ASCII)
                    } else {
                        null
                    }
                val new2Bytes =
                    if (requestedPin2) {
                        newPin2.toByteArray(Charsets.US_ASCII)
                    } else {
                        null
                    }
                pinCache?.clear()
                onPin1Changed?.invoke()
                cardManagementService.activateCard(scheme, codeBytes, new1Bytes, new2Bytes) { result ->
                    isOperating = false
                    clearEntries()
                    when (result) {
                        is CardManagementResult.Success -> {
                            val actReport = result.value
                            val pin1Ok = !requestedPin1 || actReport.pin1Outcome is ManageOutcome.Succeeded
                            val pin2Ok = !requestedPin2 || actReport.pin2Outcome is ManageOutcome.Succeeded
                            if (pin1Ok && pin2Ok && (requestedPin1 || requestedPin2)) {
                                outcomeNotice = OutcomeNotice(R.string.card_activated_success)
                                outcomeIsError = false
                                pinCache?.clear()
                                onPin1Changed?.invoke()
                                onActivationSucceeded?.invoke()
                                probe()
                            } else {
                                outcomeNotice = OutcomeNotice(R.string.error)
                                outcomeIsError = true
                                probe()
                            }
                        }

                        is CardManagementResult.Failure -> {
                            outcomeNotice = OutcomeNotice(pukFailureNotice(result.kind))
                            outcomeIsError = true
                        }
                    }
                }
            }
        }
    }

    Column(
        modifier =
            Modifier
                .fillMaxWidth()
                .imePadding()
                .testTag("CardManagementScreen"),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        // NFC Connection section if card is not ready
        if (!isCardReady && onConnectNfc != null) {
            Section(stringResource(R.string.nfc)) {
                NavigationGroup {
                    Column(
                        modifier =
                            Modifier
                                .fillMaxWidth()
                                .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        val accessNumberKnown =
                            nfcSnapshot?.isPrimed == true || fi.refineid.android.core.CanSessionStore.hasCan
                        when {
                            nfcSnapshot?.cardKind == NfcCardKind.ORGANIZATION -> {
                                OrganizationPin1Entry(
                                    attemptsLeft = nfcSnapshot.pin1AttemptsLeft,
                                    answer = nfcSnapshot.pin1Answer,
                                    isOpening = nfcSnapshot.status == NfcReaderStatus.CONNECTING,
                                    onSubmit = onOpenOrganization,
                                )
                            }

                            // A known access number opens the card on the tap.
                            !NfcCardWait.offersAccessNumber(nfcSnapshot?.status, accessNumberKnown, null) -> {
                                Text(stringResource(R.string.hold_card_against_back))
                                NfcCardProblemText(nfcSnapshot)
                            }

                            else -> {
                                NfcCardProblemText(nfcSnapshot)
                                val canReady = canEntryReady(canState.text)
                                CanField(
                                    state = canState,
                                    testTag = "managementCardAccessNumber",
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                Button(
                                    onClick = {
                                        canEntrySubmission(canState.text)?.let { can ->
                                            fi.refineid.android.core.CanSessionStore
                                                .remember(can)
                                            onConnectNfc(can)
                                        }
                                    },
                                    enabled = canReady,
                                    modifier =
                                        Modifier
                                            .fillMaxWidth()
                                            .testTag("managementReadCard"),
                                ) {
                                    Text(stringResource(R.string.read_identity_card))
                                }
                            }
                        }
                    }
                }
            }
        }

        // Guidance / Policy Banner
        if (guidanceMessage != null && guidanceTone != null && outcomeNotice == null) {
            GuidanceBanner(
                message = guidanceMessage,
                tone = guidanceTone,
            )
        }

        // The forms show at once with the FINEID bounds, and the card's
        // counters and lengths fill in when it answers; a card awaiting
        // activation shows its form once the probe has named its scheme.
        if (isActivationFlow) {
            if (health != null) {
                CardActivationForm(
                    health = health,
                    pinLengths = pinLengths,
                    needsPin1 = needsPin1,
                    needsPin2 = needsPin2,
                    activationCodeState = activationCodeState,
                    newPin1State = newPinState,
                    newPin1ConfirmState = newPinConfirmState,
                    newPin2State = newPin2State,
                    newPin2ConfirmState = newPin2ConfirmState,
                    canExecute = canExecute,
                    isOperating = isOperating,
                    onSubmit = { showConfirmDialog = true },
                )
            }
            outcomeNotice?.let { notice ->
                val message =
                    if (notice.arg != null) {
                        stringResource(notice.resId, notice.arg)
                    } else {
                        stringResource(notice.resId)
                    }
                OutcomeBanner(
                    message = message,
                    isError = outcomeIsError,
                )
            }
        } else {
            // Task Form
            Section(
                when (selectedTask) {
                    ManagementTask.CHANGE_PIN1 -> stringResource(R.string.change_pin1)
                    ManagementTask.CHANGE_PIN2 -> stringResource(R.string.change_pin2)
                    ManagementTask.RESET_PIN1 -> stringResource(R.string.reset_pin1)
                    ManagementTask.RESET_PIN2 -> stringResource(R.string.reset_pin2)
                    ManagementTask.ACTIVATE_CARD -> ""
                },
            ) {
                when (selectedTask) {
                    ManagementTask.CHANGE_PIN1, ManagementTask.CHANGE_PIN2 -> {
                        ChangePinForm(
                            task = selectedTask,
                            pinLengths = pinLengths,
                            currentState = currentPinState,
                            newState = newPinState,
                            confirmState = newPinConfirmState,
                            canExecute = canExecute,
                            isOperating = isOperating,
                            currentValid = currentPinValid,
                            newValid = newPinValid,
                            confirmValid = confirmationValid,
                            pinsDiffer = pinsDiffer,
                            onSubmit = { showConfirmDialog = true },
                        )
                    }

                    ManagementTask.RESET_PIN1, ManagementTask.RESET_PIN2 -> {
                        ResetPinForm(
                            task = selectedTask,
                            pinLengths = pinLengths,
                            pukState = pukState,
                            newState = newPinState,
                            confirmState = newPinConfirmState,
                            canExecute = canExecute,
                            isOperating = isOperating,
                            pukValid = pukValid,
                            newValid = newPinValid,
                            confirmValid = confirmationValid,
                            onSubmit = { showConfirmDialog = true },
                        )
                    }

                    ManagementTask.ACTIVATE_CARD -> {}
                }
            }

            // Inline outcome banner right below the form's submit button.
            outcomeNotice?.let { notice ->
                val message =
                    if (notice.arg != null) {
                        stringResource(notice.resId, notice.arg)
                    } else {
                        stringResource(notice.resId)
                    }
                OutcomeBanner(
                    message = message,
                    isError = outcomeIsError,
                )
            }

            // Task Selector (at the bottom)
            Section(stringResource(R.string.card_pins)) {
                TaskSelector(
                    selectedTask = selectedTask,
                    onSelect = { task ->
                        selectedTask = task
                        outcomeNotice = null
                        clearEntries()
                    },
                )
            }
        }
    }

    if (showConfirmDialog) {
        val (dialogTitle, dialogMsg) =
            when (selectedTask) {
                ManagementTask.CHANGE_PIN1, ManagementTask.CHANGE_PIN2 -> {
                    val isPin1 = selectedTask == ManagementTask.CHANGE_PIN1
                    val pinName = if (isPin1) pin1Name else pin2Name
                    val attempts = if (isPin1) pin1Attempts else pin2Attempts
                    val title = stringResource(R.string.confirm_change_title, pinName)
                    val msg =
                        if (isWarningAttempts(attempts, retryLimit)) {
                            stringResource(R.string.confirm_pin_change_warning, pinName, attempts ?: 0)
                        } else {
                            null
                        }
                    title to msg
                }

                ManagementTask.RESET_PIN1, ManagementTask.RESET_PIN2 -> {
                    val isPin1 = selectedTask == ManagementTask.RESET_PIN1
                    val pinName = if (isPin1) pin1Name else pin2Name
                    val attempts = pukAttempts
                    val title = stringResource(R.string.confirm_reset_title, pinName)
                    val msg =
                        if (isWarningAttempts(attempts, retryLimit)) {
                            stringResource(R.string.confirm_pin_reset_warning, "PUK", attempts ?: 0)
                        } else {
                            null
                        }
                    title to msg
                }

                ManagementTask.ACTIVATE_CARD -> {
                    val title = stringResource(R.string.confirm_activation_title)
                    val msg =
                        if (needsPin1 && needsPin2) {
                            stringResource(R.string.confirm_activation_dialog_msg_both)
                        } else if (needsPin1) {
                            stringResource(
                                R.string.confirm_activation_dialog_msg_single,
                                stringResource(R.string.pin1),
                            )
                        } else {
                            stringResource(
                                R.string.confirm_activation_dialog_msg_single,
                                stringResource(R.string.pin2),
                            )
                        }
                    title to msg
                }
            }

        AlertDialog(
            onDismissRequest = { showConfirmDialog = false },
            title = { Text(dialogTitle) },
            text = dialogMsg?.let { msg -> { Text(msg) } },
            confirmButton = {
                Button(
                    onClick = {
                        showConfirmDialog = false
                        executeOperation()
                    },
                    modifier = Modifier.testTag("managementConfirmButton"),
                ) {
                    Text(stringResource(R.string.proceed))
                }
            },
            dismissButton = {
                OutlinedButton(onClick = { showConfirmDialog = false }) {
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }
}

private enum class BannerTone {
    INFO,
    WARNING,
    CRITICAL,
}

private fun getAttempts(
    state: Any,
    retryLimit: Int = FINEID_PIN_TRY_LIMIT,
): Int? =
    when (state) {
        is NativePin1State.Remaining -> state.attempts
        is NativePin2State.Remaining -> state.attempts
        is NativePin1State.Locked, is NativePin2State.Locked -> 0
        is NativePin1State.Verified, is NativePin2State.Verified -> retryLimit
        else -> null
    }

private fun pukFailureNotice(kind: CardManagementFailure): Int =
    if (kind == CardManagementFailure.SAFETY_REFUSED) {
        R.string.refuse_low_attempts_puk
    } else {
        R.string.error
    }

private fun isLowAttempts(attempts: Int?): Boolean = attempts != null && attempts == 1

private fun isWarningAttempts(
    attempts: Int?,
    retryLimit: Int = FINEID_PIN_TRY_LIMIT,
): Boolean = attempts != null && attempts in 2 until retryLimit

private fun isLocked(
    state: Any?,
    retryLimit: Int = FINEID_PIN_TRY_LIMIT,
): Boolean =
    state is NativePin1State.Locked ||
        state is NativePin2State.Locked ||
        (state?.let { getAttempts(it, retryLimit) } == 0)

@Composable
private fun GuidanceBanner(
    message: String,
    tone: BannerTone,
    modifier: Modifier = Modifier,
) {
    val (containerColor, contentColor, icon) =
        when (tone) {
            BannerTone.CRITICAL -> {
                Triple(
                    MaterialTheme.colorScheme.errorContainer,
                    MaterialTheme.colorScheme.onErrorContainer,
                    Icons.Outlined.Warning,
                )
            }

            BannerTone.WARNING -> {
                val warning = warningContainerColors()
                Triple(warning.container, warning.content, Icons.Outlined.Warning)
            }

            BannerTone.INFO -> {
                Triple(
                    MaterialTheme.colorScheme.secondaryContainer,
                    MaterialTheme.colorScheme.onSecondaryContainer,
                    Icons.Outlined.CheckCircle,
                )
            }
        }

    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = containerColor),
        shape = RoundedCornerShape(10.dp),
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = contentColor,
            )
            Text(text = message, color = contentColor, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

/**
 * The four tasks, one full-width button per row: a long Finnish PIN name
 * fits on one line with its number only across the whole column.
 */
@Composable
private fun TaskSelector(
    selectedTask: ManagementTask,
    onSelect: (ManagementTask) -> Unit,
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        listOf(
            Triple(ManagementTask.CHANGE_PIN1, R.string.change_pin1, "managementTask.changePin1"),
            Triple(ManagementTask.CHANGE_PIN2, R.string.change_pin2, "managementTask.changePin2"),
            Triple(ManagementTask.RESET_PIN1, R.string.reset_pin1, "managementTask.resetPin1"),
            Triple(ManagementTask.RESET_PIN2, R.string.reset_pin2, "managementTask.resetPin2"),
        ).forEach { (task, label, tag) ->
            TaskButton(
                text = stringResource(label),
                isSelected = selectedTask == task,
                onClick = { onSelect(task) },
                modifier = Modifier.fillMaxWidth().testTag(tag),
            )
        }
    }
}

@Composable
private fun TaskButton(
    text: String,
    isSelected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    if (isSelected) {
        Button(
            onClick = onClick,
            modifier = modifier,
            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
            shape = RoundedCornerShape(10.dp),
        ) {
            Text(text = text, style = MaterialTheme.typography.labelLarge)
        }
    } else {
        OutlinedButton(
            onClick = onClick,
            modifier = modifier,
            shape = RoundedCornerShape(10.dp),
        ) {
            Text(text = text, style = MaterialTheme.typography.labelLarge)
        }
    }
}

@Composable
private fun OutcomeBanner(
    message: String,
    isError: Boolean,
) {
    val success = successContainerColors()
    val containerColor = if (isError) MaterialTheme.colorScheme.errorContainer else success.container
    val contentColor = if (isError) MaterialTheme.colorScheme.onErrorContainer else success.content

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = containerColor),
        shape = RoundedCornerShape(10.dp),
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(
                imageVector = if (isError) Icons.Outlined.Warning else Icons.Outlined.CheckCircle,
                contentDescription = null,
                tint = contentColor,
            )
            Text(text = message, color = contentColor, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun ChangePinForm(
    task: ManagementTask,
    pinLengths: CardPinLengths,
    currentState: TextFieldState,
    newState: TextFieldState,
    confirmState: TextFieldState,
    canExecute: Boolean,
    isOperating: Boolean,
    currentValid: Boolean,
    newValid: Boolean,
    confirmValid: Boolean,
    pinsDiffer: Boolean,
    onSubmit: () -> Unit,
) {
    NavigationGroup {
        Column(
            modifier =
                Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            val isPin2 = task == ManagementTask.CHANGE_PIN2
            val currentLabel =
                if (isPin2) {
                    stringResource(R.string.current_pin2)
                } else {
                    stringResource(R.string.current_pin1)
                }
            val newLabel =
                if (isPin2) {
                    stringResource(R.string.new_pin2)
                } else {
                    stringResource(R.string.new_pin1)
                }
            val repeatLabel =
                if (isPin2) {
                    stringResource(R.string.new_pin2_again)
                } else {
                    stringResource(R.string.new_pin1_again)
                }
            val buttonLabel =
                if (isPin2) {
                    stringResource(R.string.change_pin2)
                } else {
                    stringResource(R.string.change_pin1)
                }
            val pinRange = if (isPin2) pinLengths.pin2 else pinLengths.pin1
            val lengthHint = digitRangeHint(pinRange)

            val pinMismatch =
                confirmState.text.isNotEmpty() &&
                    confirmState.text.toString() != newState.text.toString()

            ManagedPasswordField(
                state = currentState,
                label = currentLabel,
                maxLength = pinRange.last,
                supportingText = lengthHint,
                imeAction = ImeAction.Next,
                testTag = "managementCurrentPin",
            )

            ManagedPasswordField(
                state = newState,
                label = newLabel,
                maxLength = pinRange.last,
                supportingText = lengthHint,
                imeAction = ImeAction.Next,
                testTag = "managementNewPin",
            )

            ManagedPasswordField(
                state = confirmState,
                label = repeatLabel,
                maxLength = pinRange.last,
                isError = pinMismatch,
                errorMessage = if (pinMismatch) stringResource(R.string.pins_do_not_match) else null,
                imeAction = ImeAction.Done,
                onKeyboardAction = { if (canExecute && !isOperating) onSubmit() },
                testTag = "managementNewPinRepeat",
            )

            Button(
                onClick = onSubmit,
                enabled = canExecute && !isOperating,
                modifier =
                    Modifier
                        .fillMaxWidth()
                        .testTag("managementSubmit"),
            ) {
                if (isOperating) {
                    CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                } else {
                    Text(buttonLabel)
                }
            }
        }
    }
}

@Composable
private fun ResetPinForm(
    task: ManagementTask,
    pinLengths: CardPinLengths,
    pukState: TextFieldState,
    newState: TextFieldState,
    confirmState: TextFieldState,
    canExecute: Boolean,
    isOperating: Boolean,
    pukValid: Boolean,
    newValid: Boolean,
    confirmValid: Boolean,
    onSubmit: () -> Unit,
) {
    NavigationGroup {
        Column(
            modifier =
                Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            val isPin2 = task == ManagementTask.RESET_PIN2
            val newLabel =
                if (isPin2) {
                    stringResource(R.string.new_pin2)
                } else {
                    stringResource(R.string.new_pin1)
                }
            val repeatLabel =
                if (isPin2) {
                    stringResource(R.string.new_pin2_again)
                } else {
                    stringResource(R.string.new_pin1_again)
                }
            val buttonLabel =
                if (isPin2) {
                    stringResource(R.string.reset_pin2)
                } else {
                    stringResource(R.string.reset_pin1)
                }
            val pinRange = if (isPin2) pinLengths.pin2 else pinLengths.pin1
            val lengthHint = digitRangeHint(pinRange)

            val pinMismatch =
                confirmState.text.isNotEmpty() &&
                    confirmState.text.toString() != newState.text.toString()

            ManagedPasswordField(
                state = pukState,
                label = stringResource(R.string.puk_code),
                maxLength = pinLengths.puk.last,
                supportingText = digitRangeHint(pinLengths.puk),
                imeAction = ImeAction.Next,
                testTag = "managementPuk",
            )

            ManagedPasswordField(
                state = newState,
                label = newLabel,
                maxLength = pinRange.last,
                supportingText = lengthHint,
                imeAction = ImeAction.Next,
                testTag = "managementNewPin",
            )

            ManagedPasswordField(
                state = confirmState,
                label = repeatLabel,
                maxLength = pinRange.last,
                isError = pinMismatch,
                errorMessage = if (pinMismatch) stringResource(R.string.pins_do_not_match) else null,
                imeAction = ImeAction.Done,
                onKeyboardAction = { if (canExecute && !isOperating) onSubmit() },
                testTag = "managementNewPinRepeat",
            )

            Button(
                onClick = onSubmit,
                enabled = canExecute && !isOperating,
                modifier =
                    Modifier
                        .fillMaxWidth()
                        .testTag("managementSubmit"),
            ) {
                if (isOperating) {
                    CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                } else {
                    Text(buttonLabel)
                }
            }
        }
    }
}

@Composable
private fun CardActivationForm(
    health: CredentialHealth,
    pinLengths: CardPinLengths,
    needsPin1: Boolean,
    needsPin2: Boolean,
    activationCodeState: TextFieldState,
    newPin1State: TextFieldState,
    newPin1ConfirmState: TextFieldState,
    newPin2State: TextFieldState,
    newPin2ConfirmState: TextFieldState,
    canExecute: Boolean,
    isOperating: Boolean,
    onSubmit: () -> Unit,
) {
    val activationCodeLength = health.activationScheme.activationEntryDigitCount ?: return

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        if (!needsPin1 && needsPin2) {
            Text(
                text = stringResource(R.string.half_activated_pin2_needed),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.primary,
            )
        } else if (needsPin1 && !needsPin2) {
            Text(
                text = stringResource(R.string.half_activated_pin1_needed),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.primary,
            )
        }

        NavigationGroup {
            Column(
                modifier =
                    Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                ManagedPasswordField(
                    state = activationCodeState,
                    label = stringResource(R.string.activation_pin),
                    maxLength = activationCodeLength,
                    supportingText = digitRangeHint(activationCodeLength..activationCodeLength),
                    imeAction = ImeAction.Next,
                    testTag = UiAutomationIds.ACTIVATION_CODE_FIELD,
                )
            }
        }

        if (needsPin1) {
            val pin1Mismatch =
                newPin1ConfirmState.text.isNotEmpty() &&
                    newPin1ConfirmState.text.toString() != newPin1State.text.toString()

            Section(stringResource(R.string.pin1)) {
                NavigationGroup {
                    Column(
                        modifier =
                            Modifier
                                .fillMaxWidth()
                                .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        ManagedPasswordField(
                            state = newPin1State,
                            label = stringResource(R.string.new_pin1),
                            maxLength = pinLengths.pin1.last,
                            supportingText = digitRangeHint(pinLengths.pin1),
                            imeAction = ImeAction.Next,
                            testTag = UiAutomationIds.ACTIVATION_NEW_PIN1_FIELD,
                        )

                        ManagedPasswordField(
                            state = newPin1ConfirmState,
                            label = stringResource(R.string.new_pin1_again),
                            maxLength = pinLengths.pin1.last,
                            isError = pin1Mismatch,
                            errorMessage = if (pin1Mismatch) stringResource(R.string.pins_do_not_match) else null,
                            imeAction = if (needsPin2) ImeAction.Next else ImeAction.Done,
                            onKeyboardAction =
                                if (!needsPin2) {
                                    { if (canExecute && !isOperating) onSubmit() }
                                } else {
                                    null
                                },
                            testTag = UiAutomationIds.ACTIVATION_NEW_PIN1_REPEAT_FIELD,
                        )
                    }
                }
            }
        }

        if (needsPin2) {
            val pin2Mismatch =
                newPin2ConfirmState.text.isNotEmpty() &&
                    newPin2ConfirmState.text.toString() != newPin2State.text.toString()

            Section(stringResource(R.string.pin2)) {
                NavigationGroup {
                    Column(
                        modifier =
                            Modifier
                                .fillMaxWidth()
                                .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        ManagedPasswordField(
                            state = newPin2State,
                            label = stringResource(R.string.new_pin2),
                            maxLength = pinLengths.pin2.last,
                            supportingText = digitRangeHint(pinLengths.pin2),
                            imeAction = ImeAction.Next,
                            testTag = UiAutomationIds.ACTIVATION_NEW_PIN2_FIELD,
                        )

                        ManagedPasswordField(
                            state = newPin2ConfirmState,
                            label = stringResource(R.string.new_pin2_again),
                            maxLength = pinLengths.pin2.last,
                            isError = pin2Mismatch,
                            errorMessage = if (pin2Mismatch) stringResource(R.string.pins_do_not_match) else null,
                            imeAction = ImeAction.Done,
                            onKeyboardAction = { if (canExecute && !isOperating) onSubmit() },
                            testTag = UiAutomationIds.ACTIVATION_NEW_PIN2_REPEAT_FIELD,
                        )
                    }
                }
            }
        }

        Button(
            onClick = onSubmit,
            enabled = canExecute && !isOperating,
            modifier =
                Modifier
                    .fillMaxWidth()
                    .testTag(UiAutomationIds.ACTIVATION_SUBMIT_ACTION),
        ) {
            if (isOperating) {
                CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
            } else {
                Text(stringResource(R.string.activate_card))
            }
        }
    }
}

/**
 * The digit counts a field takes, as its supporting text: one count, a
 * range, or nothing when the card accepts no length.
 */
@Composable
private fun digitRangeHint(range: IntRange): String? =
    when {
        range.isEmpty() -> null
        range.first == range.last -> stringResource(R.string.digit_count_hint, range.first)
        else -> stringResource(R.string.digit_range_hint, range.first, range.last)
    }

@Composable
private fun ManagedPasswordField(
    state: TextFieldState,
    label: String,
    testTag: String,
    modifier: Modifier = Modifier,
    imeAction: ImeAction = ImeAction.Next,
    onKeyboardAction: (() -> Unit)? = null,
    maxLength: Int = 12,
    supportingText: String? = null,
    isError: Boolean = false,
    errorMessage: String? = null,
) {
    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        SecretField(
            state = state,
            testTag = testTag,
            modifier = Modifier.fillMaxWidth(),
            label = label,
            inputTransformation = remember(maxLength) { digitsOnlyTransformation(maxLength) },
            imeAction = imeAction,
            onKeyboardAction = onKeyboardAction,
            revealNames = PinRevealNames,
        )
        if (isError && errorMessage != null) {
            Text(
                text = errorMessage,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(start = 16.dp),
            )
        } else if (supportingText != null) {
            Text(
                text = supportingText,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(start = 16.dp),
            )
        }
    }
}

private fun digitsOnlyTransformation(maxLength: Int): InputTransformation =
    InputTransformation {
        val text = asCharSequence()
        if (text.length > maxLength || !text.all { it in '0'..'9' }) {
            revertAllChanges()
        }
    }
