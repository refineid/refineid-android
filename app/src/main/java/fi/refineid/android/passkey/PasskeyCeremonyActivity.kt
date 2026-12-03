// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
// A card, a reader or the platform can fail in any way mid-ceremony, and every
// such failure has to close the PIN and answer the screen, so the catch is broad.
@file:Suppress("TooGenericExceptionCaught")

package fi.refineid.android.passkey

import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.provider.ProviderGetCredentialRequest
import fi.refineid.android.BuildConfig
import fi.refineid.android.R
import fi.refineid.android.RefineIdApplication
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.AuthenticationSignResult
import fi.refineid.android.core.NativeAuthenticationCertificate
import fi.refineid.android.core.Pin1Retention
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.Pin1VerificationResult
import fi.refineid.android.diagnostics.AppTrace
import fi.refineid.android.usb.CardPresence
import java.util.concurrent.atomic.AtomicBoolean

/**
 * One passkey ceremony: the site Credential Manager named, the card's
 * authentication key, and PIN 1. A registration returns the card's public key
 * in a `none` attestation; an assertion has the card sign the authenticator
 * data and the platform's client data hash. The private key never leaves the
 * card and PIN 1 never leaves this screen.
 */
@Suppress("TooManyFunctions")
internal class PasskeyCeremonyActivity : Activity() {
    private lateinit var message: TextView
    private lateinit var pinField: EditText
    private lateinit var unlock: Button
    private var hasReusedHeldPin = false

    /** One card conversation at a time: a second submit or a held PIN never starts another. */
    private val ceremonyStarted = AtomicBoolean(false)

    /** The holder chose to type a PIN, so waiting for a held one stops at once. */
    private val holderTypedPin = AtomicBoolean(false)

    /** The digits of the PIN in flight, so a failure on any thread can still wipe them. */
    private var ceremonyDigits: ByteArray? = null

    private var createdOptions: PasskeyCreationOptions? = null
    private var assertedOptions: PasskeyAssertionOptions? = null
    private var clientDataHash: ClientDataHash? = null
    private var clientDataJson: String? = null
    private var declaredOriginText: String? = null
    private var callerPackage: String? = null
    private var origin: PasskeyOrigin? = null
    private var isCreate = false

    private val handleStore by lazy { PasskeyHandleStore(this) }
    private val custody by lazy {
        PasskeyPinCustody((application as RefineIdApplication).authenticationPinCache)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // A gated-off build declares this activity disabled; closing here keeps
        // a ceremony from ever reading a request or touching the card.
        if (!BuildConfig.FEATURE_IDENTYCARD_IDENTITY_AS_PASSKEY) {
            finish()
            return
        }
        if (!BuildConfig.DEBUG) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        window.decorView.importantForAutofill =
            View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        window.decorView.importantForContentCapture =
            View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        val createRequest = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        val getRequest =
            if (createRequest == null) {
                PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
            } else {
                null
            }
        origin = resolveOrigin(createRequest, getRequest)
        if (origin == null) {
            AppTrace.passkeyStep(PasskeyCeremonyStep.ORIGIN_REFUSED)
            finish()
            return
        }
        val requestJson =
            when {
                createRequest != null -> {
                    isCreate = true
                    (createRequest.callingRequest as? CreatePublicKeyCredentialRequest)?.requestJson
                }

                getRequest != null -> {
                    publicKeyOption(getRequest)?.requestJson
                }

                else -> {
                    null
                }
            }
        if (requestJson == null) {
            finish()
            return
        }
        clientDataHash =
            when {
                createRequest != null -> {
                    (createRequest.callingRequest as? CreatePublicKeyCredentialRequest)?.clientDataHash
                }

                else -> {
                    getRequest?.let(::publicKeyOption)?.clientDataHash
                }
            }?.let(ClientDataHash::of)
        buildScreen()
        if (!parseOptions(requestJson)) {
            AppTrace.passkeyStep(PasskeyCeremonyStep.OPTIONS_REFUSED)
            // With no options there is no ceremony to run: the field closes and the
            // card is left alone rather than read for a request that cannot be served.
            hasReusedHeldPin = true
            unlock.isEnabled = false
            show(R.string.card_read_failed)
        }
    }

    override fun onResume() {
        super.onResume()
        val application = application as RefineIdApplication
        application.nfcReaderController.attach(this)
        if (!hasReusedHeldPin) {
            hasReusedHeldPin = true
            reuseHeldPin()
        }
    }

    /** Runs the ceremony on the PIN 1 the app already holds, instead of asking for it again. */
    private fun reuseHeldPin() {
        Thread {
            val service = cardService()
            val held = awaitHeldPin(service) ?: return@Thread
            // A PIN the holder typed while the card was being waited for wins.
            if (holderTypedPin.get() || !ceremonyStarted.compareAndSet(false, true)) {
                held.close()
                return@Thread
            }
            onMain {
                pinField.text.clear()
                pinField.visibility = View.GONE
                unlock.visibility = View.GONE
                message.setText(R.string.card_reading_hold_still)
                message.visibility = TextView.VISIBLE
            }
            performGuarded(service, held)
        }.start()
    }

    /**
     * The PIN held for the card, once the holder's card answers. The card is not
     * on the phone when the ceremony opens, so the read waits for it instead of
     * reporting a missing card before the holder has presented one.
     */
    private fun awaitHeldPin(service: AuthenticationCardService): Pin1Submission? {
        repeat(CARD_WAIT_ATTEMPTS) {
            if (holderTypedPin.get()) {
                return null
            }
            val retention = custody.retention(service)
            if (retention != null) {
                custody.held(retention)?.let { return it }
                return null
            }
            Thread.sleep(CARD_WAIT_INTERVAL_MILLIS)
        }
        return null
    }

    override fun onDestroy() {
        ceremonyDigits?.fill(0)
        ceremonyDigits = null
        createdOptions?.close()
        super.onDestroy()
    }

    override fun onPause() {
        super.onPause()
        if (::pinField.isInitialized) {
            pinField.text.clear()
        }
        val application = application as RefineIdApplication
        application.nfcReaderController.detach(this)
    }

    private fun resolveOrigin(
        createRequest: ProviderCreateCredentialRequest?,
        getRequest: ProviderGetCredentialRequest?,
    ): PasskeyOrigin? {
        val caller = createRequest?.callingAppInfo ?: getRequest?.callingAppInfo ?: return null
        val declared = PasskeyPrivilegedCallers.origin(this, caller)
        AppTrace.passkeyCallerTrusted(declared != null)
        if (declared == null) return null
        declaredOriginText = declared
        callerPackage = caller.packageName
        return PasskeyOrigin.of(declared)
    }

    private fun publicKeyOption(request: ProviderGetCredentialRequest): GetPublicKeyCredentialOption? =
        request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull()

    private fun parseOptions(json: String): Boolean {
        val declaredOrigin = origin ?: return false
        val hash = clientDataHash ?: return false
        clientDataJson =
            PasskeyClientData
                .of(
                    json,
                    declaredOriginText,
                    callerPackage,
                    hash,
                    if (isCreate) PasskeyClientData.Kind.CREATE else PasskeyClientData.Kind.GET,
                )?.use(PasskeyClientData::serialized)
        if (clientDataJson == null) {
            return false
        }
        return if (isCreate) {
            createdOptions = PasskeyRequestOptions.creation(json, declaredOrigin)
            createdOptions != null
        } else {
            assertedOptions = PasskeyRequestOptions.assertion(json, declaredOrigin)
            assertedOptions != null
        }
    }

    private fun buildScreen() {
        val padding = (PADDING_DP * resources.displayMetrics.density).toInt()
        val layout =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(padding, padding, padding, padding)
                gravity = Gravity.CENTER_HORIZONTAL
                // The one line naming the site stays clear of the status bar and cutout.
                fitsSystemWindows = true
            }
        layout.addView(
            TextView(this).apply {
                text = origin?.host ?: getString(R.string.card)
                gravity = Gravity.CENTER
            },
        )
        layout.addView(
            TextView(this).apply {
                text = getString(R.string.pin1)
            },
        )
        pinField =
            EditText(this).apply {
                inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
                // PIN 1 is typed here and never offered to an autofill or capture service.
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
                layoutParams =
                    LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            }
        layout.addView(pinField)
        unlock =
            Button(this).apply {
                setText(R.string.unlock)
                setOnClickListener { submit() }
            }
        layout.addView(unlock)
        message =
            TextView(this).apply {
                setTextColor(Color.RED)
                visibility = TextView.GONE
            }
        layout.addView(message)
        setContentView(layout)
    }

    private fun submit() {
        val typed = pinField.text
        if (!Pin1Submission.isComplete(typed)) {
            return
        }
        val submission = Pin1Submission.from(typed)
        holderTypedPin.set(true)
        if (!ceremonyStarted.compareAndSet(false, true)) {
            submission.close()
            return
        }
        pinField.text.clear()
        unlock.isEnabled = false
        message.visibility = TextView.GONE
        val service = cardService()
        Thread { performGuarded(service, submission) }.start()
    }

    /** A card in the USB reader is read as it stands; otherwise the contactless reader serves. */
    private fun cardService(): AuthenticationCardService {
        val application = application as RefineIdApplication
        return when {
            application.readerController.snapshot.cardPresence == CardPresence.PRESENT -> application.readerController
            application.nfcReaderController.hasNfc -> application.nfcReaderController.authenticationCardService
            else -> application.readerController
        }
    }

    /** Runs the ceremony that already holds the guard. */
    private fun performGuarded(
        service: AuthenticationCardService,
        submission: Pin1Submission,
    ) {
        try {
            val created = createdOptions
            val asserted = assertedOptions
            if (created != null) {
                performCreation(service, submission, created)
            } else if (asserted != null) {
                performAssertion(service, submission, asserted)
            } else {
                submission.close()
                onMain { finish() }
            }
        } catch (_: Exception) {
            // A card that fails mid-ceremony leaves no PIN behind and no unanswered screen.
            ceremonyDigits?.fill(0)
            ceremonyDigits = null
            submission.close()
            AppTrace.passkeyStep(PasskeyCeremonyStep.CARD_READ_FAILED)
            onMain {
                show(R.string.card_read_failed)
                allowRetry()
            }
        }
    }

    /** A refusal the holder can answer: the PIN field comes back for another attempt. */
    private fun allowRetry() {
        ceremonyStarted.set(false)
        pinField.visibility = View.VISIBLE
        unlock.isEnabled = true
        unlock.visibility = View.VISIBLE
    }

    private fun performCreation(
        service: AuthenticationCardService,
        submission: Pin1Submission,
        options: PasskeyCreationOptions,
    ) {
        val retention = custody.retention(service)
        val digits = submission.copyBytes()
        ceremonyDigits = digits
        val verification =
            try {
                service.verifyAuthenticationPin(submission)
            } catch (failure: RuntimeException) {
                digits.fill(0)
                throw failure
            }
        if (verification.result != Pin1VerificationResult.VERIFIED) {
            settleRejected(verification.result, digits)
            AppTrace.passkeyStep(stepOf(verification.result))
            onMain {
                show(errorOf(verification.result))
                if (verification.result != Pin1VerificationResult.PIN_LOCKED) {
                    allowRetry()
                }
            }
            return
        }
        custody.keep(retention, digits)
        ceremonyDigits = null
        val clientData = clientDataJson
        if (clientData == null) {
            submission.close()
            onMain {
                show(R.string.card_read_failed)
                allowRetry()
            }
            return
        }
        service.requestAuthenticationCertificate { certificate ->
            try {
                completeCreation(certificate, options, clientData)
            } catch (_: Exception) {
                // A certificate or response this ceremony cannot use is reported and
                // answered with another attempt instead of ending the process.
                AppTrace.passkeyStep(PasskeyCeremonyStep.RESPONSE_REFUSED)
                onMain {
                    show(R.string.card_read_failed)
                    allowRetry()
                }
            }
        }
    }

    /** The response for the certificate the card just read, inside the creation callback. */
    private fun completeCreation(
        certificate: NativeAuthenticationCertificate?,
        options: PasskeyCreationOptions,
        clientData: String,
    ) {
        val outcome =
            certificate?.let { held ->
                try {
                    PasskeyCeremonyResponses.registration(held, options, clientData)
                } finally {
                    held.close()
                }
            }
        val registration =
            when (outcome) {
                is PasskeyRegistrationOutcome.Registered -> {
                    outcome.registration
                }

                PasskeyRegistrationOutcome.AlgorithmNotOffered -> {
                    AppTrace.passkeyStep(PasskeyCeremonyStep.ALGORITHM_UNSUPPORTED)
                    onMain { show(R.string.passkey_algorithm_unsupported) }
                    return
                }

                PasskeyRegistrationOutcome.CredentialExcluded -> {
                    AppTrace.passkeyStep(PasskeyCeremonyStep.CREDENTIAL_REFUSED)
                    onMain { finish() }
                    return
                }

                PasskeyRegistrationOutcome.CardUnreadable, null -> {
                    AppTrace.passkeyStep(PasskeyCeremonyStep.RESPONSE_REFUSED)
                    onMain {
                        show(R.string.card_read_failed)
                        allowRetry()
                    }
                    return
                }
            }
        AppTrace.passkeyStep(PasskeyCeremonyStep.RESPONSE_BUILT)
        val userId = options.copyUserId()
        try {
            handleStore.write(registration.credentialId, userId)
        } finally {
            userId.fill(0)
        }
        PendingIntentHandler.setCreateCredentialResponse(
            intent,
            CreatePublicKeyCredentialResponse(registration.json),
        )
        // The platform reads the answer only from a RESULT_OK result; a bare
        // finish leaves its selector waiting on a request nobody answered.
        onMain {
            setResult(RESULT_OK, intent)
            finish()
        }
    }

    private fun performAssertion(
        service: AuthenticationCardService,
        submission: Pin1Submission,
        options: PasskeyAssertionOptions,
    ) {
        val hash = clientDataHash
        if (hash == null) {
            submission.close()
            onMain {
                show(R.string.card_read_failed)
                allowRetry()
            }
            return
        }
        val retention = custody.retention(service)
        val digits = submission.copyBytes()
        ceremonyDigits = digits
        // The card answers for its certificate only inside an unlocked session, so
        // an assertion verifies PIN 1 before it reads the card, as registration does.
        val verification =
            try {
                Pin1Submission
                    .fromOwnedBytes(digits.copyOf())
                    .use { copy -> service.verifyAuthenticationPin(copy) }
            } catch (failure: RuntimeException) {
                digits.fill(0)
                throw failure
            }
        if (verification.result != Pin1VerificationResult.VERIFIED) {
            submission.close()
            settleRejected(verification.result, digits)
            AppTrace.passkeyStep(stepOf(verification.result))
            onMain {
                show(errorOf(verification.result))
                if (verification.result != Pin1VerificationResult.PIN_LOCKED) {
                    allowRetry()
                }
            }
            return
        }
        service.requestAuthenticationCertificate { certificate ->
            if (certificate == null) {
                digits.fill(0)
                submission.close()
                AppTrace.passkeyStep(PasskeyCeremonyStep.CERTIFICATE_UNAVAILABLE)
                onMain {
                    show(R.string.card_read_failed)
                    allowRetry()
                }
                return@requestAuthenticationCertificate
            }
            // The card's services refuse to sign on the thread this callback runs
            // on, so the assertion is built and signed on its own thread.
            Thread {
                val outcome =
                    try {
                        assertionJson(service, certificate, options, hash, submission)
                    } catch (_: RuntimeException) {
                        digits.fill(0)
                        submission.close()
                        AppTrace.passkeyStep(PasskeyCeremonyStep.CARD_READ_FAILED)
                        onMain {
                            show(R.string.card_read_failed)
                            allowRetry()
                        }
                        return@Thread
                    }
                val (json, refusal) = outcome
                if (json == null) {
                    // The card consumed the PIN only when it signed; a refusal before
                    // that leaves the submission holding it.
                    digits.fill(0)
                    ceremonyDigits = null
                    submission.close()
                    refusal?.let(AppTrace::passkeyStep)
                    onMain {
                        show(R.string.card_read_failed)
                        allowRetry()
                    }
                    return@Thread
                }
                custody.keep(retention, digits)
                ceremonyDigits = null
                AppTrace.passkeyStep(PasskeyCeremonyStep.RESPONSE_BUILT)
                onMain {
                    PendingIntentHandler.setGetCredentialResponse(
                        intent,
                        GetCredentialResponse(PublicKeyCredential(json)),
                    )
                    setResult(RESULT_OK, intent)
                    finish()
                }
            }.start()
        }
    }

    /** The assertion for [options], or the step that refused it; the card signs here. */
    private fun assertionJson(
        service: AuthenticationCardService,
        certificate: NativeAuthenticationCertificate,
        options: PasskeyAssertionOptions,
        hash: ClientDataHash,
        submission: Pin1Submission,
    ): Pair<String?, PasskeyCeremonyStep?> {
        var signatureFailed = false
        val json =
            try {
                clientDataJson?.let { serializedClientData ->
                    PasskeyCeremonyResponses.assertion(
                        certificate,
                        options,
                        hash,
                        serializedClientData,
                        handleStore::read,
                    ) { algorithm, digest ->
                        when (
                            val result =
                                service.signAuthenticationDigest(
                                    algorithm.signing,
                                    submission,
                                    digest,
                                )
                        ) {
                            is AuthenticationSignResult.Success -> {
                                result.signature.copyBytes()
                            }

                            is AuthenticationSignResult.Failure -> {
                                signatureFailed = true
                                AppTrace.passkeySignatureFailed(result.kind)
                                null
                            }
                        }
                    }
                }
            } finally {
                certificate.close()
            }
        val refusal =
            if (json != null) {
                null
            } else if (signatureFailed) {
                PasskeyCeremonyStep.SIGNATURE_REFUSED
            } else {
                PasskeyCeremonyStep.CREDENTIAL_REFUSED
            }
        return json to refusal
    }

    /**
     * Digits the card rejected are never offered again; digits the card never
     * answered on are forgotten rather than recorded, which would blame the holder
     * for a card that left the field.
     */
    private fun settleRejected(
        result: Pin1VerificationResult,
        digits: ByteArray,
    ) {
        if (result == Pin1VerificationResult.WRONG_PIN) {
            custody.reject(digits)
        } else {
            digits.fill(0)
        }
        ceremonyDigits = null
    }

    private fun stepOf(result: Pin1VerificationResult): PasskeyCeremonyStep =
        when (result) {
            Pin1VerificationResult.PIN_LOCKED -> PasskeyCeremonyStep.PIN_LOCKED
            Pin1VerificationResult.WRONG_PIN -> PasskeyCeremonyStep.PIN_REJECTED
            else -> PasskeyCeremonyStep.CARD_UNAVAILABLE
        }

    private fun errorOf(result: Pin1VerificationResult): Int =
        when (result) {
            Pin1VerificationResult.PIN_LOCKED -> R.string.pin1_blocked
            Pin1VerificationResult.WRONG_PIN -> R.string.pin_refused
            Pin1VerificationResult.CARD_UNAVAILABLE -> R.string.card_not_found
            else -> R.string.card_read_failed
        }

    private fun show(stringId: Int) {
        message.setText(stringId)
        message.visibility = TextView.VISIBLE
    }

    private fun onMain(block: () -> Unit) {
        runOnUiThread {
            if (!isFinishing) {
                block()
            }
        }
    }

    private companion object {
        const val PADDING_DP = 48

        /** How long the ceremony waits for the holder's card before showing the PIN field. */
        const val CARD_WAIT_ATTEMPTS = 25
        const val CARD_WAIT_INTERVAL_MILLIS = 500L
    }
}
