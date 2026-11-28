package fi.refineid.android.usb.ccid

import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import fi.refineid.android.core.ActivationReport
import fi.refineid.android.core.AtrValidation
import fi.refineid.android.core.AuthenticationSignFailure
import fi.refineid.android.core.AuthenticationSignResult
import fi.refineid.android.core.AuthenticationSigningAlgorithm
import fi.refineid.android.core.AuthenticationSigningInputMode
import fi.refineid.android.core.CardManagementFailure
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CardManagementSessionOps
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.ManageOutcome
import fi.refineid.android.core.NativeAuthenticationCertificate
import fi.refineid.android.core.NativeAuthenticationSignResult
import fi.refineid.android.core.NativeCardExchangeLevel
import fi.refineid.android.core.NativeCardKeyProfile
import fi.refineid.android.core.NativeCardManagement
import fi.refineid.android.core.NativeCardOperationResult
import fi.refineid.android.core.NativeCardSessionMaterial
import fi.refineid.android.core.NativeCertificateReadFailure
import fi.refineid.android.core.NativeCertificateReadResult
import fi.refineid.android.core.NativeContactlessOpenResult
import fi.refineid.android.core.NativeContactlessSession
import fi.refineid.android.core.NativeCore
import fi.refineid.android.core.NativePin1PreflightFailure
import fi.refineid.android.core.NativePin1PreflightResult
import fi.refineid.android.core.NativePin2PreflightResult
import fi.refineid.android.core.NativeQualifiedCertificate
import fi.refineid.android.core.NativeQualifiedCore
import fi.refineid.android.core.NativeQualifiedSignFailure
import fi.refineid.android.core.NativeQualifiedSignResult
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.Pin2Submission
import fi.refineid.android.core.QualifiedCardSessionOps
import fi.refineid.android.core.QualifiedSignFailure
import fi.refineid.android.core.QualifiedSignResult
import fi.refineid.android.core.QualifiedSigningAlgorithm
import fi.refineid.android.core.QualifiedSigningInputMode
import fi.refineid.android.core.attemptsLeft
import fi.refineid.android.core.verifiedAuthenticationResult
import fi.refineid.android.core.verifiedQualifiedResult
import fi.refineid.android.diagnostics.AppTrace
import kotlin.concurrent.thread

internal sealed interface CcidSessionOpenResult {
    class Ready(
        val session: CcidUsbSession,
        val pin2RequiresChangeBeforeSigning: Boolean = false,
    ) : CcidSessionOpenResult {
        override fun toString(): String = "Ready"
    }

    /**
     * A contactless card was activated but rejects plain access; it holds the
     * open session so PACE can run once the access number arrives.
     */
    class AccessNumberRequired(
        val session: CcidUsbSession,
    ) : CcidSessionOpenResult {
        override fun toString(): String = "AccessNumberRequired"
    }

    class ActivationRequired(
        val session: CcidUsbSession,
    ) : CcidSessionOpenResult {
        override fun toString(): String = "ActivationRequired"
    }

    data object NoCard : CcidSessionOpenResult

    data object CardError : CcidSessionOpenResult

    data object TransportError : CcidSessionOpenResult
}

/** One claimed CCID interface, confined to the worker thread that opened it. */
@Suppress("TooManyFunctions")
internal class CcidUsbSession(
    private val connection: UsbDeviceConnection,
    private val usbInterface: UsbInterface,
    descriptor: CcidFunctionalDescriptor,
    private val exchange: CcidCommandExchange,
    private val sequenceCounter: CcidSequenceCounter,
    private val interruptIn: UsbEndpoint? = null,
) : CardManagementSessionOps,
    QualifiedCardSessionOps,
    AutoCloseable {
    private val ownerThread = Thread.currentThread()
    private val exchangeLevel =
        when (descriptor.exchangeLevel) {
            CcidExchangeLevel.TPDU -> NativeCardExchangeLevel.T0_TPDU

            CcidExchangeLevel.SHORT_APDU,
            CcidExchangeLevel.SHORT_AND_EXTENDED_APDU,
            -> NativeCardExchangeLevel.APDU
        }
    private val nativeExchange =
        CcidNativeBlockExchange(
            CcidBlockTransport(
                exchange = exchange,
                maximumBlockLength = descriptor.maximumTransferBlockLength,
                sequenceCounter = sequenceCounter,
            ),
        )

    @Volatile
    private var isClosed = false

    @Volatile
    private var cardRemoved = false

    @Volatile
    private var cardRemovalListener: (() -> Unit)? = null

    @Volatile
    private var interruptThread: Thread? = null

    val hasInterruptEndpoint: Boolean
        get() = interruptIn != null

    // Retains the contactless CAN copy and live PACE session flag once
    // openContactless succeeds. A failed authentication signature releases the
    // held channel so the next operation opens a fresh PACE handshake instead
    // of reusing an uncertain channel or falling back to plain contact APDUs.
    private val contactlessChannel =
        UsbContactlessChannel(
            object : UsbContactlessOps {
                override fun connect(canCopy: ByteArray): NativeContactlessOpenResult =
                    NativeContactlessSession.connect(canCopy, nativeExchange)

                override fun authenticateAndSignOnSession(
                    algorithm: AuthenticationSigningAlgorithm,
                    inputMode: AuthenticationSigningInputMode,
                    pin1: Pin1Submission,
                    input: ByteArray,
                ): NativeAuthenticationSignResult =
                    NativeContactlessSession.authenticateAndSignOnSession(
                        algorithm = algorithm,
                        inputMode = inputMode,
                        pin1 = pin1,
                        input = input,
                        exchange = nativeExchange,
                    )

                override fun closeHeldSession() = NativeContactlessSession.close()
            },
        )
    private val sessionMaterial = NativeCardSessionMaterial()

    fun startRemovalListener(onCardRemoved: () -> Unit) {
        checkOwnerThread()
        if (isClosed || cardRemoved || interruptIn == null) {
            return
        }
        cardRemovalListener = onCardRemoved
        if (interruptThread != null) {
            return
        }
        val thread =
            thread(
                name = "refineid-ccid-interrupt",
                isDaemon = true,
            ) {
                val maxPacketSize = interruptIn.maxPacketSize.coerceAtLeast(8)
                val buffer = ByteArray(maxPacketSize)
                while (!isClosed && !cardRemoved && !Thread.currentThread().isInterrupted) {
                    val bytesRead =
                        try {
                            connection.bulkTransfer(
                                interruptIn,
                                buffer,
                                0,
                                buffer.size,
                                INTERRUPT_POLL_TIMEOUT_MILLISECONDS,
                            )
                        } catch (_: Exception) {
                            -1
                        }
                    if (!isClosed && !cardRemoved) {
                        handleInterruptBuffer(buffer, bytesRead)
                    }
                }
            }
        interruptThread = thread
    }

    private fun handleInterruptBuffer(
        buffer: ByteArray,
        bytesRead: Int,
    ) {
        if (bytesRead < 2) {
            return
        }
        val messageType = buffer[0].toInt() and 0xFF
        val isRemoval =
            when (messageType) {
                CcidWire.RDR_TO_PC_NOTIFY_SLOT_CHANGE -> {
                    val slotIccState = buffer[1].toInt() and 0xFF
                    (slotIccState and 0x01) == 0
                }

                CcidWire.RDR_TO_PC_HARDWARE_ERROR -> {
                    true
                }

                else -> {
                    false
                }
            }
        if (isRemoval) {
            cardRemoved = true
            AppTrace.ccidCardRemovalDetected()
            cardRemovalListener?.invoke()
        }
    }

    /**
     * The plain PKCS#15 select of a contact card. Under a held PACE session
     * nothing is sent: every operation on that session re-selects inside the
     * secure channel itself.
     */
    fun selectPkcs15Application(): NativeCardOperationResult {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        if (contactlessChannel.isContactless) {
            return NativeCardOperationResult.BRIDGE_ERROR
        }
        return NativeCore.selectPkcs15Application(
            exchangeLevel = exchangeLevel,
            exchange = nativeExchange,
        )
    }

    /**
     * PACE with the access number over the CCID channel, then the PKCS#15
     * select, certificate read, and PIN1 preflight inside secure messaging -
     * the contactless open a card on the reader's PICC antenna requires, run
     * over USB exactly as the NFC path runs it over ISO-DEP.
     *
     * The reader holds the RF field for the session's whole lifetime, so on
     * success the live secure-messaging session is retained natively: signing
     * reuses this channel and never runs PACE a second time unless a failure
     * tears it down and requires a fresh handshake.
     */
    fun openContactless(canBytes: ByteArray): NativeContactlessOpenResult {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        val result = contactlessChannel.open(canBytes)
        if (result is NativeContactlessOpenResult.Success) {
            sessionMaterial.cacheAuthenticationCertificate(result.certificate)
            sessionMaterial.cachePin1Preflight(result.preflight)
        }
        return result
    }

    /**
     * The plain authentication-certificate read of a contact card. Under a
     * held PACE session nothing is sent: the open already read and cached
     * the certificate inside the secure channel.
     */
    fun cacheAuthenticationCertificate(): NativeCertificateReadResult<NativeAuthenticationCertificate> {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        if (contactlessChannel.isContactless) {
            return NativeCertificateReadResult.Failure(NativeCertificateReadFailure.BRIDGE_ERROR)
        }
        val result =
            NativeCore.readAuthenticationCertificate(
                exchangeLevel = exchangeLevel,
                exchange = nativeExchange,
            )
        if (result is NativeCertificateReadResult.Success) {
            sessionMaterial.cacheAuthenticationCertificate(result.certificate)
        }
        return result
    }

    /**
     * Reads EF.4332. A contact card then has its PKCS#15 authentication
     * context restored; under a contactless session the read runs inside the
     * secure channel (reopening PACE if a prior failure tore it down), and the
     * next operation there re-selects itself.
     */
    override fun readQualifiedCertificate(): NativeCertificateReadResult<NativeQualifiedCertificate> {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        if (contactlessChannel.isContactless) {
            contactlessChannel.ensureHeldSession(sessionMaterial::cachePin1Preflight)?.let { failure ->
                return NativeCertificateReadResult.Failure(failure)
            }
            return NativeContactlessSession.readQualifiedCertificateOnSession(nativeExchange)
        }
        val result =
            NativeQualifiedCore.readQualifiedCertificate(
                exchangeLevel = exchangeLevel,
                exchange = nativeExchange,
            )
        if (!result.allowsContextRestore()) {
            return result
        }
        return when (selectPkcs15Application()) {
            NativeCardOperationResult.SUCCEEDED -> {
                result
            }

            NativeCardOperationResult.CARD_UNAVAILABLE -> {
                result.closeCertificate()
                NativeCertificateReadResult.Failure(
                    NativeCertificateReadFailure.CARD_UNAVAILABLE,
                )
            }

            NativeCardOperationResult.REJECTED -> {
                result.closeCertificate()
                NativeCertificateReadResult.Failure(NativeCertificateReadFailure.REJECTED)
            }

            NativeCardOperationResult.TRANSPORT_ERROR -> {
                result.closeCertificate()
                NativeCertificateReadResult.Failure(
                    NativeCertificateReadFailure.TRANSPORT_ERROR,
                )
            }

            NativeCardOperationResult.BRIDGE_ERROR -> {
                result.closeCertificate()
                NativeCertificateReadResult.Failure(NativeCertificateReadFailure.BRIDGE_ERROR)
            }
        }
    }

    /** PIN 1 attempts the card allows now; null when the card did not say or the count is not known. */
    fun pin1AttemptsLeft(): Int? =
        (cachePin1Preflight() as? NativePin1PreflightResult.Success)?.preflight?.state?.attemptsLeft()

    /**
     * The PIN 1 preflight. A contact card is asked afresh without a VERIFY.
     * A card opened under PACE is not: the card refuses a plain command on
     * its secure-messaging channel and ends the channel, so the preflight
     * is the one the open read, it reads verified once the card accepted
     * PIN 1 on the channel since, and it says nothing once another PIN
     * command has left on the channel since, as the NFC session does.
     */
    fun cachePin1Preflight(): NativePin1PreflightResult {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        if (contactlessChannel.isContactless) {
            val opened = sessionMaterial.cachedPin1Preflight()
            AppTrace.usbPin1PreflightFromHeldSession(known = opened?.state?.attemptsLeft() != null)
            return if (opened == null) {
                NativePin1PreflightResult.Failure(NativePin1PreflightFailure.CARD_UNAVAILABLE)
            } else {
                NativePin1PreflightResult.Success(opened)
            }
        }
        val result =
            NativeCore.probePin1Status(
                exchangeLevel = exchangeLevel,
                exchange = nativeExchange,
            )
        if (result is NativePin1PreflightResult.Success) {
            sessionMaterial.cachePin1Preflight(result.preflight)
        }
        return result
    }

    override fun probePin2Status(): NativePin2PreflightResult {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        if (contactlessChannel.isContactless) {
            contactlessChannel.ensureHeldSession(sessionMaterial::cachePin1Preflight)?.let { failure ->
                return NativePin2PreflightResult.Failure(failure.toPin2PreflightFailure())
            }
            return NativeContactlessSession.probePin2OnSession(nativeExchange)
        }
        return NativeQualifiedCore.probePin2Status(
            exchangeLevel = exchangeLevel,
            exchange = nativeExchange,
        )
    }

    fun isCardPresent(): Boolean {
        checkOwnerThread()
        if (isClosed || cardRemoved) {
            return false
        }
        val command =
            CcidCommand.getSlotStatus(
                slot = FIRST_SLOT,
                sequence = sequenceCounter.take(),
            )
        return try {
            when (val result = exchange.exchange(command)) {
                is CcidExchangeResult.Failure -> {
                    AppTrace.ccidSlotExchangeFailed(result.kind)
                    false
                }

                is CcidExchangeResult.Response -> {
                    when (val response = result.value) {
                        is CcidSlotStatus -> {
                            if (response.cardStatus == CcidCardStatus.NOT_PRESENT) {
                                AppTrace.ccidCardState(response.cardStatus)
                            }
                            response.cardStatus != CcidCardStatus.NOT_PRESENT
                        }

                        is CcidCommandFailure -> {
                            AppTrace.ccidCommandFailed(response.errorCode, response.cardStatus)
                            response.cardStatus != CcidCardStatus.NOT_PRESENT
                        }

                        is CcidTimeExtension -> {
                            false
                        }

                        is CcidDataBlock -> {
                            response.close()
                            false
                        }

                        is CcidParameters -> {
                            response.close()
                            false
                        }
                    }
                }
            }
        } finally {
            command.close()
        }
    }

    fun copyAuthenticationCertificate(): NativeAuthenticationCertificate {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        return sessionMaterial.copyAuthenticationCertificate()
    }

    fun verifyAuthenticationPin(pin1: Pin1Submission): fi.refineid.android.core.Pin1Verification {
        checkOwnerThread()
        if (isClosed) {
            pin1.close()
            return fi.refineid.android.core.Pin1Verification(
                fi.refineid.android.core.Pin1VerificationResult.CARD_UNAVAILABLE,
            )
        }
        if (contactlessChannel.isContactless) {
            contactlessChannel.ensureHeldSession(sessionMaterial::cachePin1Preflight)?.let { failure ->
                pin1.close()
                return fi.refineid.android.core
                    .Pin1Verification(failure.toPin1VerificationResult())
            }
            sessionMaterial.pin1CountUnknown()
        }
        val verification =
            fi.refineid.android.core.NativePin1Verification.verify(
                pin1 = pin1,
                exchange = nativeExchange,
                exchangeLevel = exchangeLevel,
                heldSession = contactlessChannel.isContactless,
            )
        if (contactlessChannel.isContactless &&
            verification.result == fi.refineid.android.core.Pin1VerificationResult.VERIFIED
        ) {
            sessionMaterial.pin1Accepted()
        }
        return verification
    }

    fun authenticateAndSign(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        message: ByteArray,
    ): AuthenticationSignResult =
        authenticateAndSignInput(
            algorithm = algorithm,
            inputMode = AuthenticationSigningInputMode.MESSAGE,
            pin1 = pin1,
            input = message,
        )

    fun authenticateAndSignPrehashed(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        digest: ByteArray,
    ): AuthenticationSignResult =
        authenticateAndSignInput(
            algorithm = algorithm,
            inputMode = AuthenticationSigningInputMode.PREHASHED,
            pin1 = pin1,
            input = digest,
        )

    private fun authenticateAndSignInput(
        algorithm: AuthenticationSigningAlgorithm,
        inputMode: AuthenticationSigningInputMode,
        pin1: Pin1Submission,
        input: ByteArray,
    ): AuthenticationSignResult {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        val certificate = sessionMaterial.requireAuthenticationCertificate()
        if (certificate.keyProfile != algorithm.keyProfile) {
            pin1.close()
            return AuthenticationSignResult.Failure(
                AuthenticationSignFailure.KEY_PROFILE_MISMATCH,
            )
        }

        val nativeResult =
            if (contactlessChannel.isContactless) {
                // The PICC card requires secure messaging; reuse the held PACE
                // channel when live or reopen one after a prior failure.
                contactlessChannel.authenticateAndSign(
                    algorithm = algorithm,
                    inputMode = inputMode,
                    pin1 = pin1,
                    input = input,
                    onBeforePinCommand = sessionMaterial::pin1CountUnknown,
                    onPin1Accepted = sessionMaterial::pin1Accepted,
                    onPreflightRefreshed = sessionMaterial::cachePin1Preflight,
                )
            } else {
                when (inputMode) {
                    AuthenticationSigningInputMode.MESSAGE -> {
                        NativeCore.authenticateAndSign(
                            exchangeLevel = exchangeLevel,
                            algorithm = algorithm,
                            pin1 = pin1,
                            message = input,
                            exchange = nativeExchange,
                        )
                    }

                    AuthenticationSigningInputMode.PREHASHED -> {
                        NativeCore.authenticateAndSignPrehashed(
                            exchangeLevel = exchangeLevel,
                            algorithm = algorithm,
                            pin1 = pin1,
                            digest = input,
                            exchange = nativeExchange,
                        )
                    }
                }
            }
        return verifiedAuthenticationResult(
            certificate = certificate,
            inputMode = inputMode,
            input = input,
            nativeResult = nativeResult,
            paceRejectedFailure = AuthenticationSignFailure.TRANSPORT_ERROR,
        )
    }

    override fun qualifiedSignInput(
        algorithm: QualifiedSigningAlgorithm,
        inputMode: QualifiedSigningInputMode,
        pin2: Pin2Submission,
        input: ByteArray,
        expectedCertificate: NativeQualifiedCertificate,
    ): QualifiedSignResult {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        if (expectedCertificate.keyProfile != algorithm.keyProfile) {
            pin2.close()
            return QualifiedSignResult.Failure(QualifiedSignFailure.KEY_PROFILE_MISMATCH)
        }

        val nativeResult =
            if (contactlessChannel.isContactless) {
                // The PICC card requires secure messaging; the qualified
                // signature runs inside the channel proven at connect (or a
                // fresh one if a prior authentication failure tore it down).
                contactlessChannel.ensureHeldSession(sessionMaterial::cachePin1Preflight)?.let { failure ->
                    pin2.close()
                    return verifiedQualifiedResult(
                        expectedCertificate = expectedCertificate,
                        inputMode = inputMode,
                        input = input,
                        nativeResult = NativeQualifiedSignResult.Failure(failure.toQualifiedSignFailure()),
                    )
                }
                sessionMaterial.pin1CountUnknown()
                val result =
                    NativeContactlessSession.qualifiedSignInputOnSession(
                        algorithm = algorithm,
                        inputMode = inputMode,
                        pin2 = pin2,
                        input = input,
                        expectedCertificate = expectedCertificate,
                        exchange = nativeExchange,
                    )
                if (result is NativeQualifiedSignResult.Failure) {
                    contactlessChannel.releaseHeld()
                }
                result
            } else {
                NativeQualifiedCore.qualifiedSignInput(
                    exchangeLevel = exchangeLevel,
                    algorithm = algorithm,
                    inputMode = inputMode,
                    pin2 = pin2,
                    input = input,
                    expectedCertificate = expectedCertificate,
                    exchange = nativeExchange,
                )
            }
        val verifiedResult =
            verifiedQualifiedResult(
                expectedCertificate = expectedCertificate,
                inputMode = inputMode,
                input = input,
                nativeResult = nativeResult,
            )
        if (contactlessChannel.isContactless || !nativeResult.allowsQualifiedContextRestore()) {
            return verifiedResult
        }
        return when (selectPkcs15Application()) {
            NativeCardOperationResult.SUCCEEDED -> {
                verifiedResult
            }

            NativeCardOperationResult.CARD_UNAVAILABLE -> {
                verifiedResult.closeSignature()
                QualifiedSignResult.Failure(QualifiedSignFailure.CARD_UNAVAILABLE)
            }

            NativeCardOperationResult.TRANSPORT_ERROR -> {
                verifiedResult.closeSignature()
                QualifiedSignResult.Failure(QualifiedSignFailure.TRANSPORT_ERROR)
            }

            NativeCardOperationResult.REJECTED,
            NativeCardOperationResult.BRIDGE_ERROR,
            -> {
                verifiedResult.closeSignature()
                QualifiedSignResult.Failure(QualifiedSignFailure.BRIDGE_ERROR)
            }
        }
    }

    fun authenticateAndSignWithDiagnosticAlgorithm(
        pin1: Pin1Submission,
        message: ByteArray,
    ): AuthenticationSignResult {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        val algorithm =
            when (sessionMaterial.requireAuthenticationCertificate().keyProfile) {
                NativeCardKeyProfile.RSA_3072 -> {
                    AuthenticationSigningAlgorithm.RSA_PKCS1_SHA256
                }

                NativeCardKeyProfile.ECDSA_P384 -> {
                    AuthenticationSigningAlgorithm.ECDSA_P384_SHA256
                }

                NativeCardKeyProfile.RSA_2048,
                NativeCardKeyProfile.ECDSA_P256,
                -> {
                    null
                }
            }
        if (algorithm == null) {
            pin1.close()
            return AuthenticationSignResult.Failure(
                AuthenticationSignFailure.KEY_PROFILE_MISMATCH,
            )
        }
        return authenticateAndSign(
            algorithm = algorithm,
            pin1 = pin1,
            message = message,
        )
    }

    override fun close() {
        checkOwnerThread()
        if (isClosed) {
            return
        }
        isClosed = true
        cardRemovalListener = null
        interruptThread?.interrupt()
        interruptThread = null
        try {
            contactlessChannel.close()
        } finally {
            sessionMaterial.close()
        }

        val interfaceReleased =
            try {
                connection.releaseInterface(usbInterface)
            } catch (_: SecurityException) {
                false
            }
        try {
            connection.close()
        } finally {
            AppTrace.ccidSessionClosed(interfaceReleased)
        }
    }

    // Card management. A card opened under PACE refuses a plain command and
    // ends its secure-messaging channel, so while that session is contactless
    // every management operation runs inside it, as signing does; a contact
    // card takes the plain exchange. A PIN-bearing command on the held channel
    // leaves the open's PIN 1 count unknown.

    /** The credential health, with the card's PIN and PUK lengths when [readPinLengths] asks for them. */
    override fun probeCredentialHealth(readPinLengths: Boolean): CardManagementResult<CredentialHealth> {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        return if (contactlessChannel.isContactless) {
            contactlessChannel.ensureHeldSession(sessionMaterial::cachePin1Preflight)?.let { failure ->
                return CardManagementResult.Failure(failure.toCardManagementFailure())
            }
            NativeCardManagement.contactlessProbeCredentialHealthOnSession(readPinLengths, nativeExchange)
        } else {
            NativeCardManagement.probeCredentialHealth(exchangeLevel, readPinLengths, nativeExchange)
        }
    }

    override fun changePin1(
        currentPin: ByteArray,
        newPin: ByteArray,
    ): CardManagementResult<ManageOutcome> {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        return if (contactlessChannel.isContactless) {
            contactlessChannel.ensureHeldSession(sessionMaterial::cachePin1Preflight)?.let { failure ->
                currentPin.fill(0)
                newPin.fill(0)
                return CardManagementResult.Failure(failure.toCardManagementFailure())
            }
            sessionMaterial.pin1CountUnknown()
            NativeCardManagement.contactlessChangePin1OnSession(currentPin, newPin, nativeExchange)
        } else {
            NativeCardManagement.changePin1(exchangeLevel, currentPin, newPin, nativeExchange)
        }
    }

    override fun changePin2(
        currentPin: ByteArray,
        newPin: ByteArray,
    ): CardManagementResult<ManageOutcome> {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        return if (contactlessChannel.isContactless) {
            contactlessChannel.ensureHeldSession(sessionMaterial::cachePin1Preflight)?.let { failure ->
                currentPin.fill(0)
                newPin.fill(0)
                return CardManagementResult.Failure(failure.toCardManagementFailure())
            }
            sessionMaterial.pin1CountUnknown()
            NativeCardManagement.contactlessChangePin2OnSession(currentPin, newPin, nativeExchange)
        } else {
            NativeCardManagement.changePin2(exchangeLevel, currentPin, newPin, nativeExchange)
        }
    }

    override fun unblockPin1(
        puk: ByteArray,
        newPin: ByteArray,
    ): CardManagementResult<ManageOutcome> {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        return if (contactlessChannel.isContactless) {
            contactlessChannel.ensureHeldSession(sessionMaterial::cachePin1Preflight)?.let { failure ->
                puk.fill(0)
                newPin.fill(0)
                return CardManagementResult.Failure(failure.toCardManagementFailure())
            }
            sessionMaterial.pin1CountUnknown()
            NativeCardManagement.contactlessUnblockPin1OnSession(puk, newPin, nativeExchange)
        } else {
            NativeCardManagement.unblockPin1(exchangeLevel, puk, newPin, nativeExchange)
        }
    }

    override fun unblockPin2(
        puk: ByteArray,
        newPin: ByteArray,
    ): CardManagementResult<ManageOutcome> {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        return if (contactlessChannel.isContactless) {
            contactlessChannel.ensureHeldSession(sessionMaterial::cachePin1Preflight)?.let { failure ->
                puk.fill(0)
                newPin.fill(0)
                return CardManagementResult.Failure(failure.toCardManagementFailure())
            }
            sessionMaterial.pin1CountUnknown()
            NativeCardManagement.contactlessUnblockPin2OnSession(puk, newPin, nativeExchange)
        } else {
            NativeCardManagement.unblockPin2(exchangeLevel, puk, newPin, nativeExchange)
        }
    }

    override fun activateCard(
        scheme: CardManagementScheme,
        code: ByteArray,
        newPin1: ByteArray?,
        newPin2: ByteArray?,
    ): CardManagementResult<ActivationReport> {
        checkOwnerThread()
        check(!isClosed) {
            "CCID session is closed"
        }
        return if (contactlessChannel.isContactless) {
            contactlessChannel.ensureHeldSession(sessionMaterial::cachePin1Preflight)?.let { failure ->
                code.fill(0)
                newPin1?.fill(0)
                newPin2?.fill(0)
                return CardManagementResult.Failure(failure.toCardManagementFailure())
            }
            sessionMaterial.pin1CountUnknown()
            NativeCardManagement.contactlessActivateCardOnSession(scheme, code, newPin1, newPin2, nativeExchange)
        } else {
            NativeCardManagement.activateCard(exchangeLevel, scheme, code, newPin1, newPin2, nativeExchange)
        }
    }

    override fun toString(): String = "CcidUsbSession(closed=" + isClosed + ")"

    private fun checkOwnerThread() {
        check(Thread.currentThread() === ownerThread) {
            "CCID session used from a different thread"
        }
    }

    private companion object {
        const val FIRST_SLOT = 0
        const val INTERRUPT_POLL_TIMEOUT_MILLISECONDS = 500
    }
}

private fun NativeCertificateReadResult<NativeQualifiedCertificate>.allowsContextRestore(): Boolean =
    when (this) {
        is NativeCertificateReadResult.Success -> {
            true
        }

        is NativeCertificateReadResult.Failure -> {
            kind == NativeCertificateReadFailure.REJECTED ||
                kind == NativeCertificateReadFailure.INVALID_CERTIFICATE
        }
    }

private fun NativeCertificateReadResult<NativeQualifiedCertificate>.closeCertificate() {
    if (this is NativeCertificateReadResult.Success) {
        certificate.close()
    }
}

private fun NativeQualifiedSignResult.allowsQualifiedContextRestore(): Boolean =
    when (this) {
        is NativeQualifiedSignResult.Success -> {
            true
        }

        is NativeQualifiedSignResult.Failure -> {
            when (kind) {
                NativeQualifiedSignFailure.PIN_LOCKED,
                NativeQualifiedSignFailure.WRONG_PIN,
                NativeQualifiedSignFailure.VERIFICATION_REJECTED,
                NativeQualifiedSignFailure.CERTIFICATE_REJECTED,
                NativeQualifiedSignFailure.INVALID_CERTIFICATE,
                NativeQualifiedSignFailure.CERTIFICATE_MISMATCH,
                NativeQualifiedSignFailure.KEY_PROFILE_MISMATCH,
                NativeQualifiedSignFailure.SIGNING_REJECTED,
                NativeQualifiedSignFailure.PIN2_CHANGE_REQUIRED,
                -> true

                NativeQualifiedSignFailure.CARD_UNAVAILABLE,
                NativeQualifiedSignFailure.TRANSPORT_ERROR,
                NativeQualifiedSignFailure.INVALID_PIN,
                NativeQualifiedSignFailure.SAFETY_REFUSED,
                NativeQualifiedSignFailure.BRIDGE_ERROR,
                -> false
            }
        }
    }

private fun QualifiedSignResult.closeSignature() {
    if (this is QualifiedSignResult.Success) {
        signature.close()
    }
}

internal class CcidUsbSessionOpener(
    private val usbManager: UsbManager,
    private val validateAtr: (ByteArray) -> AtrValidation,
) {
    fun open(device: UsbDevice): CcidSessionOpenResult {
        val candidates = CcidUsbEndpointFinder.findAll(device)
        AppTrace.ccidUsbSurvey(
            interfaceCount = device.interfaceCount,
            ccidCount = candidates.size,
        )
        if (candidates.isEmpty()) {
            AppTrace.ccidEndpointsMissing()
            return CcidSessionOpenResult.TransportError
        }

        // Probe every CCID interface until one yields a usable session: a
        // dual reader lists the contactless PICC before the contact ICC
        // slot, and an empty SAM slot also reports no card. Errors do not
        // end the scan -- a foreign object resting on the contactless pad
        // must never mask a properly inserted card -- but the first error
        // is retained and reported when no interface opens.
        var firstFailure: CcidSessionOpenResult? = null
        for (endpoints in candidates) {
            val connection =
                usbManager.openDevice(device)
                    ?: run {
                        AppTrace.ccidOpenFailed()
                        return firstFailure ?: CcidSessionOpenResult.TransportError
                    }
            when (val attempt = connection.openClaimed(endpoints, device)) {
                is CcidSessionOpenResult.Ready,
                is CcidSessionOpenResult.AccessNumberRequired,
                is CcidSessionOpenResult.ActivationRequired,
                -> {
                    return attempt
                }

                CcidSessionOpenResult.NoCard -> {
                    // This interface has no card; probe the next one.
                }

                CcidSessionOpenResult.CardError,
                CcidSessionOpenResult.TransportError,
                -> {
                    if (firstFailure == null) {
                        firstFailure = attempt
                    }
                }
            }
        }
        return firstFailure ?: CcidSessionOpenResult.NoCard
    }

    private fun UsbDeviceConnection.openClaimed(
        endpoints: CcidUsbEndpoints,
        device: UsbDevice,
    ): CcidSessionOpenResult {
        var ownsConnection = true
        var isClaimed = false
        return try {
            val descriptor =
                CcidFunctionalDescriptor.parse(
                    rawDescriptors = rawDescriptors,
                    interfaceNumber = endpoints.usbInterface.id,
                    alternateSetting = endpoints.usbInterface.alternateSetting,
                )
            AppTrace.ccidDescriptorAccepted(
                level = descriptor.exchangeLevel,
                maximumMessageLength = descriptor.maximumMessageLength,
                features = descriptor.features,
                interfaceNumber = endpoints.usbInterface.id,
                vendorId = device.vendorId,
                productId = device.productId,
            )
            AppTrace.ccidEndpoints(
                interfaceNumber = endpoints.usbInterface.id,
                bulkInMaxPacketSize = endpoints.bulkIn.maxPacketSize,
                bulkOutMaxPacketSize = endpoints.bulkOut.maxPacketSize,
                interruptInMaxPacketSize = endpoints.interruptIn?.maxPacketSize,
            )

            isClaimed = claimInterface(endpoints.usbInterface, true)
            if (!isClaimed) {
                AppTrace.ccidClaimFailed()
                CcidSessionOpenResult.TransportError
            } else {
                val sequenceCounter = CcidSequenceCounter()
                val exchange =
                    CcidCommandExchange(
                        bulkIo = AndroidCcidBulkIo(this, endpoints),
                        maximumMessageLength = descriptor.maximumMessageLength,
                    )
                val activation =
                    CcidCardActivator(
                        validateAtr = validateAtr,
                        sequenceCounter = sequenceCounter,
                        hostPpsRequired = descriptor.hostPpsExchangeRequired,
                    ).activate(
                        exchange = exchange,
                        exchangeLevel = descriptor.exchangeLevel,
                    )
                when (activation) {
                    CcidActivationResult.READY -> {
                        val session =
                            CcidUsbSession(
                                connection = this,
                                usbInterface = endpoints.usbInterface,
                                descriptor = descriptor,
                                exchange = exchange,
                                sequenceCounter = sequenceCounter,
                                interruptIn = endpoints.interruptIn,
                            )
                        ownsConnection = false
                        isClaimed = false
                        prepareSession(session)
                    }

                    CcidActivationResult.NO_CARD -> {
                        CcidSessionOpenResult.NoCard
                    }

                    CcidActivationResult.CARD_ERROR -> {
                        CcidSessionOpenResult.CardError
                    }

                    CcidActivationResult.TRANSPORT_ERROR -> {
                        CcidSessionOpenResult.TransportError
                    }
                }
            }
        } catch (error: CcidDescriptorException) {
            AppTrace.ccidDescriptorRejected(error.kind, detail = error.detail)
            CcidSessionOpenResult.TransportError
        } catch (_: SecurityException) {
            AppTrace.ccidSecurityFailure()
            CcidSessionOpenResult.TransportError
        } finally {
            if (isClaimed) {
                try {
                    releaseInterface(endpoints.usbInterface)
                } catch (_: SecurityException) {
                    // The connection is closed below regardless.
                }
            }
            if (ownsConnection) {
                close()
            }
        }
    }

    private data class InitialHealth(
        val awaitsActivation: Boolean = false,
        val pin2RequiresChangeBeforeSigning: Boolean = false,
    )

    /**
     * Whether the card still awaits activation or requires changing an initial
     * EstEID 2025 PIN 2, from the scheme the native core decides and the card's
     * per-PIN records and counters, before any identity is cached: a card
     * awaiting activation has no identity.
     */
    private fun probeInitialHealth(session: CcidUsbSession): InitialHealth {
        val healthResult = session.probeCredentialHealth(readPinLengths = false)
        if (healthResult !is fi.refineid.android.core.CardManagementResult.Success) {
            return InitialHealth()
        }
        AppTrace.credentialHealth(healthResult.value)
        return InitialHealth(
            awaitsActivation = healthResult.value.activationNeeds.any,
            pin2RequiresChangeBeforeSigning = healthResult.value.pin2RequiresChangeBeforeSigning,
        )
    }

    /** After a certificate is read successfully, the PIN1 preflight. */
    private fun preparePastCertificate(
        session: CcidUsbSession,
        pin2RequiresChangeBeforeSigning: Boolean,
    ): CcidSessionOpenResult {
        return when (val preflight = session.cachePin1Preflight()) {
            is NativePin1PreflightResult.Success -> {
                CcidSessionOpenResult.Ready(
                    session = session,
                    pin2RequiresChangeBeforeSigning = pin2RequiresChangeBeforeSigning,
                )
            }

            is NativePin1PreflightResult.Failure -> {
                when (preflight.kind) {
                    NativePin1PreflightFailure.CARD_UNAVAILABLE -> CcidSessionOpenResult.NoCard

                    NativePin1PreflightFailure.TRANSPORT_ERROR,
                    NativePin1PreflightFailure.BRIDGE_ERROR,
                    -> CcidSessionOpenResult.TransportError
                }
            }
        }
    }

    /** The certificate read of an activated card, then the PIN1 preflight. */
    private fun prepareWithCertificate(
        session: CcidUsbSession,
        pin2RequiresChangeBeforeSigning: Boolean,
    ): CcidSessionOpenResult =
        when (val result = session.cacheAuthenticationCertificate()) {
            is NativeCertificateReadResult.Success -> {
                preparePastCertificate(session, pin2RequiresChangeBeforeSigning)
            }

            is NativeCertificateReadResult.Failure -> {
                when (result.kind) {
                    NativeCertificateReadFailure.ACTIVATION_REQUIRED -> {
                        CcidSessionOpenResult.ActivationRequired(session)
                    }

                    NativeCertificateReadFailure.CARD_UNAVAILABLE -> {
                        CcidSessionOpenResult.NoCard
                    }

                    NativeCertificateReadFailure.REJECTED,
                    NativeCertificateReadFailure.INVALID_CERTIFICATE,
                    NativeCertificateReadFailure.ORGANIZATION_CARD,
                    -> {
                        CcidSessionOpenResult.CardError
                    }

                    NativeCertificateReadFailure.TRANSPORT_ERROR,
                    NativeCertificateReadFailure.PACE_REJECTED,
                    NativeCertificateReadFailure.BRIDGE_ERROR,
                    -> {
                        CcidSessionOpenResult.TransportError
                    }
                }
            }
        }

    private fun prepareSession(session: CcidUsbSession): CcidSessionOpenResult {
        var retainSession = false
        return try {
            when (session.selectPkcs15Application()) {
                NativeCardOperationResult.SUCCEEDED -> {
                    val initialHealth = probeInitialHealth(session)
                    if (initialHealth.awaitsActivation) {
                        retainSession = true
                        CcidSessionOpenResult.ActivationRequired(session)
                    } else {
                        prepareWithCertificate(
                            session = session,
                            pin2RequiresChangeBeforeSigning = initialHealth.pin2RequiresChangeBeforeSigning,
                        ).also { result ->
                            if (result is CcidSessionOpenResult.Ready ||
                                result is CcidSessionOpenResult.ActivationRequired
                            ) {
                                retainSession = true
                            }
                        }
                    }
                }

                NativeCardOperationResult.CARD_UNAVAILABLE -> {
                    CcidSessionOpenResult.NoCard
                }

                NativeCardOperationResult.REJECTED -> {
                    // A contactless card rejects the plain PKCS#15 select: it
                    // requires PACE first. Keep the activated session so the
                    // access number can open it over secure messaging.
                    retainSession = true
                    CcidSessionOpenResult.AccessNumberRequired(session)
                }

                NativeCardOperationResult.TRANSPORT_ERROR,
                NativeCardOperationResult.BRIDGE_ERROR,
                -> {
                    CcidSessionOpenResult.TransportError
                }
            }
        } finally {
            if (!retainSession) {
                session.close()
            }
        }
    }
}
