// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.browser

import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.NativeAuthenticationCertificate
import java.security.SignatureException
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Pure-Kotlin coordinator for Web eID operations inside the embedded browser.
 *
 * Enforces:
 * - Immediate synchronous `web-eid:status` replies.
 * - At most one in-flight interactive operation (`ERR_WEBEID_ACTION_PENDING` for overlap).
 * - Explicit holder consent per origin via [originAuthority] before reading the certificate or signing.
 * - Optional NFC/card unlock holding before signing.
 * - PIN 1 custody via [signatureOperation] (`BrowserPinCoordinator`), keeping PINs strictly native.
 * - Clean cancellation on navigation away or browser close (`ERR_WEBEID_USER_CANCELLED`).
 */
internal class BrowserWebEidCoordinator(
    private val cardService: AuthenticationCardService,
    private val signatureOperation: CardSignatureOperation,
    private val originAuthority: BrowserOriginAuthority,
    private val appVersionUri: String,
    private val onConsentNeeded: (BrowserOrigin, onProceed: () -> Unit, onCancel: () -> Unit) -> Unit,
    private val onCardNeeded: ((retry: () -> Unit, giveUp: () -> Unit) -> Unit)? = null,
    private val onTrace: (WebEidAction, WebEidTraceOutcome) -> Unit = { _, _ -> },
    private val executor: ExecutorService = defaultExecutor(),
) : AutoCloseable {
    private val isClosed = AtomicBoolean(false)
    private val inFlightLock = Any()
    private var activeOperation: ActiveOperation? = null

    private class ActiveOperation(
        val origin: BrowserOrigin,
        val cancelHook: () -> Unit,
    )

    fun handleMessage(
        rawMessage: String,
        origin: BrowserOrigin?,
        reply: (String) -> Unit,
    ) {
        if (isClosed.get()) {
            return
        }
        val parsed = WebEidProtocol.parse(rawMessage)
        when (parsed) {
            is WebEidParseResult.Invalid -> {
                val action = parsed.action
                if (action != null) {
                    onTrace(action, WebEidTraceOutcome.INVALID_ARGUMENT)
                    reply(WebEidProtocol.formatFailure(action, parsed.code, parsed.message))
                }
            }

            is WebEidParseResult.Valid -> {
                handleValidRequest(parsed.request, origin, reply)
            }
        }
    }

    private fun handleValidRequest(
        request: WebEidRequest,
        origin: BrowserOrigin?,
        reply: (String) -> Unit,
    ) {
        when (request) {
            is WebEidRequest.Status -> {
                onTrace(WebEidAction.STATUS, WebEidTraceOutcome.STATUS_OK)
                reply(WebEidProtocol.formatStatusSuccess(request.libraryVersion))
            }

            is WebEidRequest.Unsupported -> {
                onTrace(request.action, WebEidTraceOutcome.UNSUPPORTED_ACTION)
                reply(
                    WebEidProtocol.formatFailure(
                        action = request.action,
                        code = WebEidErrorCode.NATIVE_FATAL,
                        message = "Operation is not supported in this browser",
                    ),
                )
            }

            is WebEidRequest.Authenticate -> {
                startAuthenticate(request, origin, reply)
            }
        }
    }

    private fun startAuthenticate(
        request: WebEidRequest.Authenticate,
        origin: BrowserOrigin?,
        reply: (String) -> Unit,
    ) {
        val webEidOrigin = origin?.let(WebEidOrigin::from)
        if (origin == null || webEidOrigin == null) {
            onTrace(WebEidAction.AUTHENTICATE, WebEidTraceOutcome.CONTEXT_INSECURE)
            reply(
                WebEidProtocol.formatFailure(
                    action = WebEidAction.AUTHENTICATE,
                    code = WebEidErrorCode.CONTEXT_INSECURE,
                    message = "Web eID requires an HTTPS origin",
                ),
            )
            return
        }
        val cancelled = AtomicBoolean(false)
        val pendingWait = CompletableFuture<Unit>()
        val operation =
            ActiveOperation(
                origin = origin,
                cancelHook = {
                    cancelled.set(true)
                    pendingWait.cancel(false)
                },
            )
        val claimed =
            synchronized(inFlightLock) {
                if (isClosed.get() || activeOperation != null) {
                    false
                } else {
                    activeOperation = operation
                    true
                }
            }
        if (!claimed) {
            val code =
                if (isClosed.get()) WebEidErrorCode.USER_CANCELLED else WebEidErrorCode.ACTION_PENDING
            val outcome =
                if (isClosed.get()) WebEidTraceOutcome.USER_CANCELLED else WebEidTraceOutcome.ACTION_PENDING
            val message =
                if (isClosed.get()) "Browser closed" else "Another Web eID operation is already in progress"
            onTrace(WebEidAction.AUTHENTICATE, outcome)
            reply(WebEidProtocol.formatFailure(WebEidAction.AUTHENTICATE, code, message))
            return
        }
        try {
            executor.execute {
                executeAuthenticate(
                    request = request,
                    browserOrigin = origin,
                    webEidOrigin = webEidOrigin,
                    operation = operation,
                    cancelled = cancelled,
                    pendingWait = pendingWait,
                    reply = reply,
                )
            }
        } catch (_: RuntimeException) {
            releaseActiveOperation(operation)
            onTrace(WebEidAction.AUTHENTICATE, WebEidTraceOutcome.USER_CANCELLED)
            reply(
                WebEidProtocol.formatFailure(
                    action = WebEidAction.AUTHENTICATE,
                    code = WebEidErrorCode.USER_CANCELLED,
                    message = "Web eID operation cancelled",
                ),
            )
        }
    }

    @Suppress("ReturnCount")
    private fun executeAuthenticate(
        request: WebEidRequest.Authenticate,
        browserOrigin: BrowserOrigin,
        webEidOrigin: WebEidOrigin,
        operation: ActiveOperation,
        cancelled: AtomicBoolean,
        pendingWait: CompletableFuture<Unit>,
        reply: (String) -> Unit,
    ) {
        try {
            val deadlineNanos =
                System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(request.timeoutMilliseconds)
            val consentOutcome =
                awaitOriginConsent(browserOrigin, deadlineNanos, cancelled, pendingWait)
            if (consentOutcome != StepOutcome.PROCEED) {
                replyFailure(WebEidAction.AUTHENTICATE, consentOutcome, reply)
                return
            }
            val certificateResult =
                fetchCertificateWithUnlock(deadlineNanos, cancelled, pendingWait)
            val ownedLeaf =
                when (certificateResult) {
                    is CertificateOutcome.Ready -> {
                        certificateResult.certificate
                    }

                    is CertificateOutcome.Failed -> {
                        replyFailure(WebEidAction.AUTHENTICATE, certificateResult.reason, reply)
                        return
                    }
                }
            signAndReply(ownedLeaf, webEidOrigin, request.challengeNonce, cancelled, reply)
        } finally {
            releaseActiveOperation(operation)
        }
    }

    private fun signAndReply(
        ownedLeaf: NativeAuthenticationCertificate,
        webEidOrigin: WebEidOrigin,
        challengeNonce: WebEidChallengeNonce,
        cancelled: AtomicBoolean,
        reply: (String) -> Unit,
    ) {
        val profile = ownedLeaf.keyProfile
        val certDer =
            try {
                ownedLeaf.copyDer()
            } finally {
                ownedLeaf.close()
            }
        try {
            if (cancelled.get() || isClosed.get()) {
                replyFailure(WebEidAction.AUTHENTICATE, StepOutcome.CANCELLED, reply)
                return
            }
            val algorithm = WebEidProtocol.resolveAuthAlgorithm(profile)
            if (algorithm == null) {
                onTrace(WebEidAction.AUTHENTICATE, WebEidTraceOutcome.UNSUPPORTED_KEY)
                reply(
                    WebEidProtocol.formatFailure(
                        action = WebEidAction.AUTHENTICATE,
                        code = WebEidErrorCode.NATIVE_FATAL,
                        message = "Card key profile is not supported for Web eID",
                    ),
                )
                return
            }
            val signedPayload =
                WebEidProtocol.buildAuthenticationPayload(webEidOrigin, challengeNonce, algorithm)
            try {
                val signature =
                    try {
                        signatureOperation.sign(algorithm.signingAlgorithm, signedPayload)
                    } catch (error: SignatureException) {
                        val outcome = classifySignatureFailure(error, cancelled)
                        replyFailure(WebEidAction.AUTHENTICATE, outcome, reply)
                        return
                    }
                val signatureBytes =
                    try {
                        signature.copyBytes()
                    } finally {
                        signature.close()
                    }
                try {
                    if (cancelled.get() || isClosed.get()) {
                        replyFailure(WebEidAction.AUTHENTICATE, StepOutcome.CANCELLED, reply)
                        return
                    }
                    val responseJson =
                        WebEidProtocol.formatAuthenticateSuccess(
                            certificateDer = certDer,
                            jwsAlgorithm = algorithm.jwsName,
                            signatureBytes = signatureBytes,
                            appVersionUri = appVersionUri,
                        )
                    onTrace(WebEidAction.AUTHENTICATE, WebEidTraceOutcome.AUTHENTICATE_OK)
                    reply(responseJson)
                } finally {
                    signatureBytes.fill(0)
                }
            } finally {
                signedPayload.fill(0)
            }
        } finally {
            certDer.fill(0)
        }
    }

    private fun awaitOriginConsent(
        origin: BrowserOrigin,
        deadlineNanos: Long,
        cancelled: AtomicBoolean,
        pendingWait: CompletableFuture<Unit>,
    ): StepOutcome {
        if (cancelled.get() || isClosed.get()) return StepOutcome.CANCELLED
        if (originAuthority.isApproved(origin)) return StepOutcome.PROCEED

        val decision = CompletableFuture<Boolean>()
        pendingWait.whenComplete { _, _ -> decision.cancel(false) }
        val isFirst =
            originAuthority.enqueue(
                origin = origin,
                onProceed = { decision.complete(true) },
                onCancel = { decision.complete(false) },
            )
        if (isFirst) {
            onConsentNeeded(
                origin,
                { originAuthority.complete(origin, approved = true) },
                { originAuthority.complete(origin, approved = false) },
            )
        }
        val outcome = awaitBooleanDecision(decision, deadlineNanos, cancelled)
        if (outcome != StepOutcome.PROCEED) {
            originAuthority.complete(origin, approved = false)
        }
        return outcome
    }

    private fun fetchCertificateWithUnlock(
        deadlineNanos: Long,
        cancelled: AtomicBoolean,
        pendingWait: CompletableFuture<Unit>,
    ): CertificateOutcome {
        val first = awaitCertificate(deadlineNanos, cancelled, pendingWait)
        if (first is CertificateOutcome.Ready || first.isTerminalCancelOrTimeout()) {
            return first
        }
        val unlockPath = onCardNeeded ?: return CertificateOutcome.Failed(StepOutcome.CARD_UNAVAILABLE)
        if (cancelled.get() || isClosed.get()) return CertificateOutcome.Failed(StepOutcome.CANCELLED)

        val unlockDecision = CompletableFuture<Boolean>()
        pendingWait.whenComplete { _, _ -> unlockDecision.cancel(false) }
        unlockPath(
            { unlockDecision.complete(true) },
            { unlockDecision.complete(false) },
        )
        val unlocked = awaitBooleanDecision(unlockDecision, deadlineNanos, cancelled)
        if (unlocked != StepOutcome.PROCEED) {
            return CertificateOutcome.Failed(unlocked)
        }
        return awaitCertificate(deadlineNanos, cancelled, pendingWait)
    }

    private fun awaitCertificate(
        deadlineNanos: Long,
        cancelled: AtomicBoolean,
        pendingWait: CompletableFuture<Unit>,
    ): CertificateOutcome {
        if (cancelled.get() || isClosed.get()) {
            return CertificateOutcome.Failed(StepOutcome.CANCELLED)
        }
        val certFuture = CompletableFuture<NativeAuthenticationCertificate?>()
        pendingWait.whenComplete { _, _ -> certFuture.cancel(false) }
        cardService.requestAuthenticationCertificate { ownedLeaf ->
            if (!certFuture.complete(ownedLeaf)) {
                ownedLeaf?.close()
            }
        }
        val remainingMs = remainingMillis(deadlineNanos)
        if (remainingMs <= 0L) {
            certFuture.cancel(false)
            return CertificateOutcome.Failed(StepOutcome.TIMED_OUT)
        }
        return try {
            val leaf = certFuture.get(remainingMs, TimeUnit.MILLISECONDS)
            if (cancelled.get() || isClosed.get()) {
                leaf?.close()
                CertificateOutcome.Failed(StepOutcome.CANCELLED)
            } else if (leaf != null) {
                CertificateOutcome.Ready(leaf)
            } else {
                CertificateOutcome.Failed(StepOutcome.CARD_UNAVAILABLE)
            }
        } catch (_: TimeoutException) {
            certFuture.cancel(false)
            CertificateOutcome.Failed(StepOutcome.TIMED_OUT)
        } catch (_: CancellationException) {
            CertificateOutcome.Failed(StepOutcome.CANCELLED)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            CertificateOutcome.Failed(StepOutcome.CANCELLED)
        }
    }

    private fun awaitBooleanDecision(
        future: CompletableFuture<Boolean>,
        deadlineNanos: Long,
        cancelled: AtomicBoolean,
    ): StepOutcome {
        val remainingMs = remainingMillis(deadlineNanos)
        if (remainingMs <= 0L) {
            future.cancel(false)
            return StepOutcome.TIMED_OUT
        }
        return try {
            val approved = future.get(remainingMs, TimeUnit.MILLISECONDS)
            if (cancelled.get() || isClosed.get() || !approved) {
                StepOutcome.CANCELLED
            } else {
                StepOutcome.PROCEED
            }
        } catch (_: TimeoutException) {
            future.cancel(false)
            StepOutcome.TIMED_OUT
        } catch (_: CancellationException) {
            StepOutcome.CANCELLED
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            StepOutcome.CANCELLED
        }
    }

    private fun classifySignatureFailure(
        error: SignatureException,
        cancelled: AtomicBoolean,
    ): StepOutcome =
        when {
            cancelled.get() || isClosed.get() -> StepOutcome.CANCELLED
            error.cause is CancellationException -> StepOutcome.CANCELLED
            error.cause is TimeoutException -> StepOutcome.TIMED_OUT
            error.cause is InterruptedException -> StepOutcome.CANCELLED
            else -> StepOutcome.FATAL
        }

    private fun replyFailure(
        action: WebEidAction,
        outcome: StepOutcome,
        reply: (String) -> Unit,
    ) {
        val (code, trace, message) =
            when (outcome) {
                StepOutcome.CANCELLED -> {
                    Triple(
                        WebEidErrorCode.USER_CANCELLED,
                        WebEidTraceOutcome.USER_CANCELLED,
                        "User cancelled the Web eID request",
                    )
                }

                StepOutcome.TIMED_OUT -> {
                    Triple(
                        WebEidErrorCode.USER_TIMEOUT,
                        WebEidTraceOutcome.USER_TIMEOUT,
                        "Timed out waiting for Web eID confirmation",
                    )
                }

                StepOutcome.CARD_UNAVAILABLE -> {
                    Triple(
                        WebEidErrorCode.NATIVE_FATAL,
                        WebEidTraceOutcome.CARD_UNAVAILABLE,
                        "Identity card is unavailable",
                    )
                }

                StepOutcome.FATAL,
                StepOutcome.PROCEED,
                -> {
                    Triple(
                        WebEidErrorCode.NATIVE_FATAL,
                        WebEidTraceOutcome.NATIVE_FATAL,
                        "Web eID card authentication failed",
                    )
                }
            }
        onTrace(action, trace)
        reply(WebEidProtocol.formatFailure(action, code, message))
    }

    fun cancelIfOriginChanged(currentOrigin: BrowserOrigin?) {
        val toCancel =
            synchronized(inFlightLock) {
                val active = activeOperation
                if (active != null && active.origin != currentOrigin) active else null
            }
        toCancel?.cancelHook?.invoke()
    }

    override fun close() {
        isClosed.set(true)
        val toCancel =
            synchronized(inFlightLock) {
                activeOperation.also { activeOperation = null }
            }
        toCancel?.cancelHook?.invoke()
        executor.shutdownNow()
    }

    private fun releaseActiveOperation(operation: ActiveOperation) {
        synchronized(inFlightLock) {
            if (activeOperation === operation) {
                activeOperation = null
            }
        }
    }

    private fun remainingMillis(deadlineNanos: Long): Long =
        TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime())

    private enum class StepOutcome {
        PROCEED,
        CANCELLED,
        TIMED_OUT,
        CARD_UNAVAILABLE,
        FATAL,
    }

    private sealed interface CertificateOutcome {
        data class Ready(
            val certificate: NativeAuthenticationCertificate,
        ) : CertificateOutcome

        data class Failed(
            val reason: StepOutcome,
        ) : CertificateOutcome

        fun isTerminalCancelOrTimeout(): Boolean =
            this is Failed && (reason == StepOutcome.CANCELLED || reason == StepOutcome.TIMED_OUT)
    }

    companion object {
        private const val WORKER_THREAD_NAME = "refineid-browser-web-eid"

        private fun defaultExecutor(): ExecutorService =
            Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, WORKER_THREAD_NAME).apply { isDaemon = true }
            }
    }
}
