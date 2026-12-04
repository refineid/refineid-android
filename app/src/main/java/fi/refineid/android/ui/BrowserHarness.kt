package fi.refineid.android.ui

import android.annotation.SuppressLint
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.view.ViewGroup
import android.webkit.ClientCertRequest
import android.webkit.CookieManager
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.core.net.toUri
import fi.refineid.android.BuildConfig
import fi.refineid.android.R
import fi.refineid.android.browser.BrowserClientCertificateMatcher
import fi.refineid.android.browser.BrowserClientCertificateOutcome
import fi.refineid.android.browser.BrowserClientIdentity
import fi.refineid.android.browser.BrowserOrigin
import fi.refineid.android.browser.BrowserOriginAuthority
import fi.refineid.android.browser.BrowserPinCoordinator
import fi.refineid.android.browser.BrowserPinRequest
import fi.refineid.android.browser.BrowserSignatureStatus
import fi.refineid.android.browser.BrowserWebEidCoordinator
import fi.refineid.android.browser.BundledIssuerCertificates
import fi.refineid.android.browser.RefineIdCardProviderRegistration
import fi.refineid.android.browser.WebEidProtocol
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.diagnostics.AppTrace
import fi.refineid.android.diagnostics.BuildDiagnostics
import fi.refineid.android.nfc.NfcCardProblem
import fi.refineid.android.nfc.NfcCardWait
import fi.refineid.android.nfc.NfcReaderStatus
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The home screen's way into the browser: the tap, and the PIN preparation
 * that precedes it. The browser itself is [BrowserScreen], drawn over the
 * window by the screen that owns the destination.
 */
@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun BrowserHarness(
    cardService: AuthenticationCardService?,
    enabled: Boolean = true,
    onPrepareAuthentication: ((() -> Unit, () -> Unit) -> Unit)? = null,
    onOpen: () -> Unit,
    launcher: @Composable (onOpen: () -> Unit) -> Unit,
) {
    if (cardService == null) {
        return
    }
    val open = {
        if (enabled) {
            AppTrace.browserOpened()
            if (cardService.requiresLocalPin) {
                onPrepareAuthentication?.invoke(onOpen, {}) ?: onOpen()
            } else {
                onOpen()
            }
        }
    }
    launcher(open)
}

/** What the card in the field answered: its kind, or why it cannot be used. */
private data class NfcCardAnswer(
    val kind: NfcCardKind?,
    val problem: NfcCardProblem?,
)

@Composable
private fun rememberBrowserCoordinator(
    cardService: AuthenticationCardService,
    pinCache: fi.refineid.android.core.AuthenticationPinCache?,
    isActive: AtomicBoolean,
    mainHandler: Handler,
    onPromptChanged: (BrowserPinRequest?) -> Unit,
    onStatusChanged: (BrowserSignatureStatus) -> Unit,
): BrowserPinCoordinator =
    remember(cardService) {
        BrowserPinCoordinator(
            cardService = cardService,
            pinCache = pinCache,
            dispatchToUi = { action ->
                if (Looper.myLooper() == Looper.getMainLooper()) {
                    action()
                } else {
                    mainHandler.post { if (isActive.get()) action() }
                }
            },
            onPromptChanged = onPromptChanged,
            onStatusChanged = onStatusChanged,
        )
    }

@Composable
private fun rememberBrowserWebEidCoordinator(
    cardService: AuthenticationCardService,
    coordinator: BrowserPinCoordinator,
    originAuthority: BrowserOriginAuthority,
    isActive: AtomicBoolean,
    mainHandler: Handler,
    nfcStatus: NfcReaderStatus?,
    onPrepareAuthentication: ((() -> Unit, () -> Unit) -> Unit)?,
    onUnlockNeeded: (BrowserCardUnlockRequest) -> Unit,
    onConsentNeeded: (BrowserCertConsentRequest) -> Unit,
): BrowserWebEidCoordinator {
    val currentNfcStatus by rememberUpdatedState(nfcStatus)
    val currentPrepareAuthentication by rememberUpdatedState(onPrepareAuthentication)
    return remember(cardService, coordinator) {
        BrowserWebEidCoordinator(
            cardService = cardService,
            signatureOperation = coordinator,
            originAuthority = originAuthority,
            appVersionUri = WebEidProtocol.APP_VERSION_URI_PREFIX + BuildConfig.VERSION_NAME,
            onConsentNeeded = { origin, proceed, cancel ->
                val request = BrowserCertConsentRequest(origin = origin, proceed = proceed, cancel = cancel)
                if (!isActive.get()) {
                    request.cancel()
                } else if (Looper.myLooper() == Looper.getMainLooper()) {
                    onConsentNeeded(request)
                } else {
                    mainHandler.post {
                        if (isActive.get()) onConsentNeeded(request) else request.cancel()
                    }
                }
            },
            onCardNeeded = { retry, giveUp ->
                if (currentNfcStatus == null) {
                    giveUp()
                } else {
                    val request = BrowserCardUnlockRequest(retry = retry, giveUp = giveUp)
                    val dispatch = {
                        val prepare = currentPrepareAuthentication
                        if (!isActive.get()) {
                            request.giveUp()
                        } else if (prepare != null) {
                            prepare({ request.retry() }, { request.giveUp() })
                        } else {
                            onUnlockNeeded(request)
                        }
                    }
                    if (Looper.myLooper() == Looper.getMainLooper()) {
                        dispatch()
                    } else {
                        mainHandler.post(dispatch)
                    }
                }
            },
            onTrace = AppTrace::browserWebEidCompleted,
        )
    }
}

@Composable
private fun rememberBrowserWebViewClient(
    cardService: AuthenticationCardService,
    coordinator: BrowserPinCoordinator,
    originAuthority: BrowserOriginAuthority,
    page: BrowserPageState,
    isActive: AtomicBoolean,
    mainHandler: Handler,
    nfcStatus: NfcReaderStatus?,
    onPrepareAuthentication: ((() -> Unit, () -> Unit) -> Unit)?,
    onUnlockNeeded: (BrowserCardUnlockRequest) -> Unit,
    onConsentNeeded: (BrowserCertConsentRequest) -> Unit,
    onOriginChanged: (BrowserOrigin?) -> Unit = {},
): RefineIdWebViewClient? {
    val context = LocalContext.current
    val issuerCandidates =
        remember(context) {
            runCatching { BundledIssuerCertificates.load(context) }.getOrNull()
        }
    val providerReady = remember { RefineIdCardProviderRegistration.install() }
    LaunchedEffect(providerReady, issuerCandidates) {
        AppTrace.browserInitialized(
            providerReady = providerReady,
            issuerCount = issuerCandidates?.size ?: NO_ISSUER_CERTIFICATES,
        )
    }
    return remember(cardService, coordinator, issuerCandidates, providerReady, nfcStatus != null) {
        if (issuerCandidates == null || !providerReady) {
            null
        } else {
            RefineIdWebViewClient(
                cardService = cardService,
                issuerCandidates = issuerCandidates,
                signatureOperation = coordinator,
                originAuthority = originAuthority,
                onPageChanged = { view, url ->
                    page.pageChanged(view, url)
                    onOriginChanged(BrowserWebEidBridge.verifiedHttpsOrigin(url.toUri()))
                },
                onCardNeeded =
                    if (nfcStatus == null) {
                        null
                    } else {
                        { request ->
                            if (!isActive.get()) {
                                request.giveUp()
                            } else if (onPrepareAuthentication != null) {
                                onPrepareAuthentication({ request.retry() }, { request.giveUp() })
                            } else {
                                onUnlockNeeded(request)
                            }
                        }
                    },
                onConsentNeeded = { request ->
                    if (!isActive.get()) {
                        request.cancel()
                    } else if (Looper.myLooper() == Looper.getMainLooper()) {
                        onConsentNeeded(request)
                    } else {
                        mainHandler.post {
                            if (isActive.get()) onConsentNeeded(request) else request.cancel()
                        }
                    }
                },
            )
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun BrowserScreen(
    cardService: AuthenticationCardService,
    pinCache: fi.refineid.android.core.AuthenticationPinCache?,
    nfcStatus: NfcReaderStatus?,
    nfcPrimed: Boolean,
    nfcCardKind: NfcCardKind? = null,
    nfcCardProblem: NfcCardProblem? = null,
    onNfcConnect: (CanSubmission?, Pin1Submission) -> Unit,
    onPrepareAuthentication: ((() -> Unit, () -> Unit) -> Unit)? = null,
    onWrongPin: (() -> Unit)? = null,
    onClose: () -> Unit,
) {
    val nfcCard = NfcCardAnswer(nfcCardKind, nfcCardProblem)
    val page = remember { BrowserPageState() }
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val isActive = remember { AtomicBoolean(true) }
    val originAuthority = remember { BrowserOriginAuthority() }
    var pinRequest by remember { mutableStateOf<BrowserPinRequest?>(null) }
    var unlockRequest by remember { mutableStateOf<BrowserCardUnlockRequest?>(null) }
    var consentRequest by remember { mutableStateOf<BrowserCertConsentRequest?>(null) }
    val pendingConsents = remember { ArrayDeque<BrowserCertConsentRequest>() }
    val showNextConsent = { consentRequest = pendingConsents.removeFirstOrNull() }
    var unlockWaiting by remember { mutableStateOf(false) }
    var signatureStatus by remember { mutableStateOf(BrowserSignatureStatus.IDLE) }
    LaunchedEffect(signatureStatus) {
        if (signatureStatus == BrowserSignatureStatus.WRONG_PIN ||
            signatureStatus == BrowserSignatureStatus.PIN_LOCKED
        ) {
            onWrongPin?.invoke()
            onClose()
        }
    }
    RetryWhenCardReady(nfcStatus, unlockRequest) {
        unlockRequest = null
        unlockWaiting = false
    }
    val coordinator =
        rememberBrowserCoordinator(
            cardService = cardService,
            pinCache = pinCache,
            isActive = isActive,
            mainHandler = mainHandler,
            onPromptChanged = { pinRequest = it },
            onStatusChanged = {
                signatureStatus = it
                AppTrace.browserSignatureStatus(it)
            },
        )
    val webEidCoordinator =
        rememberBrowserWebEidCoordinator(
            cardService = cardService,
            coordinator = coordinator,
            originAuthority = originAuthority,
            isActive = isActive,
            mainHandler = mainHandler,
            nfcStatus = nfcStatus,
            onPrepareAuthentication = onPrepareAuthentication,
            onUnlockNeeded = {
                unlockRequest = it
                unlockWaiting = false
            },
            onConsentNeeded = { request ->
                pendingConsents.addLast(request)
                if (consentRequest == null) showNextConsent()
            },
        )
    val webViewClient =
        rememberBrowserWebViewClient(
            cardService = cardService,
            coordinator = coordinator,
            originAuthority = originAuthority,
            page = page,
            isActive = isActive,
            mainHandler = mainHandler,
            nfcStatus = nfcStatus,
            onPrepareAuthentication = onPrepareAuthentication,
            onUnlockNeeded = {
                unlockRequest = it
                unlockWaiting = false
            },
            onConsentNeeded = { request ->
                pendingConsents.addLast(request)
                if (consentRequest == null) showNextConsent()
            },
            onOriginChanged = webEidCoordinator::cancelIfOriginChanged,
        )

    DisposableEffect(coordinator, webViewClient, webEidCoordinator) {
        onDispose {
            isActive.set(false)
            pendingConsents.clear()
            originAuthority.clear()
            webEidCoordinator.close()
            webViewClient?.close()
            coordinator.close()
        }
    }

    BrowserContent(
        webViewClient = webViewClient,
        webEidCoordinator = webEidCoordinator,
        mainHandler = mainHandler,
        isActive = isActive,
        page = page,
        signatureStatus = signatureStatus,
        onClose = onClose,
    )
    BrowserPrompts(
        pinRequest = pinRequest,
        unlockRequest = unlockRequest,
        consentRequest = consentRequest,
        nfcStatus = nfcStatus,
        nfcPrimed = nfcPrimed,
        nfcCard = nfcCard,
        unlockWaiting = unlockWaiting,
        onUnlock = { can, pin1 ->
            unlockWaiting = true
            onNfcConnect(can, pin1)
        },
        onDismissUnlock = {
            unlockRequest = null
            unlockWaiting = false
        },
        onDismissConsent = {
            consentRequest = null
            showNextConsent()
        },
        onConfirmConsent = {
            consentRequest = null
            showNextConsent()
        },
    )
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun BrowserPrompts(
    pinRequest: BrowserPinRequest?,
    unlockRequest: BrowserCardUnlockRequest?,
    consentRequest: BrowserCertConsentRequest?,
    nfcStatus: NfcReaderStatus?,
    nfcPrimed: Boolean,
    nfcCard: NfcCardAnswer,
    unlockWaiting: Boolean,
    onUnlock: (CanSubmission?, Pin1Submission) -> Unit,
    onDismissUnlock: () -> Unit,
    onDismissConsent: () -> Unit,
    onConfirmConsent: () -> Unit,
) {
    pinRequest?.let { BrowserPinDialog(it) }
    unlockRequest?.let { request ->
        BrowserCardUnlockDialog(
            status = nfcStatus,
            primed = nfcPrimed,
            card = nfcCard,
            isWaiting = unlockWaiting,
            onUnlock = onUnlock,
            onCancel = {
                onDismissUnlock()
                request.giveUp()
            },
        )
    }
    consentRequest?.let { request ->
        BrowserCertConsentDialog(
            request = request,
            onDismiss = {
                onDismissConsent()
                request.cancel()
            },
            onConfirm = {
                onConfirmConsent()
                request.proceed()
            },
        )
    }
}

/**
 * Once the holder unlocked and the session opened, resolves the held
 * certificate [request] after [onResolved] clears it; the handshake then
 * proceeds with the card.
 */
@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun RetryWhenCardReady(
    nfcStatus: NfcReaderStatus?,
    request: BrowserCardUnlockRequest?,
    onResolved: () -> Unit,
) {
    LaunchedEffect(nfcStatus, request) {
        if (request != null && nfcStatus == NfcReaderStatus.CARD_READY) {
            onResolved()
            request.retry()
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun BrowserContent(
    webViewClient: WebViewClient?,
    webEidCoordinator: BrowserWebEidCoordinator,
    mainHandler: Handler,
    isActive: AtomicBoolean,
    page: BrowserPageState,
    signatureStatus: BrowserSignatureStatus,
    onClose: () -> Unit,
) {
    Surface(
        modifier =
            Modifier
                .fillMaxSize()
                .semantics { testTagsAsResourceId = true },
        color = MaterialTheme.colorScheme.background,
    ) {
        // The toolbar names the site above the page, and the page scrolls
        // under nothing: the chrome a browser keeps, in the place it keeps it.
        Column(
            modifier =
                Modifier
                    .fillMaxSize()
                    .imePadding(),
        ) {
            val chooseFiles = rememberBrowserFileChooser()
            val chromeClient = remember(page, chooseFiles) { BrowserChromeClient(page, chooseFiles) }
            var liveWebView by remember { mutableStateOf<WebView?>(null) }
            val navigate: (String) -> Unit = { typed ->
                val destination = normalizeHttpsUrl(typed)
                if (destination != null) {
                    liveWebView?.loadUrl(destination)
                } else {
                    AppTrace.browserNavigationBlocked()
                }
            }
            // The browser leaves back to this handler: pages first, then close.
            BackHandler {
                val view = liveWebView
                if (view != null && view.canGoBack()) view.goBack() else onClose()
            }

            BrowserToolbar(
                page = page,
                signatureStatus = signatureStatus,
                onNavigate = navigate,
                onBack = { liveWebView?.takeIf { it.canGoBack() }?.goBack() },
                onForward = { liveWebView?.takeIf { it.canGoForward() }?.goForward() },
                onReload = { liveWebView?.reload() },
                onClose = onClose,
            )

            BrowserWebView(
                client = webViewClient,
                chromeClient = chromeClient,
                webEidCoordinator = webEidCoordinator,
                mainHandler = mainHandler,
                isActive = isActive,
                onWebViewCreated = { liveWebView = it },
                onWebViewReleased = { liveWebView = null },
                // The page view draws through the window rather than its own
                // layer, so the clip holds it inside the space below the toolbar.
                modifier =
                    Modifier
                        .weight(BROWSER_PAGE_WEIGHT)
                        .windowInsetsPadding(
                            WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal),
                        ).navigationBarsPadding()
                        .clipToBounds(),
            )
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun BrowserWebView(
    client: WebViewClient?,
    chromeClient: WebChromeClient,
    webEidCoordinator: BrowserWebEidCoordinator,
    mainHandler: Handler,
    isActive: AtomicBoolean,
    onWebViewCreated: (WebView) -> Unit,
    onWebViewReleased: () -> Unit,
    modifier: Modifier = Modifier,
) {
    if (client == null) {
        Box(modifier = modifier) {
            Text(
                text = stringResource(R.string.error),
                modifier = Modifier.align(Alignment.Center),
            )
        }
    } else {
        AndroidView(
            factory = { viewContext ->
                if ((viewContext.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                    WebView.setWebContentsDebuggingEnabled(BuildDiagnostics.WEBVIEW_DEBUGGING_ENABLED)
                }
                WebView(viewContext).apply {
                    layoutParams =
                        ViewGroup.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.MATCH_PARENT,
                        )
                    configureFullFeaturedBrowser()
                    BrowserWebEidBridge.install(
                        webView = this,
                        coordinator = webEidCoordinator,
                        mainHandler = mainHandler,
                        isActive = isActive,
                    )
                    this.webViewClient = client
                    webChromeClient = chromeClient
                    onWebViewCreated(this)
                    WebView.clearClientCertPreferences {}
                }
            },
            modifier =
                modifier.testTag(UiAutomationIds.BROWSER_VIEW),
            onRelease = { webView ->
                onWebViewReleased()
                BrowserWebEidBridge.uninstall(webView)
                webView.stopLoading()
                webView.webViewClient = WebViewClient()
                webView.destroy()
            },
        )
    }
}

/**
 * The reference flow's hold-and-unlock sheet: a site asked for the
 * card, so the holder presents it, enters the basic code — and the
 * access number when no card is saved — and the held handshake resumes.
 */
@Suppress("FunctionName", "ktlint:standard:function-naming", "LongMethod")
@Composable
private fun BrowserCardUnlockDialog(
    status: NfcReaderStatus?,
    primed: Boolean,
    card: NfcCardAnswer,
    isWaiting: Boolean,
    onUnlock: (CanSubmission?, Pin1Submission) -> Unit,
    onCancel: () -> Unit,
) {
    val cardKind = card.kind
    val cardProblem = card.problem
    val canState = remember { TextFieldState() }
    val pinState = remember { TextFieldState() }
    DisposableEffect(pinState) {
        onDispose {
            pinState.clearText()
        }
    }
    val cardEntryReady =
        status != NfcReaderStatus.TURNED_OFF &&
            status != NfcReaderStatus.NOT_AVAILABLE &&
            status != NfcReaderStatus.CARD_NOT_SUPPORTED
    // The access number is ready before the tap unless it is known; an
    // organization card, which has none, opens with PIN 1 alone.
    val asksCan =
        NfcCardWait.offersAccessNumber(
            status,
            primed || fi.refineid.android.core.CanSessionStore.hasCan,
            cardKind,
        )
    val canReady = !asksCan || canEntryReady(canState.text)
    val pinReady = Pin1Submission.isComplete(pinState.text)
    val entryReady = cardEntryReady && canReady && pinReady && !isWaiting
    val submit = {
        if (entryReady) {
            val can =
                if (!asksCan) {
                    null
                } else {
                    fi.refineid.android.core.CanSessionStore
                        .remember(canState.text)
                    canEntrySubmission(canState.text)
                }
            val pin1 = Pin1Submission.from(pinState.text)
            pinState.clearText()
            onUnlock(can, pin1)
        }
        Unit
    }
    Dialog(onDismissRequest = onCancel) {
        Surface(
            modifier = Modifier.semantics { testTagsAsResourceId = true },
            shape = MaterialTheme.shapes.extraLarge,
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(
                modifier = Modifier.padding(UNLOCK_DIALOG_PADDING),
                verticalArrangement = Arrangement.spacedBy(UNLOCK_DIALOG_SPACING),
            ) {
                Text(
                    text = stringResource(R.string.sign_in),
                    style = MaterialTheme.typography.titleLarge,
                )
                if (cardProblem != null) {
                    Text(
                        text = stringResource(cardProblemMessage(cardProblem)),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                } else {
                    Text(
                        text = stringResource(R.string.hold_card),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                if (asksCan) {
                    CanField(
                        state = canState,
                        testTag = UiAutomationIds.BROWSER_UNLOCK_CAN_FIELD,
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !isWaiting,
                        imeAction = ImeAction.Next,
                    )
                }
                SecretField(
                    state = pinState,
                    testTag = UiAutomationIds.BROWSER_UNLOCK_PIN1_FIELD,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !isWaiting,
                    label = stringResource(R.string.pin1),
                    inputTransformation = Pin1InputTransformation,
                    imeAction = ImeAction.Done,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(UNLOCK_DIALOG_SPACING),
                ) {
                    Button(
                        onClick = onCancel,
                        modifier =
                            Modifier
                                .weight(UNLOCK_BUTTON_WEIGHT)
                                .testTag(UiAutomationIds.BROWSER_UNLOCK_CANCEL_ACTION),
                    ) {
                        Text(stringResource(R.string.cancel))
                    }
                    Button(
                        onClick = submit,
                        modifier =
                            Modifier
                                .weight(UNLOCK_BUTTON_WEIGHT)
                                .testTag(UiAutomationIds.BROWSER_UNLOCK_ACTION),
                        enabled = entryReady,
                    ) {
                        Text(stringResource(R.string.unlock))
                    }
                }
                if (isWaiting || !cardEntryReady) {
                    Text(
                        text = stringResource(R.string.checking),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun BrowserPinDialog(request: BrowserPinRequest) {
    val pinState = remember(request) { TextFieldState() }
    var wasSubmitted by remember(request) { mutableStateOf(false) }
    DisposableEffect(pinState) {
        onDispose(pinState::clearText)
    }
    val submit = {
        if (!wasSubmitted && Pin1Submission.isComplete(pinState.text)) {
            val submission = Pin1Submission.from(pinState.text)
            pinState.clearText()
            wasSubmitted = true
            request.submit(submission)
        }
        Unit
    }

    Dialog(
        onDismissRequest = request::cancel,
        properties =
            DialogProperties(
                dismissOnClickOutside = false,
                securePolicy = SecureFlagPolicy.SecureOn,
            ),
    ) {
        Surface(
            modifier = Modifier.semantics { testTagsAsResourceId = true },
            shape = MaterialTheme.shapes.large,
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(
                modifier = Modifier.padding(PIN_DIALOG_PADDING),
                verticalArrangement = Arrangement.spacedBy(PIN_DIALOG_ITEM_SPACING),
            ) {
                Text(
                    text = stringResource(R.string.pin1),
                    style = MaterialTheme.typography.titleLarge,
                )
                SecretField(
                    state = pinState,
                    testTag = UiAutomationIds.BROWSER_PIN1_FIELD,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !wasSubmitted,
                    inputTransformation = Pin1InputTransformation,
                    imeAction = ImeAction.Done,
                )
                Button(
                    onClick = submit,
                    modifier =
                        Modifier
                            .fillMaxWidth()
                            .testTag(UiAutomationIds.BROWSER_SIGN_ACTION),
                    enabled = !wasSubmitted && Pin1Submission.isComplete(pinState.text),
                ) {
                    Text(stringResource(R.string.sign))
                }
            }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun BrowserCertConsentDialog(
    request: BrowserCertConsentRequest,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties =
            DialogProperties(
                dismissOnClickOutside = false,
                securePolicy = SecureFlagPolicy.SecureOn,
            ),
    ) {
        Surface(
            modifier = Modifier.semantics { testTagsAsResourceId = true },
            shape = MaterialTheme.shapes.large,
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(
                modifier = Modifier.padding(PIN_DIALOG_PADDING),
                verticalArrangement = Arrangement.spacedBy(PIN_DIALOG_ITEM_SPACING),
            ) {
                Text(
                    text = stringResource(R.string.browser_client_cert_title),
                    style = MaterialTheme.typography.titleLarge,
                )
                Text(
                    text = stringResource(R.string.browser_client_cert_prompt, request.origin.displayName),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(UNLOCK_DIALOG_SPACING),
                ) {
                    Button(
                        onClick = onDismiss,
                        modifier =
                            Modifier
                                .weight(UNLOCK_BUTTON_WEIGHT)
                                .testTag(UiAutomationIds.BROWSER_CERT_CANCEL_ACTION),
                    ) {
                        Text(stringResource(R.string.cancel))
                    }
                    Button(
                        onClick = onConfirm,
                        modifier =
                            Modifier
                                .weight(UNLOCK_BUTTON_WEIGHT)
                                .testTag(UiAutomationIds.BROWSER_CERT_CONFIRM_ACTION),
                    ) {
                        Text(stringResource(R.string.allow))
                    }
                }
            }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun BrowserStatus(status: BrowserSignatureStatus) {
    // The page is its own success feedback; only surface a failure that
    // explains why a login did not happen.
    val text =
        when (status) {
            BrowserSignatureStatus.IDLE,
            BrowserSignatureStatus.PIN_REQUIRED,
            BrowserSignatureStatus.CANCELLED,
            BrowserSignatureStatus.SIGNING,
            BrowserSignatureStatus.SUCCEEDED,
            -> null

            BrowserSignatureStatus.WRONG_PIN -> stringResource(R.string.wrong_pin)

            BrowserSignatureStatus.PIN_LOCKED -> stringResource(R.string.pin1_blocked)

            BrowserSignatureStatus.REFUSED -> stringResource(R.string.unavailable)

            BrowserSignatureStatus.TIMED_OUT,
            BrowserSignatureStatus.INTERRUPTED,
            BrowserSignatureStatus.ERROR,
            -> stringResource(R.string.error)
        }
    if (text != null) {
        Text(
            text = text,
            color = MaterialTheme.colorScheme.error,
        )
    }
}

/** One held client-certificate request waiting for the card to unlock. */
internal class BrowserCardUnlockRequest(
    val retry: () -> Unit,
    val giveUp: () -> Unit,
)

/** One held client-certificate request waiting for the holder to confirm presenting their certificate. */
internal class BrowserCertConsentRequest(
    val origin: BrowserOrigin,
    val proceed: () -> Unit,
    val cancel: () -> Unit,
)

private class RefineIdWebViewClient(
    private val cardService: AuthenticationCardService,
    private val issuerCandidates: List<X509Certificate>,
    private val signatureOperation: BrowserPinCoordinator,
    private val originAuthority: BrowserOriginAuthority,
    private val onPageChanged: (WebView, String) -> Unit,
    private val onCardNeeded: ((BrowserCardUnlockRequest) -> Unit)? = null,
    private val onConsentNeeded: ((BrowserCertConsentRequest) -> Unit)? = null,
) : WebViewClient(),
    AutoCloseable {
    private val isClosed = AtomicBoolean(false)

    // Every page the WebView moves to, redirects and history steps included,
    // reaches the address bar and the session history.
    override fun doUpdateVisitedHistory(
        view: WebView,
        url: String,
        isReload: Boolean,
    ) {
        if (!isClosed.get()) onPageChanged(view, url)
    }

    override fun onPageFinished(
        view: WebView,
        url: String,
    ) {
        if (!isClosed.get()) onPageChanged(view, url)
    }

    override fun shouldOverrideUrlLoading(
        view: WebView,
        request: WebResourceRequest,
    ): Boolean {
        val isBlocked = !request.url.isHttps()
        if (isBlocked) {
            AppTrace.browserNavigationBlocked()
        }
        return isBlocked
    }

    override fun onReceivedSslError(
        view: WebView,
        handler: SslErrorHandler,
        error: android.net.http.SslError,
    ) {
        // The WebView trust store plus the debug network security config (which adds the
        // public Telia Root CA v2 that DVV's Suomi.fi identification hosts chain to)
        // validate legitimate chains; anything the WebView still rejects is traced by
        // its error code, then refused.
        AppTrace.browserTlsError(error.primaryError)
        handler.cancel()
    }

    override fun onReceivedError(
        view: WebView,
        request: WebResourceRequest,
        error: WebResourceError,
    ) = Unit

    // An HTTPS origin may ask; the holder must confirm presenting their certificate
    // for each origin during the browser session.
    override fun onReceivedClientCertRequest(
        view: WebView,
        request: ClientCertRequest,
    ) {
        val origin = BrowserOrigin.of(request.host, request.port)
        if (origin == null || isClosed.get()) {
            AppTrace.browserClientCertificateRequested(
                originAllowed = false,
                keyTypeCount = request.keyTypes?.size ?: NO_KEY_TYPES,
                issuerCount = request.principals?.size ?: NO_ISSUER_HINTS,
            )
            AppTrace.browserClientCertificateCompleted(BrowserClientCertificateOutcome.ORIGIN_REJECTED)
            request.cancel()
            return
        }

        if (originAuthority.isApproved(origin)) {
            AppTrace.browserClientCertificateRequested(
                originAllowed = true,
                keyTypeCount = request.keyTypes?.size ?: NO_KEY_TYPES,
                issuerCount = request.principals?.size ?: NO_ISSUER_HINTS,
            )
            resolveClientCertificate(request, allowUnlock = true)
            return
        }

        AppTrace.browserClientCertificateRequested(
            originAllowed = false,
            keyTypeCount = request.keyTypes?.size ?: NO_KEY_TYPES,
            issuerCount = request.principals?.size ?: NO_ISSUER_HINTS,
        )

        val isFirst =
            originAuthority.enqueue(
                origin = origin,
                onProceed = { resolveClientCertificate(request, allowUnlock = true) },
                onCancel = {
                    AppTrace.browserClientCertificateCompleted(
                        BrowserClientCertificateOutcome.ORIGIN_REJECTED,
                    )
                    request.cancel()
                },
            )

        if (isFirst) {
            val consentPath = onConsentNeeded
            if (consentPath != null && !isClosed.get()) {
                consentPath(
                    BrowserCertConsentRequest(
                        origin = origin,
                        proceed = { originAuthority.complete(origin, approved = true) },
                        cancel = { originAuthority.complete(origin, approved = false) },
                    ),
                )
            } else {
                originAuthority.complete(origin, approved = false)
            }
        }
    }

    private fun resolveClientCertificate(
        request: ClientCertRequest,
        allowUnlock: Boolean,
    ) {
        if (isClosed.get()) {
            AppTrace.browserClientCertificateCompleted(BrowserClientCertificateOutcome.CLOSED)
            request.cancel()
            return
        }
        cardService.requestAuthenticationCertificate { ownedLeaf ->
            if (ownedLeaf == null) {
                // The card is not unlocked. Instead of failing the
                // handshake, hold the request and ask the holder to
                // present and unlock the card, then resolve once more.
                val unlockPath = onCardNeeded
                if (allowUnlock && unlockPath != null && !isClosed.get()) {
                    AppTrace.browserClientCertificateUnlockRequested()
                    unlockPath(
                        BrowserCardUnlockRequest(
                            retry = { resolveClientCertificate(request, allowUnlock = false) },
                            giveUp = {
                                AppTrace.browserClientCertificateCompleted(
                                    BrowserClientCertificateOutcome.CARD_UNAVAILABLE,
                                )
                                request.cancel()
                            },
                        ),
                    )
                    return@requestAuthenticationCertificate
                }
                AppTrace.browserClientCertificateCompleted(
                    BrowserClientCertificateOutcome.CARD_UNAVAILABLE,
                )
                request.cancel()
                return@requestAuthenticationCertificate
            }
            val identity =
                BrowserClientIdentity.create(
                    ownedLeaf = ownedLeaf,
                    issuerCandidates = issuerCandidates,
                    operation = signatureOperation,
                )
            if (isClosed.get()) {
                AppTrace.browserClientCertificateCompleted(
                    BrowserClientCertificateOutcome.CLOSED,
                )
                request.cancel()
                return@requestAuthenticationCertificate
            }
            if (identity == null) {
                AppTrace.browserClientCertificateCompleted(
                    BrowserClientCertificateOutcome.IDENTITY_INVALID,
                )
                request.cancel()
                return@requestAuthenticationCertificate
            }
            if (
                !BrowserClientCertificateMatcher.accepts(
                    identity = identity,
                    keyTypes = request.keyTypes,
                    principals = request.principals,
                )
            ) {
                AppTrace.browserClientCertificateCompleted(
                    BrowserClientCertificateOutcome.HINT_MISMATCH,
                )
                request.cancel()
                return@requestAuthenticationCertificate
            }
            AppTrace.browserClientCertificateCompleted(
                BrowserClientCertificateOutcome.PROCEEDED,
            )
            request.proceed(
                identity.privateKey,
                identity.copyCertificateChain(),
            )
        }
    }

    override fun close() {
        isClosed.set(true)
        originAuthority.cancelAll()
    }
}

// A login browser must behave like a real one: scripts, storage,
// cross-site cookies for identity brokers, a usable viewport, and media.
// Local file and content access stay off, and mixed content is refused.
@SuppressLint("SetJavaScriptEnabled")
private fun WebView.configureFullFeaturedBrowser() {
    settings.apply {
        javaScriptEnabled = true
        domStorageEnabled = true
        javaScriptCanOpenWindowsAutomatically = true
        loadWithOverviewMode = true
        useWideViewPort = true
        builtInZoomControls = true
        displayZoomControls = false
        mediaPlaybackRequiresUserGesture = false
        allowFileAccess = false
        allowContentAccess = false
        mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
    }
    CookieManager.getInstance().apply {
        setAcceptCookie(true)
        setAcceptThirdPartyCookies(this@configureFullFeaturedBrowser, true)
    }
    AppTrace.browserWebAuthentication(BrowserWebAuthentication.enable(settings))
}

private fun Uri.isHttps(): Boolean = scheme.equals(HTTPS_SCHEME, ignoreCase = true)

/** Accept holder input as an HTTPS destination, or refuse it. */
private fun normalizeHttpsUrl(input: String): String? {
    val candidate = input.trim()
    if (candidate.isEmpty()) {
        return null
    }
    val withScheme =
        if (candidate.contains(SCHEME_SEPARATOR)) {
            candidate
        } else {
            HTTPS_SCHEME + SCHEME_SEPARATOR + candidate
        }
    val uri = withScheme.toUri()
    return withScheme.takeIf { uri.isHttps() && !uri.host.isNullOrEmpty() }
}

private const val HTTPS_SCHEME = "https"
private const val SCHEME_SEPARATOR = "://"
private val UNLOCK_DIALOG_PADDING = 24.dp
private val UNLOCK_DIALOG_SPACING = 14.dp
private const val UNLOCK_BUTTON_WEIGHT = 1f
private val PIN_DIALOG_PADDING = 24.dp
private val PIN_DIALOG_ITEM_SPACING = 16.dp
private const val BROWSER_PAGE_WEIGHT = 1F
private const val NO_ISSUER_CERTIFICATES = 0
private const val NO_KEY_TYPES = 0
private const val NO_ISSUER_HINTS = 0
