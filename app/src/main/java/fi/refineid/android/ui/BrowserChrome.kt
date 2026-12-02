// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.ui

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebView
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import fi.refineid.android.R
import fi.refineid.android.browser.BrowserAddress
import fi.refineid.android.browser.BrowserSessionHistory
import fi.refineid.android.browser.BrowserSignatureStatus
import java.util.concurrent.atomic.AtomicReference

/** What the open page tells the browsing controls. */
@Stable
internal class BrowserPageState {
    /** The address of the page shown, as the WebView reports it. */
    var url by mutableStateOf("")
        private set

    /** Loading progress of the page, in percent; [PAGE_LOADED_PERCENT] when idle. */
    var progressPercent by mutableIntStateOf(PAGE_LOADED_PERCENT)

    var canGoBack by mutableStateOf(false)
        private set

    var canGoForward by mutableStateOf(false)
        private set

    /** The page in [view] moved to [address]; records it in the session history. */
    fun pageChanged(
        view: WebView,
        address: String,
    ) {
        url = address
        canGoBack = view.canGoBack()
        canGoForward = view.canGoForward()
        BrowserSessionHistory.process.record(address)
    }

    internal companion object {
        const val PAGE_START_PERCENT = 0
        const val PAGE_LOADED_PERCENT = 100
    }
}

/** Answers a page's file input with the files the holder chose, or none. */
internal typealias BrowserFileChooser = (WebChromeClient.FileChooserParams, (Array<Uri>?) -> Unit) -> Unit

/**
 * Reports page progress to [page] and opens the system file picker for a
 * page's file input through [chooseFiles]. The WebView keeps its default
 * single-window mode, so no other window opens.
 */
internal class BrowserChromeClient(
    private val page: BrowserPageState,
    private val chooseFiles: BrowserFileChooser,
) : WebChromeClient() {
    override fun onProgressChanged(
        view: WebView,
        newProgress: Int,
    ) {
        page.progressPercent =
            newProgress.coerceIn(BrowserPageState.PAGE_START_PERCENT, BrowserPageState.PAGE_LOADED_PERCENT)
    }

    override fun onShowFileChooser(
        webView: WebView,
        filePathCallback: ValueCallback<Array<Uri>>,
        fileChooserParams: FileChooserParams,
    ): Boolean {
        chooseFiles(fileChooserParams) { files -> filePathCallback.onReceiveValue(files) }
        return true
    }
}

/**
 * The system file picker for a page's file input. Every request is
 * answered once: with the files chosen, or with none when the holder
 * cancels, no picker exists, or a newer request replaces it.
 */
@Composable
internal fun rememberBrowserFileChooser(): BrowserFileChooser {
    val pending = remember { AtomicReference<((Array<Uri>?) -> Unit)?>(null) }
    val launcher =
        rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            pending
                .getAndSet(
                    null,
                )?.invoke(WebChromeClient.FileChooserParams.parseResult(result.resultCode, result.data))
        }
    return remember(launcher) {
        { params, answer ->
            pending.getAndSet(answer)?.invoke(null)
            try {
                launcher.launch(params.createIntent())
            } catch (_: ActivityNotFoundException) {
                pending.getAndSet(null)?.invoke(null)
            } catch (_: SecurityException) {
                pending.getAndSet(null)?.invoke(null)
            }
        }
    }
}

/**
 * The browser's own chrome, above the page and never scrolled away by it:
 * back, the security lock-up that names the site, the menu, and the way out.
 * The lock-up yields to the address entry while the holder types, the way a
 * browser's address bar does.
 */
@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun BrowserToolbar(
    page: BrowserPageState,
    signatureStatus: BrowserSignatureStatus,
    onNavigate: (String) -> Unit,
    onBack: () -> Unit,
    onForward: () -> Unit,
    onReload: () -> Unit,
    onClose: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var field by remember { mutableStateOf(TextFieldValue("")) }
    var editing by remember { mutableStateOf(false) }
    val focusManager = LocalFocusManager.current
    val addressFocus = remember { FocusRequester() }
    LaunchedEffect(page.url, editing) {
        if (!editing) field = TextFieldValue(page.url)
    }
    LaunchedEffect(editing) {
        if (editing) {
            // A tap on the address selects it whole, ready to replace.
            field = field.copy(selection = TextRange(0, field.text.length))
            addressFocus.requestFocus()
        }
    }
    val go: (String) -> Unit = { typed ->
        editing = false
        focusManager.clearFocus()
        onNavigate(typed)
    }
    val suggestions = if (editing) BrowserSessionHistory.process.suggestions(field.text) else emptyList()

    Column(modifier = modifier.fillMaxWidth()) {
        Surface(
            color = MaterialTheme.colorScheme.surface,
            shadowElevation = TOOLBAR_ELEVATION,
        ) {
            Column {
                Row(
                    modifier =
                        Modifier
                            .fillMaxWidth()
                            .statusBarsPadding()
                            .padding(horizontal = TOOLBAR_HORIZONTAL_PADDING, vertical = TOOLBAR_VERTICAL_PADDING),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(TOOLBAR_ITEM_SPACING),
                ) {
                    IconButton(
                        onClick = onBack,
                        enabled = page.canGoBack,
                        modifier = Modifier.testTag(UiAutomationIds.BROWSER_BACK_ACTION),
                    ) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.back),
                        )
                    }
                    if (editing) {
                        BrowserAddressEntry(
                            field = field,
                            onFieldChange = { field = it },
                            onGo = go,
                            onFocusChanged = { isFocused -> if (!isFocused) editing = false },
                            focusRequester = addressFocus,
                            modifier = Modifier.weight(ADDRESS_FIELD_WEIGHT),
                        )
                    } else {
                        BrowserAddressLockup(
                            url = page.url,
                            onStartEditing = { editing = true },
                            onReload = onReload,
                            modifier = Modifier.weight(ADDRESS_FIELD_WEIGHT),
                        )
                    }
                    BrowserMenu(
                        url = page.url,
                        canGoForward = page.canGoForward,
                        onForward = onForward,
                    )
                    IconButton(
                        onClick = onClose,
                        modifier = Modifier.testTag(UiAutomationIds.BROWSER_CLOSE_ACTION),
                    ) {
                        Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.close))
                    }
                }
                // The line keeps its height while the page loads, so the page
                // never moves when loading starts or ends.
                Box(
                    modifier =
                        Modifier
                            .fillMaxWidth()
                            .height(PROGRESS_HEIGHT),
                ) {
                    if (page.progressPercent < BrowserPageState.PAGE_LOADED_PERCENT) {
                        LinearProgressIndicator(
                            progress = { page.progressPercent.toFloat() / BrowserPageState.PAGE_LOADED_PERCENT },
                            modifier =
                                Modifier
                                    .fillMaxSize()
                                    .testTag(UiAutomationIds.BROWSER_PROGRESS),
                        )
                    }
                }
                BrowserStatus(signatureStatus)
            }
        }
        if (suggestions.isNotEmpty()) {
            BrowserSuggestions(suggestions = suggestions, onPick = go)
        }
    }
}

/** The address bar at rest: what site answers, and the page's place in it. */
@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun BrowserAddressLockup(
    url: String,
    onStartEditing: () -> Unit,
    onReload: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val address = BrowserAddress.of(url)
    val hint = stringResource(R.string.browser_address_hint)
    val hostStyle = SpanStyle(color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.Medium)
    val restStyle = SpanStyle(color = MaterialTheme.colorScheme.onSurfaceVariant)
    val hintStyle = SpanStyle(color = MaterialTheme.colorScheme.onSurface)
    val shown =
        if (address == null) {
            buildAnnotatedString { withStyle(hintStyle) { append(hint) } }
        } else {
            buildAnnotatedString {
                withStyle(hostStyle) { append(address.host) }
                withStyle(restStyle) { append(address.rest) }
            }
        }
    Surface(
        modifier =
            modifier
                .height(ADDRESS_BAR_HEIGHT)
                .testTag(UiAutomationIds.BROWSER_URL_FIELD)
                .clickable(role = Role.Button, onClick = onStartEditing),
        shape = RoundedCornerShape(ADDRESS_BAR_CORNER_RADIUS),
        color = MaterialTheme.colorScheme.surfaceVariant,
        // The field's own edge: it must read as the place to type, not as a label.
        border = BorderStroke(ADDRESS_BAR_BORDER_WIDTH, MaterialTheme.colorScheme.outline),
    ) {
        Row(
            modifier = Modifier.padding(start = ADDRESS_BAR_START_PADDING),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                Icons.Filled.Lock,
                contentDescription = stringResource(R.string.browser_secure),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(SECURITY_ICON_SIZE),
            )
            Text(
                text = shown,
                style = MaterialTheme.typography.bodyMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier =
                    Modifier
                        .weight(ADDRESS_TEXT_WEIGHT)
                        .padding(horizontal = ADDRESS_TEXT_PADDING),
            )
            IconButton(
                onClick = onReload,
                enabled = address != null,
                modifier =
                    Modifier
                        .size(ADDRESS_BAR_HEIGHT)
                        .testTag(UiAutomationIds.BROWSER_RELOAD_ACTION),
            ) {
                Icon(
                    Icons.Filled.Refresh,
                    contentDescription = stringResource(R.string.browser_reload),
                    modifier = Modifier.size(RELOAD_ICON_SIZE),
                )
            }
        }
    }
}

/** The address bar while the holder types: the whole address, selected, ready to replace. */
@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun BrowserAddressEntry(
    field: TextFieldValue,
    onFieldChange: (TextFieldValue) -> Unit,
    onGo: (String) -> Unit,
    onFocusChanged: (Boolean) -> Unit,
    focusRequester: FocusRequester,
    modifier: Modifier = Modifier,
) {
    // A field that has not held focus yet reports itself unfocused when it
    // enters composition; only leaving a focus it held ends the entry.
    var heldFocus by remember { mutableStateOf(false) }
    TextField(
        value = field,
        onValueChange = onFieldChange,
        modifier =
            modifier
                .focusRequester(focusRequester)
                .onFocusChanged { state ->
                    if (state.isFocused) {
                        heldFocus = true
                    } else if (heldFocus) {
                        onFocusChanged(false)
                    }
                }.testTag(UiAutomationIds.BROWSER_URL_FIELD),
        singleLine = true,
        placeholder = { Text(stringResource(R.string.browser_address_hint)) },
        shape = RoundedCornerShape(ADDRESS_BAR_CORNER_RADIUS),
        colors =
            TextFieldDefaults.colors(
                focusedContainerColor = MaterialTheme.colorScheme.surfaceVariant,
                unfocusedContainerColor = MaterialTheme.colorScheme.surfaceVariant,
                focusedIndicatorColor = Color.Transparent,
                unfocusedIndicatorColor = Color.Transparent,
            ),
        trailingIcon = {
            IconButton(
                onClick = { onGo(field.text) },
                modifier = Modifier.testTag(UiAutomationIds.BROWSER_GO_ACTION),
            ) {
                Text(stringResource(R.string.browser_go))
            }
        },
        keyboardOptions =
            KeyboardOptions(
                autoCorrectEnabled = false,
                keyboardType = KeyboardType.Uri,
                imeAction = ImeAction.Go,
            ),
        keyboardActions = KeyboardActions(onGo = { onGo(field.text) }),
    )
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun BrowserSuggestions(
    suggestions: List<String>,
    onPick: (String) -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = MaterialTheme.colorScheme.surface,
        shadowElevation = TOOLBAR_ELEVATION,
    ) {
        Column(modifier = Modifier.padding(vertical = SUGGESTION_LIST_PADDING)) {
            suggestions.forEach { address ->
                Text(
                    text = BrowserSessionHistory.readable(address),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier =
                        Modifier
                            .fillMaxWidth()
                            .clickable(role = Role.Button) { onPick(address) }
                            .padding(horizontal = SUGGESTION_HORIZONTAL_PADDING, vertical = SUGGESTION_VERTICAL_PADDING)
                            .testTag(UiAutomationIds.BROWSER_SUGGESTION),
                )
            }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun BrowserMenu(
    url: String,
    canGoForward: Boolean,
    onForward: () -> Unit,
) {
    val context = LocalContext.current
    var expanded by remember { mutableStateOf(false) }
    val hasPage = url.isNotEmpty()
    IconButton(
        onClick = { expanded = true },
        enabled = hasPage,
        modifier = Modifier.testTag(UiAutomationIds.BROWSER_MENU_ACTION),
    ) {
        Icon(Icons.Filled.MoreVert, contentDescription = stringResource(R.string.browser_more))
    }
    DropdownMenu(
        expanded = expanded,
        onDismissRequest = { expanded = false },
        // The menu is its own window; its tags reach UI automation only when it says so.
        modifier = Modifier.semantics { testTagsAsResourceId = true },
    ) {
        DropdownMenuItem(
            text = { Text(stringResource(R.string.browser_forward)) },
            onClick = {
                expanded = false
                onForward()
            },
            enabled = canGoForward,
            modifier = Modifier.testTag(UiAutomationIds.BROWSER_FORWARD_ACTION),
        )
        DropdownMenuItem(
            text = { Text(stringResource(R.string.browser_copy_link)) },
            onClick = {
                expanded = false
                copyLink(context, url)
            },
            modifier = Modifier.testTag(UiAutomationIds.BROWSER_COPY_LINK_ACTION),
        )
        DropdownMenuItem(
            text = { Text(stringResource(R.string.browser_share)) },
            onClick = {
                expanded = false
                startOrIgnore(
                    context,
                    Intent.createChooser(
                        Intent(Intent.ACTION_SEND).setType(PLAIN_TEXT).putExtra(Intent.EXTRA_TEXT, url),
                        null,
                    ),
                )
            },
            modifier = Modifier.testTag(UiAutomationIds.BROWSER_SHARE_ACTION),
        )
        DropdownMenuItem(
            // The link alone opens there; this browser's session stays here.
            text = { Text(stringResource(R.string.browser_open_external)) },
            onClick = {
                expanded = false
                startOrIgnore(context, Intent(Intent.ACTION_VIEW, url.toUri()))
            },
            modifier = Modifier.testTag(UiAutomationIds.BROWSER_OPEN_EXTERNAL_ACTION),
        )
    }
}

private fun copyLink(
    context: Context,
    url: String,
) {
    context
        .getSystemService(ClipboardManager::class.java)
        ?.setPrimaryClip(ClipData.newPlainText(context.getString(R.string.browser_link), url))
}

private fun startOrIgnore(
    context: Context,
    intent: Intent,
) {
    try {
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        // No app takes it; the menu item then does nothing.
    } catch (_: SecurityException) {
        // The app that would take it refuses this caller; likewise nothing.
    }
}

private const val PLAIN_TEXT = "text/plain"
private const val ADDRESS_FIELD_WEIGHT = 1F
private const val ADDRESS_TEXT_WEIGHT = 1F
private val PROGRESS_HEIGHT = 2.dp
private val TOOLBAR_HORIZONTAL_PADDING = 4.dp
private val TOOLBAR_VERTICAL_PADDING = 4.dp
private val TOOLBAR_ITEM_SPACING = 2.dp
private val TOOLBAR_ELEVATION = 3.dp
private val ADDRESS_BAR_HEIGHT = 44.dp
private val ADDRESS_BAR_CORNER_RADIUS = 22.dp
private val ADDRESS_BAR_START_PADDING = 12.dp
private val ADDRESS_BAR_BORDER_WIDTH = 1.dp
private val ADDRESS_TEXT_PADDING = 8.dp
private val SECURITY_ICON_SIZE = 14.dp
private val RELOAD_ICON_SIZE = 18.dp
private val SUGGESTION_LIST_PADDING = 8.dp
private val SUGGESTION_HORIZONTAL_PADDING = 20.dp
private val SUGGESTION_VERTICAL_PADDING = 12.dp
