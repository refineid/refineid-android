// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.ui

import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import fi.refineid.android.browser.BrowserSignatureStatus
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The address bar is a field from the start: a tap focuses it, typed text
 * stays, and the keyboard's Go action hands the address to navigation.
 */
@RunWith(AndroidJUnit4::class)
internal class BrowserToolbarTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun theAddressBarTakesTypedTextAndTheGoActionNavigates() {
        var navigated: String? = null
        composeRule.setContent {
            RefineIdTheme {
                BrowserToolbar(
                    page = BrowserPageState(),
                    signatureStatus = BrowserSignatureStatus.IDLE,
                    onNavigate = { navigated = it },
                    onBack = {},
                    onForward = {},
                    onReload = {},
                    onClose = {},
                )
            }
        }

        val address = composeRule.onNodeWithTag(UiAutomationIds.BROWSER_URL_FIELD)
        address.performClick().assertIsFocused()
        address.performTextInput(TYPED_ADDRESS)
        address.assertTextContains(TYPED_ADDRESS)
        address.performImeAction()

        assertEquals(TYPED_ADDRESS, navigated)
    }

    private companion object {
        const val TYPED_ADDRESS = "example.fi"
    }
}
