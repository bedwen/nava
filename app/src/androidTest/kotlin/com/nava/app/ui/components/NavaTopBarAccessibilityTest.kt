package com.nava.app.ui.components

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.nava.app.R
import com.nava.app.ui.theme.NavaTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented Compose semantics test suite for [NavaTopBar]'s Ready status pill.
 *
 * Verifies WCAG 2.2 SC 2.5.3 (Label in Name), SC 4.1.2 (Name, Role, Value), and
 * click handling in both LTR and RTL layout directions.
 */
@RunWith(AndroidJUnit4::class)
class NavaTopBarAccessibilityTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun statusPill_exposesButtonRoleLabelInNameAndTogglesHudState_ltrAndRtl() {
        val readyLabel = context.getString(R.string.topbar_status_ready)
        val hudToggleDesc = context.getString(R.string.topbar_hud_toggle)
        val expectedContentDescription = "$readyLabel, $hudToggleDesc"

        for (forceRtl in listOf(false, true)) {
            var clickCount = 0

            composeTestRule.setContent {
                NavaTheme(forceRtlOverride = forceRtl) {
                    var isHudVisible by remember { mutableStateOf(false) }
                    NavaTopBar(
                        showBackButton = false,
                        isDarkTheme = false,
                        hasPendingConfirmations = false,
                        isSettingsActive = false,
                        onBackClick = {},
                        onNotificationsClick = {},
                        onToggleTheme = {},
                        onSettingsClick = {},
                        onStatusPillClick = {
                            clickCount += 1
                            isHudVisible = !isHudVisible
                        },
                        isHudVisible = isHudVisible
                    )
                }
            }

            val statusPill = composeTestRule.onNodeWithContentDescription(expectedContentDescription)
            statusPill
                .assertIsDisplayed()
                .assertHasClickAction()
                .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button))
                .assert(
                    SemanticsMatcher.expectValue(
                        SemanticsProperties.ContentDescription,
                        listOf(expectedContentDescription)
                    )
                )
                .assert(
                    SemanticsMatcher.expectValue(
                        SemanticsProperties.ToggleableState,
                        ToggleableState.Off
                    )
                )

            val actualDescriptions = statusPill.fetchSemanticsNode()
                .config[SemanticsProperties.ContentDescription]
            assertTrue(
                "Accessible name must begin with visible localized Ready label (rtl=$forceRtl)",
                actualDescriptions.first().startsWith(readyLabel)
            )

            statusPill.performClick()
            composeTestRule.waitForIdle()

            assertEquals("Expected first click to invoke onStatusPillClick (rtl=$forceRtl)", 1, clickCount)
            statusPill.assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ToggleableState,
                    ToggleableState.On
                )
            )

            statusPill.performClick()
            composeTestRule.waitForIdle()

            assertEquals("Expected second click to invoke onStatusPillClick (rtl=$forceRtl)", 2, clickCount)
            statusPill.assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ToggleableState,
                    ToggleableState.Off
                )
            )
        }
    }

    @Test
    fun statusPill_defaultsToToggleableStateOffWhenIsHudVisibleOmitted() {
        val readyLabel = context.getString(R.string.topbar_status_ready)
        val hudToggleDesc = context.getString(R.string.topbar_hud_toggle)
        val expectedContentDescription = "$readyLabel, $hudToggleDesc"

        composeTestRule.setContent {
            NavaTheme {
                NavaTopBar(
                    showBackButton = false,
                    isDarkTheme = false,
                    hasPendingConfirmations = false,
                    isSettingsActive = false,
                    onBackClick = {},
                    onNotificationsClick = {},
                    onToggleTheme = {},
                    onSettingsClick = {},
                    onStatusPillClick = {}
                )
            }
        }

        composeTestRule.onNodeWithContentDescription(expectedContentDescription)
            .assertIsDisplayed()
            .assertHasClickAction()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button))
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ToggleableState,
                    ToggleableState.Off
                )
            )
    }
}
