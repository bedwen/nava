package com.nava.app.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.click
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.requestFocus
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.nava.app.ui.theme.NavaTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented Compose accessibility tests for [NavaModalSheetScaffold] verifying WCAG 2.2
 * SC 4.1.2 (Name, Role, Value) dialog semantics, dismiss action, Escape key handling, and
 * non-semantic tap consumption on the sheet Surface.
 */
@RunWith(AndroidJUnit4::class)
class NavaModalSheetScaffoldTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    @Test
    fun modalSheetScaffold_exposesDialogPaneTitleDismissActionAndNoUnlabeledSurfaceClick() {
        for (forceRtl in listOf(false, true)) {
            var dismissCount = 0
            val title = "Nava Assistant"
            val dismissLabel = "Cancel"

            composeTestRule.setContent {
                NavaTheme(forceRtlOverride = forceRtl) {
                    NavaModalSheetScaffold(
                        sheetTitle = title,
                        dismissLabel = dismissLabel,
                        onDismiss = { dismissCount++ }
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(20.dp)
                        ) {
                            Text(text = "Sheet body")
                        }
                    }
                }
            }

            val dialogNode = composeTestRule.onNode(
                SemanticsMatcher.keyIsDefined(SemanticsProperties.IsDialog)
            )
            dialogNode.assertIsDisplayed()
            dialogNode.assert(SemanticsMatcher.expectValue(SemanticsProperties.PaneTitle, title))
            dialogNode.assert(SemanticsMatcher.keyIsDefined(SemanticsActions.Dismiss))
            dialogNode.assert(SemanticsMatcher.keyNotDefined(SemanticsActions.OnClick))

            dialogNode.performSemanticsAction(SemanticsActions.Dismiss)
            composeTestRule.waitForIdle()
            assertEquals("Expected Dismiss semantics action to dismiss sheet (rtl=$forceRtl)", 1, dismissCount)
        }
    }

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun modalSheetScaffold_escapeKeyDismissesSheet() {
        var dismissCount = 0

        composeTestRule.setContent {
            NavaTheme {
                NavaModalSheetScaffold(
                    sheetTitle = "Share to Nava",
                    dismissLabel = "Cancel",
                    onDismiss = { dismissCount++ }
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(20.dp)
                    ) {
                        TextButton(onClick = {}) {
                            Text(text = "Action")
                        }
                    }
                }
            }
        }

        val actionButton = composeTestRule.onNodeWithText("Action")
        actionButton.requestFocus()
        composeTestRule.waitForIdle()

        actionButton.performKeyInput { pressKey(Key.Escape) }
        composeTestRule.waitForIdle()
        assertEquals("Expected Escape key to dismiss modal sheet", 1, dismissCount)
    }

    @Test
    fun modalSheetScaffold_scrimDismissesAndSheetSurfaceSwallowsTapsWithoutDismissing() {
        var dismissCount = 0
        val dismissLabel = "Cancel"

        composeTestRule.setContent {
            NavaTheme {
                NavaModalSheetScaffold(
                    sheetTitle = "Nava Assistant",
                    dismissLabel = dismissLabel,
                    onDismiss = { dismissCount++ }
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(20.dp)
                    ) {
                        Text(text = "Sheet body")
                    }
                }
            }
        }

        // Tapping inside the sheet must not fall through to the backdrop scrim.
        composeTestRule.onNodeWithText("Sheet body").performTouchInput { click() }
        composeTestRule.waitForIdle()
        assertEquals("Tapping inside sheet Surface must not dismiss sheet", 0, dismissCount)

        // Backdrop scrim must carry dismissLabel as both contentDescription and onClickLabel.
        val scrimNode = composeTestRule.onNode(
            hasContentDescription(dismissLabel) and hasClickAction()
        )
        scrimNode.assert(
            SemanticsMatcher("OnClick label equals '$dismissLabel'") { node ->
                node.config.getOrNull(SemanticsActions.OnClick)?.label == dismissLabel
            }
        )
        scrimNode.performClick()
        composeTestRule.waitForIdle()
        assertEquals("Clicking labeled scrim must dismiss sheet", 1, dismissCount)
    }
}
