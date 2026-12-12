package com.nava.app.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.nava.app.R
import com.nava.app.ui.theme.NavaTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Compose UI semantics verification suite for shared accessible Nava controls.
 *
 * Verifies [SemanticsProperties.SelectableGroup], [SemanticsProperties.Selected],
 * [SemanticsProperties.ToggleableState], [SemanticsProperties.Role], and
 * [SemanticsProperties.StateDescription] across all five shared components.
 */
@RunWith(AndroidJUnit4::class)
class NavaAccessibleControlsSemanticsTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    @Test
    fun segmentedControlRow_exposesSelectableGroupTabRoleAndSelectedState() {
        composeTestRule.setContent {
            NavaTheme {
                var selected by remember { mutableStateOf("work") }
                NavaSegmentedControl(
                    options = listOf(
                        NavaSegmentOption("work", "Work"),
                        NavaSegmentOption("chat", "Chat")
                    ),
                    selectedValue = selected,
                    onSelect = { selected = it },
                    role = Role.Tab,
                    modifier = Modifier.testTag("mode_tabs")
                )
            }
        }

        composeTestRule.onNodeWithTag("mode_tabs")
            .assert(SemanticsMatcher.keyIsDefined(SemanticsProperties.SelectableGroup))

        composeTestRule.onNodeWithText("Work")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, true))

        composeTestRule.onNodeWithText("Chat")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, false))

        composeTestRule.onNodeWithText("Chat").performClick()

        composeTestRule.onNodeWithText("Work")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, false))
        composeTestRule.onNodeWithText("Chat")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, true))
    }

    @Test
    fun segmentedControlFlowRow_exposesSelectableGroupRadioRoleAndSelectedState() {
        composeTestRule.setContent {
            NavaTheme {
                var selected by remember { mutableStateOf("e2b") }
                NavaSegmentedControl(
                    options = listOf(
                        NavaSegmentOption("e2b", "gemma-4-e2b"),
                        NavaSegmentOption("e4b", "gemma-4-e4b")
                    ),
                    selectedValue = selected,
                    onSelect = { selected = it },
                    role = Role.RadioButton,
                    useFlowLayout = true,
                    modifier = Modifier.testTag("model_chips")
                )
            }
        }

        composeTestRule.onNodeWithTag("model_chips")
            .assert(SemanticsMatcher.keyIsDefined(SemanticsProperties.SelectableGroup))

        composeTestRule.onNodeWithText("gemma-4-e2b")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.RadioButton))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, true))

        composeTestRule.onNodeWithText("gemma-4-e4b")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.RadioButton))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, false))

        composeTestRule.onNodeWithText("gemma-4-e4b").performClick()

        composeTestRule.onNodeWithText("gemma-4-e4b")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, true))
    }

    @Test
    fun radioRow_exposesRadioRoleSelectedStateAndGroupParent() {
        composeTestRule.setContent {
            NavaTheme {
                var selectedTag by remember { mutableStateOf("en") }
                Column(
                    modifier = Modifier
                        .selectableGroup()
                        .testTag("language_group")
                ) {
                    NavaRadioRow(
                        title = "English",
                        subtitle = "en",
                        selected = selectedTag == "en",
                        onClick = { selectedTag = "en" }
                    )
                    NavaRadioRow(
                        title = "Turkish",
                        subtitle = "tr",
                        selected = selectedTag == "tr",
                        onClick = { selectedTag = "tr" }
                    )
                }
            }
        }

        composeTestRule.onNodeWithTag("language_group")
            .assert(SemanticsMatcher.keyIsDefined(SemanticsProperties.SelectableGroup))

        composeTestRule.onNodeWithText("English")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.RadioButton))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, true))

        composeTestRule.onNodeWithText("Turkish")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.RadioButton))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, false))

        composeTestRule.onNodeWithText("Turkish").performClick()

        composeTestRule.onNodeWithText("English")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, false))
        composeTestRule.onNodeWithText("Turkish")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, true))
    }

    @Test
    fun switchRow_mergesLabelAndSwitchIntoSingleToggleableSwitchControl() {
        composeTestRule.setContent {
            NavaTheme {
                var checked by remember { mutableStateOf(false) }
                NavaSwitchRow(
                    title = "Morning Briefing",
                    subtitle = "Daily summary",
                    checked = checked,
                    onCheckedChange = { checked = it }
                )
            }
        }

        composeTestRule.onAllNodes(
            SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Switch)
        ).assertCountEquals(1)

        composeTestRule.onNodeWithText("Morning Briefing")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Switch))
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ToggleableState,
                    ToggleableState.Off
                )
            )

        composeTestRule.onNodeWithText("Morning Briefing").performClick()

        composeTestRule.onNodeWithText("Morning Briefing")
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ToggleableState,
                    ToggleableState.On
                )
            )
    }

    @Test
    fun switchRowWithTrailingAction_keepsTrailingButtonSeparatelyFocusable() {
        var deleteClicks = 0
        composeTestRule.setContent {
            NavaTheme {
                var checked by remember { mutableStateOf(true) }
                NavaSwitchRow(
                    title = "Urgent Mail Watcher",
                    subtitle = "boss@example.com",
                    checked = checked,
                    onCheckedChange = { checked = it },
                    trailingAction = {
                        TextButton(onClick = { deleteClicks += 1 }) {
                            Text("Delete")
                        }
                    }
                )
            }
        }

        composeTestRule.onNodeWithText("Urgent Mail Watcher")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Switch))
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ToggleableState,
                    ToggleableState.On
                )
            )

        composeTestRule.onNodeWithText("Delete")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button))
            .performClick()

        assertEquals(1, deleteClicks)
        composeTestRule.onNodeWithText("Urgent Mail Watcher")
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ToggleableState,
                    ToggleableState.On
                )
            )
    }

    @Test
    fun togglePill_exposesCheckboxRoleAndToggleableState() {
        composeTestRule.setContent {
            NavaTheme {
                var allowed by remember { mutableStateOf(false) }
                NavaTogglePill(
                    label = "Notif",
                    checked = allowed,
                    onCheckedChange = { allowed = it }
                )
            }
        }

        composeTestRule.onNodeWithText("Notif")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Checkbox))
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ToggleableState,
                    ToggleableState.Off
                )
            )

        composeTestRule.onNodeWithText("Notif").performClick()

        composeTestRule.onNodeWithText("Notif")
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ToggleableState,
                    ToggleableState.On
                )
            )
    }

    @Test
    fun togglePillWithAccessibleLabel_exposesStableContentDescriptionWhenCheckedAndUnchecked() {
        composeTestRule.setContent {
            NavaTheme {
                var showOnlyPermitted by remember { mutableStateOf(false) }
                NavaTogglePill(
                    label = if (showOnlyPermitted) "Permitted" else "All",
                    accessibleLabel = "Permitted",
                    checked = showOnlyPermitted,
                    onCheckedChange = { showOnlyPermitted = it }
                )
            }
        }

        composeTestRule.onNodeWithContentDescription("Permitted")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Checkbox))
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ContentDescription,
                    listOf("Permitted")
                )
            )
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ToggleableState,
                    ToggleableState.Off
                )
            )
        composeTestRule.onAllNodesWithText("All").assertCountEquals(0)

        composeTestRule.onNodeWithContentDescription("Permitted").performClick()

        composeTestRule.onNodeWithContentDescription("Permitted")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Checkbox))
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ContentDescription,
                    listOf("Permitted")
                )
            )
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.ToggleableState,
                    ToggleableState.On
                )
            )
        composeTestRule.onAllNodesWithText("Permitted").assertCountEquals(0)
    }

    @Test
    fun expandableHeader_exposesButtonRoleLocalizedStateDescriptionAndHidesPlusMinus() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val collapsedLabel = context.getString(R.string.a11y_state_collapsed)
        val expandedLabel = context.getString(R.string.a11y_state_expanded)

        composeTestRule.setContent {
            NavaTheme {
                var expanded by remember { mutableStateOf(false) }
                NavaExpandableHeader(
                    title = "Technical models",
                    expanded = expanded,
                    onToggle = { expanded = !expanded }
                )
            }
        }

        composeTestRule.onNodeWithText("Technical models")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button))
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.StateDescription,
                    collapsedLabel
                )
            )
        composeTestRule.onAllNodesWithText("+").assertCountEquals(0)
        composeTestRule.onAllNodesWithText("-").assertCountEquals(0)

        composeTestRule.onNodeWithText("Technical models").performClick()

        composeTestRule.onNodeWithText("Technical models")
            .assert(
                SemanticsMatcher.expectValue(
                    SemanticsProperties.StateDescription,
                    expandedLabel
                )
            )
        composeTestRule.onAllNodesWithText("+").assertCountEquals(0)
        composeTestRule.onAllNodesWithText("-").assertCountEquals(0)
    }
}
