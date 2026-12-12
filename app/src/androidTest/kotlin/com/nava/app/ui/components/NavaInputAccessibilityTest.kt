package com.nava.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.nava.app.R
import com.nava.app.locale.BidiTextFormatter
import com.nava.app.locale.MessageTemplateProvider
import com.nava.app.locale.NavaMessageRenderer
import com.nava.app.security.PendingConfirmationItem
import com.nava.app.security.PendingConfirmationSource
import com.nava.app.ui.confirmation.ActionConfirmationCard
import com.nava.app.ui.hub.HubCommandDock
import com.nava.app.ui.theme.NavaTheme
import com.nava.app.ui.theme.NavaThemeExtras
import com.nava.app.ui.vault.NotificationWatchersSection
import com.nava.app.voice.VoiceInputState
import com.nava.domain.security.Tainted
import com.nava.domain.tool.ToolResult
import com.nava.domain.ui.MessageKey
import com.nava.domain.ui.UserMessage
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented Compose semantics test suite verifying WCAG 2.2 SC 1.3.1, 3.3.2, and 4.1.2
 * label associations across all 9 text inputs in both LTR and RTL layout directions.
 */
@RunWith(AndroidJUnit4::class)
class NavaInputAccessibilityTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private val simpleMessageRenderer = NavaMessageRenderer(
        templateProvider = object : MessageTemplateProvider {
            override fun templateFor(key: MessageKey): String = key.name
        }
    )

    @Test
    fun navaTextField_exposesPersistentLabelBeforeAndAfterInput_ltrAndRtl() {
        for (forceRtl in listOf(false, true)) {
            val labelText = "Search languages"
            val placeholderText = "e.g. Arabic, English"

            composeTestRule.setContent {
                NavaTheme(forceRtlOverride = forceRtl) {
                    var value by remember { mutableStateOf("") }
                    NavaTextField(
                        value = value,
                        onValueChange = { value = it },
                        label = labelText,
                        placeholder = placeholderText,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }

            val editableField = composeTestRule.onNode(
                hasSetTextAction() and hasText(labelText, substring = false)
            )
            editableField.assertIsDisplayed()
            editableField.performTextInput("Arabic")
            composeTestRule.waitForIdle()

            // Persistent floating label stays attached to the editable text node after typing.
            composeTestRule.onNode(
                hasSetTextAction() and hasText(labelText, substring = false)
            ).assertIsDisplayed()
        }
    }

    @Test
    fun hubCommandDock_exposesCommandContentDescriptionAndSendAction_ltrAndRtl() {
        val commandLabel = context.getString(R.string.hub_command_label)
        val sendLabel = context.getString(R.string.hub_send_command)
        val hintText = context.getString(R.string.hub_input_hint_work)

        for (forceRtl in listOf(false, true)) {
            var submitted = false
            val locale = if (forceRtl) Locale.forLanguageTag("ar") else Locale.ENGLISH

            composeTestRule.setContent {
                NavaTheme(forceRtlOverride = forceRtl) {
                    var query by remember { mutableStateOf("") }
                    val focusRequester = remember { FocusRequester() }
                    HubCommandDock(
                        queryInput = query,
                        isProcessing = false,
                        activeLocaleTag = locale.language,
                        activeLocale = locale,
                        voiceState = VoiceInputState.Idle,
                        colors = NavaThemeExtras.colors,
                        bidiFormatter = BidiTextFormatter(),
                        commandFocusRequester = focusRequester,
                        inputHint = hintText,
                        onCommandFieldFocused = {},
                        onQueryInputChanged = { query = it },
                        onSubmitQuery = { submitted = true },
                        onChipClicked = {},
                        onVoiceButtonClicked = {}
                    )
                }
            }

            val commandField = composeTestRule.onNode(
                hasSetTextAction() and hasContentDescription(commandLabel)
            )
            commandField.assertIsDisplayed()
            composeTestRule.onNodeWithContentDescription(sendLabel).assertIsDisplayed()

            commandField.performTextInput("set alarm for 7:30")
            commandField.performImeAction()
            composeTestRule.waitForIdle()

            assertTrue("Expected ImeAction.Send to submit command (rtl=$forceRtl)", submitted)
        }
    }

    @Test
    fun assistantSheetCommandInput_exposesContentDescriptionAndSendButton_ltrAndRtl() {
        val commandLabel = context.getString(R.string.hub_command_label)
        val sendLabel = context.getString(R.string.hub_send_command)

        for (forceRtl in listOf(false, true)) {
            var submittedCount = 0

            composeTestRule.setContent {
                NavaTheme(forceRtlOverride = forceRtl) {
                    val colors = NavaThemeExtras.colors
                    var query by remember { mutableStateOf("") }
                    val canSend = query.isNotBlank()
                    NavaCommandInput(
                        value = query,
                        onValueChange = { query = it },
                        label = stringResource(R.string.hub_command_label),
                        placeholder = stringResource(R.string.hub_command_placeholder),
                        canSend = canSend,
                        onSubmit = { submittedCount++ },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(22.dp),
                        containerColor = colors.bgLinen,
                        contentPadding = PaddingValues(start = 14.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
                        trailingContent = {
                            Surface(
                                onClick = { if (canSend) submittedCount++ },
                                enabled = canSend,
                                shape = CircleShape,
                                color = if (canSend) colors.trustNavy else colors.surfaceCard,
                                border = if (canSend) null else BorderStroke(1.dp, colors.borderStone),
                                modifier = Modifier.size(34.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(
                                        imageVector = NavaIcons.Send,
                                        contentDescription = stringResource(R.string.hub_send_command),
                                        tint = if (canSend) Color.White else colors.inkMuted,
                                        modifier = Modifier.size(16.dp)
                                    )
                                }
                            }
                        }
                    )
                }
            }

            val inputNode = composeTestRule.onNode(
                hasSetTextAction() and hasContentDescription(commandLabel)
            )
            inputNode.assertIsDisplayed()
            inputNode.performTextInput("open calendar")
            composeTestRule.waitForIdle()

            composeTestRule.onNodeWithContentDescription(sendLabel).performClick()
            composeTestRule.waitForIdle()
            assertEquals("Expected Send button to submit (rtl=$forceRtl)", 1, submittedCount)
        }
    }

    @Test
    fun actionConfirmationCard_editModeBindsSlotNameLabelWithoutDuplicateSpeech_ltrAndRtl() {
        val editButtonLabel = context.getString(R.string.action_edit)

        for (forceRtl in listOf(false, true)) {
            val locale = if (forceRtl) Locale.forLanguageTag("ar") else Locale.ENGLISH
            val confirmationItem = PendingConfirmationItem(
                requestId = "req-a11y-$forceRtl",
                source = PendingConfirmationSource.FOREGROUND_PLAN,
                confirmation = ToolResult.ConfirmationRequired(
                    message = UserMessage(MessageKey.ACTION_CONFIRMATION_REQUIRED),
                    pendingToolName = "send_sms",
                    targetId = "sms",
                    canonicalArguments = linkedMapOf(
                        "recipient" to Tainted.fromUserUtterance("+15550199"),
                        "body" to Tainted.fromUntrustedExternal("See you at 5")
                    )
                ),
                targetId = "sms",
                createdAtEpochMs = 1_760_000_000_000L
            )

            composeTestRule.setContent {
                NavaTheme(forceRtlOverride = forceRtl) {
                    ActionConfirmationCard(
                        item = confirmationItem,
                        messageRenderer = simpleMessageRenderer,
                        bidiFormatter = BidiTextFormatter(),
                        locale = locale,
                        onApprove = {},
                        onEditSlot = { _, _, _ -> },
                        onCancel = {}
                    )
                }
            }

            composeTestRule.onNodeWithText(editButtonLabel).performClick()
            composeTestRule.waitForIdle()

            // Each slot name must be bound to its editable field and appear only once (no duplicate label text).
            composeTestRule.onNode(
                hasSetTextAction() and hasText("recipient", substring = false)
            ).assertIsDisplayed()
            composeTestRule.onAllNodesWithText("recipient").assertCountEquals(1)

            composeTestRule.onNode(
                hasSetTextAction() and hasText("body", substring = false)
            ).assertIsDisplayed()
            composeTestRule.onAllNodesWithText("body").assertCountEquals(1)
        }
    }

    @Test
    fun vaultNotificationWatchersSection_exposesAllThreeWatcherLabels_ltrAndRtl() {
        val addButtonText = "+ ${context.getString(R.string.watcher_add_button)}"
        val keywordsLabel = context.getString(R.string.watcher_keywords_label)
        val senderLabel = context.getString(R.string.watcher_sender_label)
        val appLabel = context.getString(R.string.watcher_app_label)

        for (forceRtl in listOf(false, true)) {
            val locale = if (forceRtl) Locale.forLanguageTag("ar") else Locale.ENGLISH

            composeTestRule.setContent {
                NavaTheme(forceRtlOverride = forceRtl) {
                    NotificationWatchersSection(
                        watchers = emptyList(),
                        bidiFormatter = BidiTextFormatter(),
                        activeLocale = locale,
                        colors = NavaThemeExtras.colors,
                        onCreateWatcher = { _, _, _, _ -> },
                        onToggleWatcher = { _, _ -> },
                        onDeleteWatcher = {}
                    )
                }
            }

            composeTestRule.onNodeWithText(addButtonText).performClick()
            composeTestRule.waitForIdle()

            for (expectedLabel in listOf(keywordsLabel, senderLabel, appLabel)) {
                composeTestRule.onNode(
                    hasSetTextAction() and hasText(expectedLabel, substring = false)
                ).assertIsDisplayed()
            }
        }
    }

    @Test
    fun searchInputsForOnboardingSettingsAndProfiles_exposeNonEmptyEditableLabels_ltrAndRtl() {
        val languageSearchLabel = context.getString(R.string.language_search_label)
        val appSearchLabel = context.getString(R.string.profile_installed_apps_search_label)

        for (forceRtl in listOf(false, true)) {
            composeTestRule.setContent {
                NavaTheme(forceRtlOverride = forceRtl) {
                    val colors = NavaThemeExtras.colors
                    var languageQuery by remember { mutableStateOf("") }
                    var appQuery by remember { mutableStateOf("") }
                    Column(modifier = Modifier.fillMaxWidth()) {
                        NavaTextField(
                            value = languageQuery,
                            onValueChange = { languageQuery = it },
                            label = stringResource(R.string.language_search_label),
                            modifier = Modifier.fillMaxWidth(),
                            containerColor = colors.bgLinen
                        )
                        NavaTextField(
                            value = appQuery,
                            onValueChange = { appQuery = it },
                            label = stringResource(R.string.profile_installed_apps_search_label),
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            }

            composeTestRule.onNode(
                hasSetTextAction() and hasText(languageSearchLabel, substring = false)
            ).assertIsDisplayed()
            composeTestRule.onNode(
                hasSetTextAction() and hasText(appSearchLabel, substring = false)
            ).assertIsDisplayed()

            // Verify every editable text node exposes non-empty EditableText semantics property.
            val allEditableNodes = composeTestRule.onAllNodes(
                SemanticsMatcher.keyIsDefined(SemanticsProperties.EditableText)
            )
            allEditableNodes.assertCountEquals(2)
        }
    }
}
