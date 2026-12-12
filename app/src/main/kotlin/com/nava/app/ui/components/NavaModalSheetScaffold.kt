package com.nava.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.dialog
import androidx.compose.ui.semantics.dismiss
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.nava.app.ui.theme.NavaThemeExtras

/**
 * Shared modal bottom-sheet scaffold for transparent overlay activities
 * (`NavaAssistantSheetActivity`, `NavaShareSheetActivity`).
 *
 * Accessibility guarantees (WCAG 2.2 SC 4.1.2, Technique G108):
 * - Exposes `dialog()`, `paneTitle`, and `dismiss` semantics on the bottom-aligned sheet [Surface].
 * - Dismisses on `Key.Escape` via [onPreviewKeyEvent].
 * - Labels the dimmed backdrop scrim with [dismissLabel] for both `contentDescription` and
 *   `onClickLabel`.
 * - Consumes taps inside the sheet [Surface] via non-semantic [pointerInput] so touches inside
 *   the sheet do not fall through to the scrim or expose an unlabeled button role.
 */
@Composable
fun NavaModalSheetScaffold(
    sheetTitle: String,
    dismissLabel: String,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit
) {
    val colors = NavaThemeExtras.colors
    val scrimInteraction = remember { MutableInteractionSource() }
    val latestOnDismiss by rememberUpdatedState(onDismiss)

    Box(
        modifier = modifier
            .fillMaxSize()
            .onPreviewKeyEvent { keyEvent ->
                if (keyEvent.type == KeyEventType.KeyUp && keyEvent.key == Key.Escape) {
                    latestOnDismiss()
                    true
                } else {
                    false
                }
            },
        contentAlignment = Alignment.BottomCenter
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = 0.50f))
                .semantics {
                    contentDescription = dismissLabel
                }
                .clickable(
                    interactionSource = scrimInteraction,
                    indication = null,
                    onClickLabel = dismissLabel,
                    onClick = { latestOnDismiss() }
                )
        )

        Surface(
            shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
            color = colors.surfaceCard,
            contentColor = colors.inkPrimary,
            border = BorderStroke(1.dp, colors.borderStone),
            modifier = Modifier
                .fillMaxWidth()
                .imePadding()
                .semantics {
                    dialog()
                    paneTitle = sheetTitle
                    dismiss(label = dismissLabel) {
                        latestOnDismiss()
                        true
                    }
                }
                .pointerInput(Unit) {
                    detectTapGestures { /* Consume taps inside sheet without button semantics. */ }
                },
            content = content
        )
    }
}
