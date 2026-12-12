package com.nava.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.nava.app.ui.theme.NavaThemeExtras

/**
 * Shared accessible pill-dock command input for Nava's Hub and Assistant Sheet.
 *
 * Wraps [BasicTextField] inside Nava's compact pill chrome while requiring a non-nullable
 * [label] applied via `Modifier.semantics { contentDescription = label }` (Compose equivalent
 * of WCAG Technique ARIA6) and preserving both [ImeAction.Send] and hardware Enter submission.
 */
@Composable
fun NavaCommandInput(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String,
    canSend: Boolean,
    onSubmit: () -> Unit,
    modifier: Modifier = Modifier,
    inputModifier: Modifier = Modifier,
    shape: Shape = RoundedCornerShape(24.dp),
    containerColor: Color = NavaThemeExtras.colors.surfaceCard,
    contentPadding: PaddingValues = PaddingValues(start = 14.dp, end = 4.dp, top = 2.dp, bottom = 2.dp),
    leadingContent: (@Composable RowScope.() -> Unit)? = null,
    trailingContent: (@Composable RowScope.() -> Unit)? = null
) {
    val colors = NavaThemeExtras.colors

    Row(
        modifier = modifier
            .background(containerColor, shape)
            .border(1.dp, colors.borderControl, shape)
            .padding(contentPadding),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        leadingContent?.invoke(this)

        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = inputModifier
                .weight(1f)
                .semantics { contentDescription = label }
                // A hardware Enter submits on key-up and consumes both halves of the key
                // press. Otherwise submit clears focus on key-down, focus moves to the next
                // focusable control and the key-up clicks it.
                .onPreviewKeyEvent { event ->
                    if (event.key == Key.Enter || event.key == Key.NumPadEnter) {
                        if (event.type == KeyEventType.KeyUp && canSend) {
                            onSubmit()
                        }
                        true
                    } else {
                        false
                    }
                }
                .padding(vertical = 8.dp),
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyMedium.copy(color = colors.inkPrimary),
            cursorBrush = SolidColor(colors.trustNavyTint),
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
            keyboardActions = KeyboardActions(
                onSend = {
                    if (canSend) {
                        onSubmit()
                    }
                }
            ),
            decorationBox = { innerTextField ->
                Box(contentAlignment = Alignment.CenterStart) {
                    if (value.isEmpty()) {
                        Text(
                            text = placeholder,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.inkMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    innerTextField()
                }
            }
        )

        trailingContent?.invoke(this)
    }
}
