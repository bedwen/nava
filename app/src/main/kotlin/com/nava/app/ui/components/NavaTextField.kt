package com.nava.app.ui.components

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.nava.app.ui.theme.NavaThemeExtras

/**
 * Shared accessible Material 3 text input field for Nava.
 *
 * Requires a non-nullable [label] so every form, search, and parameter editor input establishes
 * a persistent visible label and programmatic label association for TalkBack, Switch Access,
 * and keyboard users (WCAG 2.2 SC 1.3.1, 3.3.2, 4.1.2).
 *
 * Optional [placeholder] text should be used only for format hints or examples.
 */
@Composable
fun NavaTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    placeholder: String? = null,
    singleLine: Boolean = true,
    shape: Shape = RoundedCornerShape(10.dp),
    textStyle: TextStyle = MaterialTheme.typography.bodyMedium.copy(
        color = NavaThemeExtras.colors.inkPrimary
    ),
    containerColor: Color = NavaThemeExtras.colors.surfaceCard,
    unfocusedBorderColor: Color = NavaThemeExtras.colors.borderControl,
    focusedBorderColor: Color = NavaThemeExtras.colors.trustNavyTint,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    keyboardActions: KeyboardActions = KeyboardActions.Default
) {
    val colors = NavaThemeExtras.colors

    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier,
        singleLine = singleLine,
        shape = shape,
        textStyle = textStyle,
        label = {
            Text(
                text = label,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        },
        placeholder = placeholder?.let { hint ->
            {
                Text(
                    text = hint,
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.inkMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        },
        keyboardOptions = keyboardOptions,
        keyboardActions = keyboardActions,
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = focusedBorderColor,
            unfocusedBorderColor = unfocusedBorderColor,
            focusedContainerColor = containerColor,
            unfocusedContainerColor = containerColor,
            focusedTextColor = colors.inkPrimary,
            unfocusedTextColor = colors.inkPrimary,
            focusedLabelColor = colors.trustNavyTint,
            unfocusedLabelColor = colors.inkSecondary,
            focusedPlaceholderColor = colors.inkMuted,
            unfocusedPlaceholderColor = colors.inkMuted,
            cursorColor = colors.trustNavyTint
        )
    )
}
