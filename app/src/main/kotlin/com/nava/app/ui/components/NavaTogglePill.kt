package com.nava.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.nava.app.ui.theme.NavaThemeExtras

/**
 * Accessible stateless toggle pill exposing [Role.Checkbox] and [Modifier.toggleable] state.
 */
@Composable
fun NavaTogglePill(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    accessibleLabel: String? = null,
    shape: Shape = RoundedCornerShape(999.dp),
    checkedContainerColor: Color = NavaThemeExtras.colors.verifiedForest.copy(alpha = 0.14f),
    uncheckedContainerColor: Color = NavaThemeExtras.colors.bgLinen,
    checkedBorderColor: Color = NavaThemeExtras.colors.verifiedForest.copy(alpha = 0.4f),
    uncheckedBorderColor: Color = NavaThemeExtras.colors.borderControl,
    checkedContentColor: Color = NavaThemeExtras.colors.verifiedForest,
    uncheckedContentColor: Color = NavaThemeExtras.colors.inkMuted,
    textStyle: TextStyle = MaterialTheme.typography.labelSmall,
    fontWeight: FontWeight = FontWeight.SemiBold,
    contentPadding: PaddingValues = PaddingValues(horizontal = 10.dp, vertical = 5.dp)
) {
    Surface(
        color = if (checked) checkedContainerColor else uncheckedContainerColor,
        shape = shape,
        border = BorderStroke(
            width = 1.dp,
            color = if (checked) checkedBorderColor else uncheckedBorderColor
        ),
        modifier = modifier
            .clip(shape)
            .then(
                if (accessibleLabel != null) {
                    Modifier.semantics { contentDescription = accessibleLabel }
                } else {
                    Modifier
                }
            )
            .toggleable(
                value = checked,
                role = Role.Checkbox,
                onValueChange = onCheckedChange
            )
    ) {
        Text(
            text = label,
            style = textStyle,
            fontWeight = fontWeight,
            color = if (checked) checkedContentColor else uncheckedContentColor,
            maxLines = 1,
            modifier = Modifier
                .padding(contentPadding)
                .then(
                    if (accessibleLabel != null) {
                        Modifier.clearAndSetSemantics {}
                    } else {
                        Modifier
                    }
                )
        )
    }
}
