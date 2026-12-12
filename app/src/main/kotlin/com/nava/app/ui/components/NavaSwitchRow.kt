package com.nava.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.nava.app.ui.theme.NavaThemeExtras

/**
 * Accessible stateless switch row that merges its label, optional subtitle, and Material 3
 * [Switch] into a single [Role.Switch] control using [Modifier.toggleable] and
 * `onCheckedChange = null` on the inner [Switch].
 *
 * When [trailingAction] is provided, it is rendered as a sibling outside the toggleable
 * container so secondary controls remain independently focusable by TalkBack and Switch Access.
 */
@Composable
fun NavaSwitchRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    enabled: Boolean = true,
    titleStyle: TextStyle = MaterialTheme.typography.bodyMedium,
    titleFontWeight: FontWeight? = null,
    titleColor: Color = NavaThemeExtras.colors.inkPrimary,
    titleMaxLines: Int = Int.MAX_VALUE,
    subtitleStyle: TextStyle = MaterialTheme.typography.bodySmall,
    subtitleFontWeight: FontWeight? = null,
    subtitleColor: Color = NavaThemeExtras.colors.inkSecondary,
    subtitleMaxLines: Int = Int.MAX_VALUE,
    labelEndPadding: Dp = 12.dp,
    contentPadding: PaddingValues = PaddingValues(0.dp),
    trailingAction: (@Composable () -> Unit)? = null
) {
    val colors = NavaThemeExtras.colors
    val switchColors = SwitchDefaults.colors(
        checkedThumbColor = Color.White,
        checkedTrackColor = colors.trustNavy,
        uncheckedThumbColor = colors.inkMuted,
        uncheckedTrackColor = colors.bgLinen,
        uncheckedBorderColor = colors.borderControl
    )

    if (trailingAction == null) {
        Row(
            modifier = modifier
                .fillMaxWidth()
                .toggleable(
                    value = checked,
                    enabled = enabled,
                    role = Role.Switch,
                    onValueChange = onCheckedChange
                )
                .padding(contentPadding),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            NavaSwitchLabelColumn(
                title = title,
                subtitle = subtitle,
                titleStyle = titleStyle,
                titleFontWeight = titleFontWeight,
                titleColor = titleColor,
                titleMaxLines = titleMaxLines,
                subtitleStyle = subtitleStyle,
                subtitleFontWeight = subtitleFontWeight,
                subtitleColor = subtitleColor,
                subtitleMaxLines = subtitleMaxLines,
                modifier = Modifier
                    .weight(1f)
                    .padding(end = labelEndPadding)
            )
            Switch(
                checked = checked,
                onCheckedChange = null,
                enabled = enabled,
                colors = switchColors
            )
        }
    } else {
        Row(
            modifier = modifier
                .fillMaxWidth()
                .padding(contentPadding),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier
                    .weight(1f)
                    .toggleable(
                        value = checked,
                        enabled = enabled,
                        role = Role.Switch,
                        onValueChange = onCheckedChange
                    ),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                NavaSwitchLabelColumn(
                    title = title,
                    subtitle = subtitle,
                    titleStyle = titleStyle,
                    titleFontWeight = titleFontWeight,
                    titleColor = titleColor,
                    titleMaxLines = titleMaxLines,
                    subtitleStyle = subtitleStyle,
                    subtitleFontWeight = subtitleFontWeight,
                    subtitleColor = subtitleColor,
                    subtitleMaxLines = subtitleMaxLines,
                    modifier = Modifier
                        .weight(1f)
                        .padding(end = labelEndPadding)
                )
                Switch(
                    checked = checked,
                    onCheckedChange = null,
                    enabled = enabled,
                    colors = switchColors
                )
            }
            trailingAction()
        }
    }
}

@Composable
private fun NavaSwitchLabelColumn(
    title: String,
    subtitle: String?,
    titleStyle: TextStyle,
    titleFontWeight: FontWeight?,
    titleColor: Color,
    titleMaxLines: Int,
    subtitleStyle: TextStyle,
    subtitleFontWeight: FontWeight?,
    subtitleColor: Color,
    subtitleMaxLines: Int,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier,
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        Text(
            text = title,
            style = titleStyle,
            fontWeight = titleFontWeight,
            color = titleColor,
            maxLines = titleMaxLines,
            overflow = TextOverflow.Ellipsis
        )
        if (!subtitle.isNullOrBlank()) {
            Text(
                text = subtitle,
                style = subtitleStyle,
                fontWeight = subtitleFontWeight,
                color = subtitleColor,
                maxLines = subtitleMaxLines,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
