package com.nava.app.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.nava.app.R
import com.nava.app.ui.theme.NavaThemeExtras

/**
 * Accessible stateless expandable header exposing [Role.Button], merged descendant text,
 * and localized expanded/collapsed [stateDescription], while hiding decorative `+`/`-`
 * indicators from assistive technologies via [clearAndSetSemantics].
 */
@Composable
fun NavaExpandableHeader(
    title: String,
    expanded: Boolean,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier,
    titleStyle: TextStyle = MaterialTheme.typography.labelMedium,
    titleFontWeight: FontWeight = FontWeight.SemiBold,
    titleColor: Color = NavaThemeExtras.colors.inkSecondary,
    indicatorColor: Color = NavaThemeExtras.colors.inkMuted,
    contentPadding: PaddingValues = PaddingValues(0.dp)
) {
    NavaExpandableHeader(
        expanded = expanded,
        onToggle = onToggle,
        modifier = modifier,
        contentPadding = contentPadding,
        showIndicator = true,
        indicatorColor = indicatorColor
    ) {
        Text(
            text = title,
            style = titleStyle,
            fontWeight = titleFontWeight,
            color = titleColor
        )
    }
}

/**
 * Slot-based overload of [NavaExpandableHeader] for rich collapsible headers such as
 * expandable audit log rows.
 */
@Composable
fun NavaExpandableHeader(
    expanded: Boolean,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier,
    contentPadding: PaddingValues = PaddingValues(0.dp),
    showIndicator: Boolean = false,
    indicatorColor: Color = NavaThemeExtras.colors.inkMuted,
    content: @Composable () -> Unit
) {
    val expandedDesc = stringResource(R.string.a11y_state_expanded)
    val collapsedDesc = stringResource(R.string.a11y_state_collapsed)
    val currentStateDesc = if (expanded) expandedDesc else collapsedDesc

    val headerModifier = modifier
        .fillMaxWidth()
        .semantics(mergeDescendants = true) {
            stateDescription = currentStateDesc
        }
        .clickable(
            role = Role.Button,
            onClick = onToggle
        )
        .padding(contentPadding)

    if (showIndicator) {
        Row(
            modifier = headerModifier,
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(modifier = Modifier.weight(1f)) {
                content()
            }
            Text(
                text = if (expanded) "-" else "+",
                style = MaterialTheme.typography.titleSmall,
                color = indicatorColor,
                modifier = Modifier.clearAndSetSemantics {}
            )
        }
    } else {
        Box(modifier = headerModifier) {
            content()
        }
    }
}
