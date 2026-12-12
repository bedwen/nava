package com.nava.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.nava.app.ui.theme.NavaThemeExtras

/**
 * Represents a single tab option inside [NavaSegmentedTabBar].
 */
data class NavaSegmentedTab<T>(
    val id: T,
    val label: String
)

/**
 * Shared segmented tab bar using [NavaThemeExtras.colors] semantic surface and accent tokens.
 *
 * Selected tabs render [com.nava.app.ui.theme.NavaExtendedColors.accentOnSurface] on
 * [com.nava.app.ui.theme.NavaExtendedColors.surfaceCard] to guarantee WCAG 2.2 AA contrast in
 * both Light and Dark themes while preserving RTL layout direction and tab accessibility semantics.
 */
@Composable
fun <T> NavaSegmentedTabBar(
    tabs: List<NavaSegmentedTab<T>>,
    selectedId: T,
    onTabSelected: (T) -> Unit,
    modifier: Modifier = Modifier,
    containerPadding: Dp = 3.dp,
    tabVerticalPadding: Dp = 8.dp
) {
    val colors = NavaThemeExtras.colors
    val haptics = LocalHapticFeedback.current

    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(colors.bgLinen, RoundedCornerShape(12.dp))
            .padding(containerPadding)
            .selectableGroup(),
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        tabs.forEach { tab ->
            val isSelected = selectedId == tab.id
            Box(
                modifier = Modifier
                    .weight(1f)
                    .background(
                        color = if (isSelected) colors.surfaceCard else Color.Transparent,
                        shape = RoundedCornerShape(9.dp)
                    )
                    .selectable(
                        selected = isSelected,
                        role = Role.Tab,
                        onClick = {
                            haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onTabSelected(tab.id)
                        }
                    )
                    .padding(vertical = tabVerticalPadding),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = tab.label,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium,
                    color = if (isSelected) colors.accentOnSurface else colors.inkSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}
