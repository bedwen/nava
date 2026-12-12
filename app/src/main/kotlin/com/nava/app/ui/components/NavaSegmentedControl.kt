package com.nava.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.nava.app.ui.theme.NavaThemeExtras

/**
 * Single option rendered inside [NavaSegmentedControl].
 */
@Immutable
data class NavaSegmentOption<T>(
    val value: T,
    val label: String,
    val selectedContentColor: Color? = null
)

/**
 * Accessible stateless segmented selector supporting both equal-width [Row] and wrapping
 * [FlowRow] layouts with configurable [Role.Tab] or [Role.RadioButton] semantics.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun <T> NavaSegmentedControl(
    options: List<NavaSegmentOption<T>>,
    selectedValue: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    role: Role = Role.RadioButton,
    useFlowLayout: Boolean = false,
    containerColor: Color = NavaThemeExtras.colors.bgLinen,
    containerShape: Shape = RoundedCornerShape(12.dp),
    containerPadding: Dp = 3.dp,
    itemSpacing: Dp = 4.dp,
    itemShape: Shape = RoundedCornerShape(9.dp),
    itemPadding: PaddingValues = PaddingValues(vertical = 8.dp),
    selectedContainerColor: Color = NavaThemeExtras.colors.surfaceCard,
    unselectedContainerColor: Color = Color.Transparent,
    selectedBorder: BorderStroke? = null,
    selectedContentColor: Color = NavaThemeExtras.colors.accentOnSurface,
    unselectedContentColor: Color = NavaThemeExtras.colors.inkSecondary,
    textStyle: TextStyle = MaterialTheme.typography.labelLarge,
    selectedFontWeight: FontWeight = FontWeight.SemiBold,
    unselectedFontWeight: FontWeight = FontWeight.Medium,
    fontFamily: FontFamily? = null
) {
    val containerModifier = modifier
        .fillMaxWidth()
        .clip(containerShape)
        .background(containerColor, containerShape)
        .padding(containerPadding)
        .selectableGroup()

    if (useFlowLayout) {
        FlowRow(
            modifier = containerModifier,
            horizontalArrangement = Arrangement.spacedBy(itemSpacing),
            verticalArrangement = Arrangement.spacedBy(itemSpacing)
        ) {
            options.forEach { option ->
                val isSelected = selectedValue == option.value
                NavaSegmentItem(
                    option = option,
                    isSelected = isSelected,
                    role = role,
                    onClick = { onSelect(option.value) },
                    itemShape = itemShape,
                    itemPadding = itemPadding,
                    selectedContainerColor = selectedContainerColor,
                    unselectedContainerColor = unselectedContainerColor,
                    selectedBorder = selectedBorder,
                    selectedContentColor = selectedContentColor,
                    unselectedContentColor = unselectedContentColor,
                    textStyle = textStyle,
                    selectedFontWeight = selectedFontWeight,
                    unselectedFontWeight = unselectedFontWeight,
                    fontFamily = fontFamily
                )
            }
        }
    } else {
        Row(
            modifier = containerModifier,
            horizontalArrangement = Arrangement.spacedBy(itemSpacing),
            verticalAlignment = Alignment.CenterVertically
        ) {
            options.forEach { option ->
                val isSelected = selectedValue == option.value
                NavaSegmentItem(
                    option = option,
                    isSelected = isSelected,
                    role = role,
                    onClick = { onSelect(option.value) },
                    modifier = Modifier.weight(1f),
                    itemShape = itemShape,
                    itemPadding = itemPadding,
                    selectedContainerColor = selectedContainerColor,
                    unselectedContainerColor = unselectedContainerColor,
                    selectedBorder = selectedBorder,
                    selectedContentColor = selectedContentColor,
                    unselectedContentColor = unselectedContentColor,
                    textStyle = textStyle,
                    selectedFontWeight = selectedFontWeight,
                    unselectedFontWeight = unselectedFontWeight,
                    fontFamily = fontFamily
                )
            }
        }
    }
}

@Composable
private fun <T> NavaSegmentItem(
    option: NavaSegmentOption<T>,
    isSelected: Boolean,
    role: Role,
    onClick: () -> Unit,
    itemShape: Shape,
    itemPadding: PaddingValues,
    selectedContainerColor: Color,
    unselectedContainerColor: Color,
    selectedBorder: BorderStroke?,
    selectedContentColor: Color,
    unselectedContentColor: Color,
    textStyle: TextStyle,
    selectedFontWeight: FontWeight,
    unselectedFontWeight: FontWeight,
    fontFamily: FontFamily?,
    modifier: Modifier = Modifier
) {
    val bgColor = if (isSelected) selectedContainerColor else unselectedContainerColor
    val contentColor = if (isSelected) {
        option.selectedContentColor ?: selectedContentColor
    } else {
        unselectedContentColor
    }

    Box(
        modifier = modifier
            .clip(itemShape)
            .background(color = bgColor, shape = itemShape)
            .then(
                if (isSelected && selectedBorder != null) {
                    Modifier.border(border = selectedBorder, shape = itemShape)
                } else {
                    Modifier
                }
            )
            .selectable(
                selected = isSelected,
                role = role,
                onClick = onClick
            )
            .padding(itemPadding),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = option.label,
            style = textStyle,
            fontFamily = fontFamily,
            fontWeight = if (isSelected) selectedFontWeight else unselectedFontWeight,
            color = contentColor,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}
