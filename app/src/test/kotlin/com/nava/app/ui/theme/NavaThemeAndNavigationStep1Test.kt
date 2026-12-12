package com.nava.app.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import com.nava.app.di.InMemoryPreferencesStorageGateway
import com.nava.app.ui.navigation.NavaDestination
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

class NavaThemeAndNavigationStep1Test {

    @Test
    fun themePreferenceStore_defaultsToSystem() {
        val storage = InMemoryPreferencesStorageGateway()
        val store = ThemePreferenceStore(storage)

        assertEquals(NavaThemeMode.SYSTEM, store.themeModeFlow.value)
    }

    @Test
    fun themePreferenceStore_setThemeModeUpdatesFlowAndPersistsAcrossInstances() {
        val storage = InMemoryPreferencesStorageGateway()
        val initialStore = ThemePreferenceStore(storage)

        initialStore.setThemeMode(NavaThemeMode.DARK)
        assertEquals(NavaThemeMode.DARK, initialStore.themeModeFlow.value)

        val reloadedAfterDark = ThemePreferenceStore(storage)
        assertEquals(NavaThemeMode.DARK, reloadedAfterDark.themeModeFlow.value)

        reloadedAfterDark.setThemeMode(NavaThemeMode.LIGHT)
        assertEquals(NavaThemeMode.LIGHT, reloadedAfterDark.themeModeFlow.value)

        val reloadedAfterLight = ThemePreferenceStore(storage)
        assertEquals(NavaThemeMode.LIGHT, reloadedAfterLight.themeModeFlow.value)
    }

    @Test
    fun themePreferenceStore_toggleDarkLightSwitchesBetweenDarkAndLight() {
        val storage = InMemoryPreferencesStorageGateway()
        val store = ThemePreferenceStore(storage)

        store.toggleDarkLight(currentlyDark = false)
        assertEquals(NavaThemeMode.DARK, store.themeModeFlow.value)

        store.toggleDarkLight(currentlyDark = true)
        assertEquals(NavaThemeMode.LIGHT, store.themeModeFlow.value)
    }

    @Test
    fun themePreferenceStore_corruptedValueFallsBackToSystem() {
        val storage = InMemoryPreferencesStorageGateway()
        storage.putString(ThemePreferenceStore.KEY_THEME_MODE, "INVALID_CORRUPTED_THEME")

        val store = ThemePreferenceStore(storage)
        assertEquals(NavaThemeMode.SYSTEM, store.themeModeFlow.value)
    }

    @Test
    fun navaColorsAndSchemes_defineWarmPaperLightAndMatteOledDarkTokens() {
        assertNotEquals(Color.Unspecified, NavaColors.BgPaper)
        assertNotEquals(Color.Unspecified, NavaColors.BgPaperDark)
        assertNotEquals(Color.Unspecified, NavaColors.TrustNavy)
        assertNotEquals(Color.Unspecified, NavaColors.VerifiedForest)
        assertNotEquals(Color.Unspecified, NavaColors.UntrustedAmber)
        assertNotEquals(NavaColors.BgPaper, NavaColors.BgPaperDark)

        assertTrue(NavaColors.BgPaper.red > 0.85f && NavaColors.BgPaper.green > 0.85f && NavaColors.BgPaper.blue > 0.80f)
        assertTrue(NavaColors.BgPaperDark.red < 0.15f && NavaColors.BgPaperDark.green < 0.15f && NavaColors.BgPaperDark.blue < 0.15f)

        assertEquals(NavaColors.BgPaper, NavaLightColorScheme.background)
        assertEquals(NavaColors.BgPaperDark, NavaDarkColorScheme.background)
        assertEquals(NavaColors.BorderControl, NavaLightColorScheme.outline)
        assertEquals(NavaColors.BorderStone, NavaLightColorScheme.outlineVariant)
        assertEquals(NavaColors.BorderControlDark, NavaDarkColorScheme.outline)
        assertEquals(NavaColors.BorderDark, NavaDarkColorScheme.outlineVariant)

        assertNotNull(LightNavaExtendedColors)
        assertNotNull(DarkNavaExtendedColors)
        assertNotEquals(LightNavaExtendedColors, DarkNavaExtendedColors)
        assertEquals(NavaColors.BorderControl, LightNavaExtendedColors.borderControl)
        assertEquals(NavaColors.BorderStone, LightNavaExtendedColors.borderStone)
        assertEquals(NavaColors.BorderControlDark, DarkNavaExtendedColors.borderControl)
        assertEquals(NavaColors.BorderDark, DarkNavaExtendedColors.borderStone)
    }

    @Test
    fun mutedInkAndControlBorders_meetWcagAaContrastOnAllStandardSurfaces() {
        val lightSurfaces = listOf(
            "SurfaceCard" to NavaColors.SurfaceCard,
            "BgPaper" to NavaColors.BgPaper,
            "BgLinen" to NavaColors.BgLinen
        )
        for ((surfaceName, surfaceColor) in lightSurfaces) {
            val mutedRatio = wcagContrastRatio(NavaColors.InkMuted, surfaceColor)
            assertTrue(
                "Light InkMuted on $surfaceName contrast ratio was ${"%.2f".format(mutedRatio)}:1, expected >= 4.50:1 (WCAG 2.2 SC 1.4.3)",
                mutedRatio >= 4.5
            )
            val secondaryRatio = wcagContrastRatio(NavaColors.InkSecondary, surfaceColor)
            assertTrue(
                "Light InkMuted (${"%.2f".format(mutedRatio)}:1) must remain visually quieter than InkSecondary (${"%.2f".format(secondaryRatio)}:1) on $surfaceName",
                mutedRatio < secondaryRatio
            )

            val controlBorderRatio = wcagContrastRatio(NavaColors.BorderControl, surfaceColor)
            assertTrue(
                "Light BorderControl on $surfaceName contrast ratio was ${"%.2f".format(controlBorderRatio)}:1, expected >= 3.00:1 (WCAG 2.2 SC 1.4.11)",
                controlBorderRatio >= 3.0
            )
        }

        val darkSurfaces = listOf(
            "BgPaperDark" to NavaColors.BgPaperDark,
            "SurfaceCardDark" to NavaColors.SurfaceCardDark,
            "SurfaceElevatedDark" to NavaColors.SurfaceElevatedDark
        )
        for ((surfaceName, surfaceColor) in darkSurfaces) {
            val mutedRatio = wcagContrastRatio(NavaColors.InkMutedDark, surfaceColor)
            assertTrue(
                "Dark InkMutedDark on $surfaceName contrast ratio was ${"%.2f".format(mutedRatio)}:1, expected >= 4.50:1 (WCAG 2.2 SC 1.4.3)",
                mutedRatio >= 4.5
            )
            val secondaryRatio = wcagContrastRatio(NavaColors.InkSecondaryDark, surfaceColor)
            assertTrue(
                "Dark InkMutedDark (${"%.2f".format(mutedRatio)}:1) must remain visually quieter than InkSecondaryDark (${"%.2f".format(secondaryRatio)}:1) on $surfaceName",
                mutedRatio < secondaryRatio
            )

            val controlBorderRatio = wcagContrastRatio(NavaColors.BorderControlDark, surfaceColor)
            assertTrue(
                "Dark BorderControlDark on $surfaceName contrast ratio was ${"%.2f".format(controlBorderRatio)}:1, expected >= 3.00:1 (WCAG 2.2 SC 1.4.11)",
                controlBorderRatio >= 3.0
            )
        }
    }

    @Test
    fun navaTypography_usesDefaultSystemFontFamilyAcrossAllStyles() {
        val styles = listOf(
            NavaTypography.displayLarge,
            NavaTypography.displayMedium,
            NavaTypography.displaySmall,
            NavaTypography.headlineLarge,
            NavaTypography.headlineMedium,
            NavaTypography.headlineSmall,
            NavaTypography.titleLarge,
            NavaTypography.titleMedium,
            NavaTypography.titleSmall,
            NavaTypography.bodyLarge,
            NavaTypography.bodyMedium,
            NavaTypography.bodySmall,
            NavaTypography.labelLarge,
            NavaTypography.labelMedium,
            NavaTypography.labelSmall
        )
        for (style in styles) {
            assertEquals(FontFamily.Default, style.fontFamily)
        }
    }

    @Test
    fun navaDestination_bottomBarDestinationsAndVisibilityAreConfigured() {
        assertEquals(
            listOf(
                NavaDestination.HUB,
                NavaDestination.VAULT,
                NavaDestination.PROFILES,
                NavaDestination.SETTINGS
            ),
            NavaDestination.BOTTOM_BAR_DESTINATIONS
        )
        assertTrue(NavaDestination.BOTTOM_BAR_DESTINATIONS.all { it.showInBottomBar })
        assertFalse(NavaDestination.ONBOARDING.showInBottomBar)
        assertFalse(NavaDestination.AUDIT_LOG.showInBottomBar)
    }

    @Test
    fun extendedColors_lightAndDarkSemanticPairs_meetWcagAaContrastThresholds() {
        assertEquals(Color.White, LightNavaExtendedColors.onTrustNavy)
        assertEquals(Color.White, LightNavaExtendedColors.onVerifiedForest)
        assertEquals(Color.White, LightNavaExtendedColors.onUntrustedAccent)
        assertEquals(NavaColors.TrustNavy, LightNavaExtendedColors.accentOnSurface)

        assertEquals(NavaColors.InkPrimaryDark, DarkNavaExtendedColors.onTrustNavy)
        assertEquals(NavaColors.BgPaperDark, DarkNavaExtendedColors.onVerifiedForest)
        assertEquals(NavaColors.BgPaperDark, DarkNavaExtendedColors.onUntrustedAccent)
        assertEquals(NavaColors.TrustNavyTintDark, DarkNavaExtendedColors.accentOnSurface)

        val palettes = listOf(
            "Light" to LightNavaExtendedColors,
            "Dark" to DarkNavaExtendedColors
        )

        for ((paletteName, palette) in palettes) {
            val textPairs = listOf(
                "onTrustNavy on trustNavy" to (palette.onTrustNavy to palette.trustNavy),
                "onVerifiedForest on verifiedForest" to (palette.onVerifiedForest to palette.verifiedForest),
                "onUntrustedAccent on untrustedAccent" to (palette.onUntrustedAccent to palette.untrustedAccent),
                "accentOnSurface on surfaceCard" to (palette.accentOnSurface to palette.surfaceCard)
            )
            for ((pairName, colors) in textPairs) {
                val ratio = wcagContrastRatio(colors.first, colors.second)
                assertTrue(
                    "$paletteName $pairName contrast ratio was ${"%.2f".format(ratio)}:1, expected >= 4.50:1 (WCAG 2.2 SC 1.4.3)",
                    ratio >= 4.5
                )
            }

            val nonTextPairs = listOf(
                "onUntrustedAccent icon on untrustedAccent" to (palette.onUntrustedAccent to palette.untrustedAccent),
                "onTrustNavy icon on trustNavy" to (palette.onTrustNavy to palette.trustNavy),
                "accentOnSurface border on surfaceCard" to (palette.accentOnSurface to palette.surfaceCard)
            )
            for ((pairName, colors) in nonTextPairs) {
                val ratio = wcagContrastRatio(colors.first, colors.second)
                assertTrue(
                    "$paletteName $pairName contrast ratio was ${"%.2f".format(ratio)}:1, expected >= 3.00:1 (WCAG 2.2 SC 1.4.11)",
                    ratio >= 3.0
                )
            }
        }

        // Verify exact target contrast ratios for documented scenarios
        assertEquals(11.50, wcagContrastRatio(LightNavaExtendedColors.onTrustNavy, LightNavaExtendedColors.trustNavy), 0.05)
        assertEquals(8.51, wcagContrastRatio(LightNavaExtendedColors.onVerifiedForest, LightNavaExtendedColors.verifiedForest), 0.05)
        assertEquals(5.02, wcagContrastRatio(LightNavaExtendedColors.onUntrustedAccent, LightNavaExtendedColors.untrustedAccent), 0.05)
        assertEquals(11.50, wcagContrastRatio(LightNavaExtendedColors.accentOnSurface, LightNavaExtendedColors.surfaceCard), 0.05)

        assertEquals(7.12, wcagContrastRatio(DarkNavaExtendedColors.onTrustNavy, DarkNavaExtendedColors.trustNavy), 0.05)
        assertEquals(12.33, wcagContrastRatio(DarkNavaExtendedColors.onVerifiedForest, DarkNavaExtendedColors.verifiedForest), 0.05)
        assertEquals(8.75, wcagContrastRatio(DarkNavaExtendedColors.onUntrustedAccent, DarkNavaExtendedColors.untrustedAccent), 0.05)
        assertEquals(6.82, wcagContrastRatio(DarkNavaExtendedColors.accentOnSurface, DarkNavaExtendedColors.surfaceCard), 0.05)
    }

    private fun wcagContrastRatio(foreground: Color, background: Color): Double {
        val fgLuminance = relativeLuminance(foreground)
        val bgLuminance = relativeLuminance(background)
        val lighter = max(fgLuminance, bgLuminance)
        val darker = min(fgLuminance, bgLuminance)
        return (lighter + 0.05) / (darker + 0.05)
    }

    private fun relativeLuminance(color: Color): Double {
        val r = linearizeChannel(color.red.toDouble())
        val g = linearizeChannel(color.green.toDouble())
        val b = linearizeChannel(color.blue.toDouble())
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    private fun linearizeChannel(channel: Double): Double {
        return if (channel <= 0.04045) {
            channel / 12.92
        } else {
            ((channel + 0.055) / 1.055).pow(2.4)
        }
    }
}
