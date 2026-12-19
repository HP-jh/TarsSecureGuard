package io.tarssecureguard.companion.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val BgDeep = Color(0xFF070B14)
val BgMid = Color(0xFF0C1426)
val Panel = Color(0xFF111A2E)
val PanelGlow = Color(0xFF182746)
val AccentBlue = Color(0xFF58A6FF)
val AccentIndigo = Color(0xFF6366F1)
val AccentCyan = Color(0xFF39C5CF)
val AccentGreen = Color(0xFF3FB950)
val TextPrimary = Color(0xFFE6EDF3)
val TextSecondary = Color(0xFF9AA7B8)
val Danger = Color(0xFFF85149)

private val TsgColors = darkColorScheme(
    primary = AccentBlue,
    onPrimary = Color.White,
    secondary = AccentCyan,
    onSecondary = Color(0xFF04121A),
    tertiary = AccentIndigo,
    background = BgDeep,
    onBackground = TextPrimary,
    surface = Panel,
    onSurface = TextPrimary,
    surfaceVariant = PanelGlow,
    onSurfaceVariant = TextSecondary,
    outline = Color(0xFF2C3B55),
    error = Danger,
)

@Composable
fun TsgTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = TsgColors,
        content = content,
    )
}