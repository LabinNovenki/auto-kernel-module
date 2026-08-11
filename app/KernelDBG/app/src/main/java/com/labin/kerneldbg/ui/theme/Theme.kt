package com.labin.kerneldbg.ui.theme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
private val Colors = lightColorScheme(primary = Green700, onPrimary = Color.White, primaryContainer = Green100, onPrimaryContainer = Green900, secondary = Green600, background = AppBackground, onBackground = Ink, surface = Color.White, onSurface = Ink, surfaceVariant = Green50, outline = Green200)
@Composable fun KernelDBGTheme(content: @Composable () -> Unit) { MaterialTheme(colorScheme = Colors, typography = Typography, content = content) }
