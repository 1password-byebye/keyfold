package app.keyfold.android.ui

import android.content.Context
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat

internal enum class AppAppearance(val label: String) {
    SYSTEM("lang.system"), LIGHT("settings.light"), DARK("settings.dark")
}

@Composable
internal fun rememberAppearance(): MutableState<AppAppearance> {
    val context = LocalContext.current
    val prefs = remember(context) { context.getSharedPreferences("keyfold-ui", Context.MODE_PRIVATE) }
    val choice = remember(prefs) {
        val saved = prefs.getString("appearance", null)
        mutableStateOf(AppAppearance.entries.firstOrNull { it.name == saved } ?: AppAppearance.SYSTEM)
    }
    LaunchedEffect(choice.value) {
        prefs.edit().putString("appearance", choice.value.name).apply()
    }
    return choice
}

@Composable
internal fun SystemBarAppearance(dark: Boolean) {
    val window = LocalActivity.current?.window ?: return
    SideEffect {
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = !dark
            isAppearanceLightNavigationBars = !dark
        }
    }
}

@Composable
internal fun SettingsHeader(title: String, onLock: () -> Unit, onBack: (() -> Unit)? = null) {
    val palette = LocalIndigo.current
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = 66.dp).padding(start = if (onBack == null) 22.dp else 10.dp, end = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (onBack != null) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = kfTr("app.back"), tint = palette.ink)
            }
            Spacer(Modifier.width(8.dp))
        }
        Text(
            title, color = palette.ink, fontWeight = FontWeight.Bold,
            fontSize = if (onBack == null) 32.sp else 23.sp,
            lineHeight = if (onBack == null) 40.sp else 30.sp,
            modifier = Modifier.weight(1f).semantics { heading() }
        )
        IconButton(onClick = onLock) {
            Icon(KeyfoldIcons.Lock, contentDescription = kfTr("app.lockNow"), tint = palette.ink)
        }
    }
}

@Composable
internal fun SettingsList(home: Boolean = false, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .padding(start = 18.dp, end = 18.dp, top = 5.dp, bottom = if (home) 108.dp else 32.dp),
        verticalArrangement = Arrangement.spacedBy(22.dp),
        content = content
    )
}

@Composable
internal fun SettingsGroup(title: String, value: String? = null, content: @Composable ColumnScope.() -> Unit) {
    val palette = LocalIndigo.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(title, color = palette.sub, fontSize = 13.5.sp, lineHeight = 20.sp, fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f).semantics { heading() })
            if (value != null) Text(value, color = palette.sub, fontSize = 13.sp)
        }
        GroupedCard(contentPadding = 0.dp, content = content)
    }
}

@Composable
internal fun SettingsDivider() {
    HorizontalDivider(Modifier.padding(start = 62.dp), thickness = 0.6.dp, color = LocalIndigo.current.line)
}

@Composable
internal fun SettingsRow(
    icon: ImageVector,
    title: String,
    value: String? = null,
    subtitle: String? = null,
    trailing: (@Composable () -> Unit)? = null,
    onClick: (() -> Unit)? = null
) {
    val palette = LocalIndigo.current
    Row(
        Modifier.fillMaxWidth().then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .heightIn(min = if (subtitle == null) 58.dp else 74.dp).padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        KeyfoldIconTile(icon)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(title, color = palette.ink, fontSize = 16.sp, lineHeight = 22.sp, fontWeight = FontWeight.Medium)
            if (subtitle != null) Text(subtitle, color = palette.sub, fontSize = 13.sp, lineHeight = 18.sp)
        }
        if (value != null) {
            Spacer(Modifier.width(8.dp))
            Text(value, color = palette.sub, fontSize = 14.sp, lineHeight = 19.sp,
                modifier = Modifier.widthIn(max = 124.dp))
        }
        if (trailing != null) {
            trailing()
        } else if (onClick != null) {
            Spacer(Modifier.width(4.dp))
            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, tint = palette.hint, modifier = Modifier.size(18.dp))
        }
    }
}

@Composable
internal fun RecoveryCard(onClick: () -> Unit) {
    val palette = LocalIndigo.current
    Box(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(22.dp)).clickable(onClick = onClick)
            .background(Brush.linearGradient(listOf(palette.heroStart, palette.heroMid, palette.heroEnd)))
    ) {
        EtchedWavesBackground(Modifier.matchParentSize(), alpha = 0.34f)
        Row(Modifier.padding(20.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                Text(kfTr("settings.kit"), color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
                Text(kfTr("settings.kitHint"), color = palette.brandPale, fontSize = 13.sp, lineHeight = 18.sp)
                Row(
                    Modifier.padding(top = 6.dp).background(Color.White.copy(alpha = 0.16f), RoundedCornerShape(24.dp))
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(kfTr("settings.verify"), color = Color.White, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, tint = Color.White, modifier = Modifier.size(15.dp))
                }
            }
            Spacer(Modifier.width(12.dp))
            val shape = RoundedCornerShape(9.dp)
            Box(Modifier.size(92.dp, 62.dp)) {
                Spacer(Modifier.matchParentSize().offset((-6).dp, (-3).dp).rotate(-10f).background(palette.keyhole, shape))
                Column(
                    Modifier.fillMaxSize().rotate(10f)
                        .background(Brush.linearGradient(listOf(Color.White, palette.brandMid)), shape).padding(10.dp),
                    verticalArrangement = Arrangement.SpaceBetween
                ) {
                    KeyfoldCompactMark(26.dp)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Spacer(Modifier.weight(1f).height(3.dp).background(palette.brandRim, shape))
                        Spacer(Modifier.size(16.dp, 3.dp).background(palette.brandRim, shape))
                    }
                }
            }
        }
    }
}
