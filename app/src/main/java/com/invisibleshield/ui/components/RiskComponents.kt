package com.invisibleshield.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.invisibleshield.security.CheckStatus
import com.invisibleshield.security.RiskLevel
import com.invisibleshield.ui.theme.RiskHighColor
import com.invisibleshield.ui.theme.RiskHighContainer
import com.invisibleshield.ui.theme.RiskLowColor
import com.invisibleshield.ui.theme.RiskLowContainer
import com.invisibleshield.ui.theme.RiskUncertainColor
import com.invisibleshield.ui.theme.RiskUncertainContainer
import com.invisibleshield.ui.theme.StatusNeutralColor
import com.invisibleshield.ui.theme.StatusNeutralContainer
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

fun riskColor(level: RiskLevel): Color = when (level) {
    RiskLevel.LOW_RISK -> RiskLowColor
    RiskLevel.UNCERTAIN -> RiskUncertainColor
    RiskLevel.HIGH_RISK -> RiskHighColor
}

fun riskContainer(level: RiskLevel): Color = when (level) {
    RiskLevel.LOW_RISK -> RiskLowContainer
    RiskLevel.UNCERTAIN -> RiskUncertainContainer
    RiskLevel.HIGH_RISK -> RiskHighContainer
}

fun parseRiskLevel(name: String): RiskLevel =
    runCatching { RiskLevel.valueOf(name) }.getOrDefault(RiskLevel.UNCERTAIN)

fun formatTimestamp(millis: Long): String {
    if (millis <= 0L) return "Never"
    val formatter = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault())
    return formatter.format(Date(millis))
}

@Composable
fun RiskLabelChip(level: RiskLevel, score: Int? = null, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        color = riskContainer(level),
        shape = RoundedCornerShape(6.dp)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                text = if (score != null) "${level.displayLabel} · $score" else level.displayLabel,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color = riskColor(level)
            )
        }
    }
}

@Composable
fun CheckStatusChip(status: CheckStatus, modifier: Modifier = Modifier) {
    val (bg, fg) = when (status) {
        CheckStatus.PASSED -> RiskLowContainer to RiskLowColor
        CheckStatus.WARNING -> RiskUncertainContainer to RiskUncertainColor
        CheckStatus.FAILED -> RiskHighContainer to RiskHighColor
        CheckStatus.NOT_CHECKED -> StatusNeutralContainer to StatusNeutralColor
    }
    Surface(
        modifier = modifier,
        color = bg,
        shape = RoundedCornerShape(6.dp)
    ) {
        Text(
            text = status.label,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = fg
        )
    }
}
