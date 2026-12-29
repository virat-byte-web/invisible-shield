package com.invisibleshield.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.invisibleshield.data.local.SecurityAlertEntity
import com.invisibleshield.ui.components.RiskLabelChip
import com.invisibleshield.ui.components.formatTimestamp
import com.invisibleshield.ui.components.parseRiskLevel

@Composable
fun AlertsScreen(
    alerts: List<SecurityAlertEntity>,
    onOpenApp: (String) -> Unit,
    onMarkRead: (Long) -> Unit,
    onMarkAllRead: () -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Security Alerts", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                if (alerts.any { !it.isRead }) {
                    TextButton(onClick = onMarkAllRead) {
                        Text("Mark all read")
                    }
                }
            }
        }

        if (alerts.isEmpty()) {
            item {
                Text(
                    text = "No security alerts recorded yet.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            items(alerts, key = { it.id }) { alert ->
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            if (!alert.isRead) onMarkRead(alert.id)
                            onOpenApp(alert.packageName)
                        },
                    colors = CardDefaults.cardColors(
                        containerColor = if (alert.isRead) {
                            MaterialTheme.colorScheme.surfaceVariant
                        } else {
                            MaterialTheme.colorScheme.surface
                        }
                    )
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = alert.title,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = if (alert.isRead) FontWeight.Medium else FontWeight.Bold,
                                modifier = Modifier.weight(1f).padding(end = 8.dp)
                            )
                            RiskLabelChip(parseRiskLevel(alert.riskLevel), alert.riskScore)
                        }
                        Text(alert.message, style = MaterialTheme.typography.bodySmall)
                        Text(
                            text = "${alert.packageName} · ${formatTimestamp(alert.createdAtMillis)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}
