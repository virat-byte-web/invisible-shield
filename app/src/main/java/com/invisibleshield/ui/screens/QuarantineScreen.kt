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
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.invisibleshield.data.local.ObservationRecordEntity
import com.invisibleshield.security.ScanTrigger
import com.invisibleshield.ui.components.RiskLabelChip
import com.invisibleshield.ui.components.formatTimestamp
import com.invisibleshield.ui.components.parseRiskLevel
import com.invisibleshield.util.AndroidSystemActions

@Composable
fun QuarantineScreen(
    observations: List<ObservationRecordEntity>,
    onOpenApp: (String) -> Unit,
    onRescan: (String, ScanTrigger) -> Unit,
    onMarkReviewed: (String) -> Unit
) {
    val context = LocalContext.current

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = "Quarantine & Observation Queue",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Uncertain and high-risk apps remain here until explicitly reviewed or uninstalled. Apps are never auto-marked safe after a timer.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Text(
                    text = "OS Restriction Disclosure: An ordinary Android app cannot silently suspend or isolate third-party apps. Silent app suspension requires Device Owner (DPC) / OEM privileges. Use App Settings below to restrict permissions, battery, or uninstall.",
                    modifier = Modifier.padding(12.dp),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        if (observations.isEmpty()) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                ) {
                    Text(
                        text = "The quarantine queue is currently empty.",
                        modifier = Modifier.padding(16.dp),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            items(observations, key = { it.packageName }) { record ->
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onOpenApp(record.packageName) },
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(record.appLabel, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                                Text(record.packageName, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            RiskLabelChip(parseRiskLevel(record.currentRiskLevel), record.currentRiskScore)
                        }
                        Text(record.quarantineReason, style = MaterialTheme.typography.bodySmall)
                        Text(
                            text = "First detected: ${formatTimestamp(record.firstDetectedAtMillis)} · Last scanned: ${formatTimestamp(record.lastScannedAtMillis)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (record.previousRiskScore != null) {
                            Text(
                                text = "Score change: ${record.previousRiskScore} → ${record.currentRiskScore}",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = { onRescan(record.packageName, ScanTrigger.RESCAN_OBSERVATION) },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Rescan")
                            }
                            OutlinedButton(
                                onClick = { AndroidSystemActions.openAppInfoSettings(context, record.packageName) },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Settings")
                            }
                            Button(
                                onClick = { onMarkReviewed(record.packageName) },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Reviewed")
                            }
                        }
                    }
                }
            }
        }
    }
}
