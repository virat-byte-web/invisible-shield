package com.invisibleshield.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.invisibleshield.ui.theme.RiskHighColor
import com.invisibleshield.util.XiaomiCompatibilityHelper

@Composable
fun SettingsScreen(
    monitorEnabled: Boolean,
    includeSystemApps: Boolean,
    threatFeedUrl: String,
    threatIntelCount: Int,
    onToggleMonitor: (Boolean) -> Unit,
    onToggleSystemApps: (Boolean) -> Unit,
    onThreatFeedUrlChange: (String) -> Unit,
    onSyncThreatFeed: () -> Unit,
    onAddLocalHash: (String, String) -> Unit,
    onRequestNotificationPermission: () -> Unit,
    onClearHistory: () -> Unit
) {
    val context = LocalContext.current
    var manualHash by remember { mutableStateOf("") }
    var manualLabel by remember { mutableStateOf("") }
    val osSummary = remember { XiaomiCompatibilityHelper.detectedOsSummary() }
    val isXiaomi = remember { XiaomiCompatibilityHelper.isXiaomiDevice() }
    val batteryExempt = remember(monitorEnabled) {
        XiaomiCompatibilityHelper.isIgnoringBatteryOptimizations(context)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Text("Settings & Privacy", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Automatic Install Detection", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                            Text("Real-time foreground monitor", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                            Text(
                                "Registers a dynamic BroadcastReceiver for instant PACKAGE_ADDED/REPLACED detection and posts SAFE / NOT SURE / RISKY notifications automatically.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = monitorEnabled, onCheckedChange = onToggleMonitor)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                            Text("Include system apps", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                            Text(
                                "Show pre-installed system packages in Scans and Dashboard lists.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = includeSystemApps, onCheckedChange = onToggleSystemApps)
                    }
                    OutlinedButton(onClick = onRequestNotificationPermission, modifier = Modifier.fillMaxWidth()) {
                        Text("Check / Request Notification Permission")
                    }
                }
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = if (isXiaomi) "Redmi / HyperOS / MIUI Setup" else "Background & Battery Compatibility",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Detected: $osSummary",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = "Battery optimization exempt: ${if (batteryExempt) "YES" else "NO"}. On Xiaomi Redmi phones (HyperOS/MIUI), enable AutoStart, set Battery Saver to 'No restrictions', and allow Floating Notifications so post-install scan notifications appear reliably. Invisible Shield never modifies or replaces Xiaomi's built-in Security app.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { XiaomiCompatibilityHelper.openAutoStartSettings(context) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("AutoStart")
                        }
                        OutlinedButton(
                            onClick = { XiaomiCompatibilityHelper.openBatterySaverSettings(context) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Battery Saver")
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { XiaomiCompatibilityHelper.openOwnNotificationSettings(context) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Notifications")
                        }
                        OutlinedButton(
                            onClick = { XiaomiCompatibilityHelper.openOtherPermissionsSettings(context) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Other Perms")
                        }
                    }
                }
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Threat Intelligence (Optional)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text(
                        text = "Local indicators loaded: $threatIntelCount. When 0, Threat Intelligence checks honestly report NOT CHECKED. " +
                            "Syncing an HTTPS feed only downloads public SHA-256 hashes — no installed app data or APKs are uploaded.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = threatFeedUrl,
                        onValueChange = onThreatFeedUrlChange,
                        label = { Text("HTTPS JSON feed URL (optional)") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    Button(onClick = onSyncThreatFeed, modifier = Modifier.fillMaxWidth()) {
                        Text("Sync HTTPS Feed")
                    }
                    OutlinedTextField(
                        value = manualHash,
                        onValueChange = { manualHash = it },
                        label = { Text("Add local SHA-256 hash (64 hex)") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = manualLabel,
                        onValueChange = { manualLabel = it },
                        label = { Text("Indicator label") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    OutlinedButton(
                        onClick = {
                            onAddLocalHash(manualHash, manualLabel)
                            manualHash = ""
                            manualLabel = ""
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Add Local Indicator")
                    }
                }
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Privacy & Platform Limits", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text("• All scan results, history, and notes are stored locally in Room SQLite.", style = MaterialTheme.typography.bodySmall)
                    Text("• Does not collect OTPs, passwords, banking details, or private messages.", style = MaterialTheme.typography.bodySmall)
                    Text("• Does not execute unknown APKs, request root, or silently uninstall apps.", style = MaterialTheme.typography.bodySmall)
                    Text("• Does not modify or replace Xiaomi's built-in Redmi Security scanner.", style = MaterialTheme.typography.bodySmall)
                    Text("• Cannot silently suspend arbitrary apps without Device Owner or OEM privileges.", style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(
                        onClick = onClearHistory,
                        modifier = Modifier.fillMaxWidth().padding(top = 6.dp)
                    ) {
                        Text("Clear Local Scan History", color = RiskHighColor)
                    }
                }
            }
        }
    }
}
