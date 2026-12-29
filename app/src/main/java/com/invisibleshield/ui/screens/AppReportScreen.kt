package com.invisibleshield.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import com.invisibleshield.data.local.ObservationRecordEntity
import com.invisibleshield.data.local.ScanHistoryEntity
import com.invisibleshield.data.local.ScannedAppEntity
import com.invisibleshield.security.CheckResult
import com.invisibleshield.security.PermissionDetail
import com.invisibleshield.security.RiskFactor
import com.invisibleshield.security.RiskLevel
import com.invisibleshield.security.SignatureCertInfo
import com.invisibleshield.ui.components.CheckStatusChip
import com.invisibleshield.ui.components.RiskLabelChip
import com.invisibleshield.ui.components.formatTimestamp
import com.invisibleshield.ui.components.parseRiskLevel
import com.invisibleshield.ui.theme.RiskHighColor
import com.invisibleshield.util.AndroidSystemActions

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppReportScreen(
    app: ScannedAppEntity?,
    history: List<ScanHistoryEntity>,
    observation: ObservationRecordEntity?,
    onBack: () -> Unit,
    onRescan: (String) -> Unit,
    onMarkReviewed: (String) -> Unit,
    onKeepUnderObservation: (String) -> Unit,
    onSaveNotes: (String, String) -> Unit
) {
    val context = LocalContext.current
    val gson = remember { Gson() }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(app?.appLabel ?: "Security Report", maxLines = 1) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
            )
        }
    ) { padding ->
        if (app == null) {
            Column(modifier = Modifier.padding(padding).padding(16.dp)) {
                Text("No scan record found for this package.")
            }
            return@Scaffold
        }

        val riskLevel = parseRiskLevel(app.riskLevel)
        val checks: List<CheckResult> = remember(app.checksJson) {
            runCatching {
                gson.fromJson<List<CheckResult>>(
                    app.checksJson,
                    object : TypeToken<List<CheckResult>>() {}.type
                )
            }.getOrDefault(emptyList())
        }
        val factors: List<RiskFactor> = remember(app.factorsJson) {
            runCatching {
                gson.fromJson<List<RiskFactor>>(
                    app.factorsJson,
                    object : TypeToken<List<RiskFactor>>() {}.type
                )
            }.getOrDefault(emptyList())
        }
        val permissions: List<PermissionDetail> = remember(app.permissionsJson) {
            runCatching {
                gson.fromJson<List<PermissionDetail>>(
                    app.permissionsJson,
                    object : TypeToken<List<PermissionDetail>>() {}.type
                )
            }.getOrDefault(emptyList())
        }
        val certs: List<SignatureCertInfo> = remember(app.signingCertificatesJson) {
            runCatching {
                gson.fromJson<List<SignatureCertInfo>>(
                    app.signingCertificatesJson,
                    object : TypeToken<List<SignatureCertInfo>>() {}.type
                )
            }.getOrDefault(emptyList())
        }
        val accessibilityServices: List<String> = remember(app.accessibilityServicesJson) {
            runCatching {
                gson.fromJson<List<String>>(
                    app.accessibilityServicesJson,
                    object : TypeToken<List<String>>() {}.type
                )
            }.getOrDefault(emptyList())
        }

        var notesText by remember(observation?.userNotes) {
            mutableStateOf(observation?.userNotes ?: "")
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(app.appLabel, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                                Text(
                                    app.packageName,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            RiskLabelChip(riskLevel, app.riskScore)
                        }
                        Text(app.summaryStatement, style = MaterialTheme.typography.bodyMedium)
                        Text(
                            text = "Version ${app.versionName} (${app.versionCode}) · Target API ${app.targetSdkVersion} · Installer: ${app.installerPackageName ?: "Unknown"}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = "First installed: ${formatTimestamp(app.firstInstallTimeMillis)} · Last scanned: ${formatTimestamp(app.lastScannedAtMillis)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (app.previousRiskScore != null) {
                            Text(
                                text = "Previous score: ${app.previousRiskScore}/100 → Current score: ${app.riskScore}/100",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(onClick = { onRescan(app.packageName) }, modifier = Modifier.weight(1f)) {
                                Text("Rescan App")
                            }
                            OutlinedButton(
                                onClick = { AndroidSystemActions.openAppInfoSettings(context, app.packageName) },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("App Settings")
                            }
                        }
                    }
                }
            }

            if (riskLevel == RiskLevel.HIGH_RISK || riskLevel == RiskLevel.UNCERTAIN) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = if (riskLevel == RiskLevel.HIGH_RISK) "Urgent Actions" else "Android-Supported Restriction Options",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = if (riskLevel == RiskLevel.HIGH_RISK) RiskHighColor else MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "Note: Ordinary Android apps cannot silently suspend or isolate other apps. True isolation requires Device Owner (DPC) or OEM privileges. Use the Android system screens below to revoke permissions, restrict battery/background access, force stop, or uninstall.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    onClick = { AndroidSystemActions.openAppNotificationSettings(context, app.packageName) },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Notifications")
                                }
                                Button(
                                    onClick = { AndroidSystemActions.requestUserConfirmedUninstall(context, app.packageName) },
                                    colors = ButtonDefaults.buttonColors(containerColor = RiskHighColor),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Uninstall")
                                }
                            }
                            if (accessibilityServices.isNotEmpty()) {
                                OutlinedButton(
                                    onClick = { AndroidSystemActions.openAccessibilitySettings(context) },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("Open Accessibility Settings")
                                }
                            }
                            if (permissions.any { it.name == "android.permission.SYSTEM_ALERT_WINDOW" }) {
                                OutlinedButton(
                                    onClick = { AndroidSystemActions.openOverlayPermissionSettings(context, app.packageName) },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("Open Overlay Permission Settings")
                                }
                            }
                        }
                    }
                }
            }

            if (factors.isNotEmpty()) {
                item {
                    Text("Score Breakdown", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                }
                items(factors) { factor ->
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(factor.reason, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f).padding(end = 8.dp))
                            Text(
                                "+${factor.points}",
                                style = MaterialTheme.typography.titleSmall,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }
            }

            item {
                Text("Security Checks", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            }
            items(checks, key = { it.id }) { check ->
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(check.title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f).padding(end = 8.dp))
                            CheckStatusChip(check.status)
                        }
                        Text(check.summary, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
                        Text(check.details, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }

            if (observation != null) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Observation Record", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            Text(
                                text = "Status: ${observation.status} · First detected: ${formatTimestamp(observation.firstDetectedAtMillis)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text("Reason: ${observation.quarantineReason}", style = MaterialTheme.typography.bodySmall)
                            OutlinedTextField(
                                value = notesText,
                                onValueChange = { notesText = it },
                                label = { Text("Local reviewer notes") },
                                modifier = Modifier.fillMaxWidth(),
                                minLines = 2
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(onClick = { onSaveNotes(app.packageName, notesText) }, modifier = Modifier.weight(1f)) {
                                    Text("Save Notes")
                                }
                                Button(onClick = { onMarkReviewed(app.packageName) }, modifier = Modifier.weight(1f)) {
                                    Text("Mark Reviewed")
                                }
                            }
                            OutlinedButton(
                                onClick = { onKeepUnderObservation(app.packageName) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("Keep Under Observation")
                            }
                        }
                    }
                }
            }

            if (certs.isNotEmpty()) {
                item {
                    Text("Signing Certificate", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                }
                items(certs) { cert ->
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("SHA-256: ${cert.sha256}", style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                            Text("Subject: ${cert.subjectDn}", style = MaterialTheme.typography.bodySmall)
                            Text("Valid: ${formatTimestamp(cert.validFromMillis)} to ${formatTimestamp(cert.validUntilMillis)}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }

            item {
                Text("Requested Permissions (${permissions.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            }
            if (permissions.isEmpty()) {
                item { Text("No permissions requested.", style = MaterialTheme.typography.bodySmall) }
            } else {
                items(permissions, key = { it.name }) { perm ->
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = perm.name.substringAfter("android.permission."),
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.weight(1f).padding(end = 8.dp)
                        )
                        Text(
                            text = "${perm.protectionLevelLabel} · ${if (perm.isGranted) "Granted" else "Not granted"}",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (perm.isDangerous) RiskHighColor else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            item {
                Spacer(modifier = Modifier.height(4.dp))
                Text("Scan History (${history.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            }
            items(history, key = { "hist_${it.id}" }) { item ->
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("v${item.versionName} · ${item.trigger}", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                            Text(formatTimestamp(item.scannedAtMillis), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        RiskLabelChip(parseRiskLevel(item.riskLevel), item.riskScore)
                    }
                }
            }
        }
    }
}
