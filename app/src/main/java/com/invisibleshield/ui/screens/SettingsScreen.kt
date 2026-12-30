package com.invisibleshield.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.invisibleshield.ui.theme.RiskHighColor
import com.invisibleshield.ui.theme.RiskLowColor
import com.invisibleshield.ui.theme.RiskUncertainColor
import com.invisibleshield.util.BiometricAvailability
import com.invisibleshield.util.BiometricHelper
import com.invisibleshield.util.XiaomiCompatibilityHelper

@Composable
fun SettingsScreen(
    monitorEnabled: Boolean,
    includeSystemApps: Boolean,
    threatFeedUrl: String,
    threatIntelCount: Int,
    appLockEnabled: Boolean,
    appLockUseFingerprint: Boolean,
    appLockFingerprintConfirmed: Boolean,
    hasAppLockPin: Boolean,
    onToggleAppLock: (Boolean) -> Unit,
    onConfirmFingerprintEnabled: () -> Unit,
    onDisableFingerprint: () -> Unit,
    onSaveAppLockPin: (String) -> Boolean,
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
    var showPinDialog by remember { mutableStateOf(false) }
    var showFingerprintConfirmDialog by remember { mutableStateOf(false) }
    var newPin by remember { mutableStateOf("") }
    var confirmPin by remember { mutableStateOf("") }
    var pinError by remember { mutableStateOf<String?>(null) }
    var bioTestMessage by remember { mutableStateOf<String?>(null) }

    val osSummary = remember { XiaomiCompatibilityHelper.detectedOsSummary() }
    val isXiaomi = remember { XiaomiCompatibilityHelper.isXiaomiDevice() }
    val batteryExempt = remember(monitorEnabled) {
        XiaomiCompatibilityHelper.isIgnoringBatteryOptimizations(context)
    }
    val biometricStatus = remember(appLockEnabled) {
        BiometricHelper.checkAvailability(context)
    }
    val deviceLockSecure = remember(appLockEnabled) {
        BiometricHelper.isDeviceLockScreenSecure(context)
    }

    if (showPinDialog) {
        AlertDialog(
            onDismissRequest = {
                showPinDialog = false
                pinError = null
                newPin = ""
                confirmPin = ""
            },
            title = { Text(if (hasAppLockPin) "Change Backup PIN" else "Set Backup PIN") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Choose a 4–6 digit backup PIN so you can always unlock Invisible Shield even if fingerprint is unavailable.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = newPin,
                        onValueChange = { if (it.length <= 6 && it.all { c -> c in '0'..'9' }) newPin = it },
                        label = { Text("New PIN (4–6 digits)") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = confirmPin,
                        onValueChange = { if (it.length <= 6 && it.all { c -> c in '0'..'9' }) confirmPin = it },
                        label = { Text("Confirm PIN") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    pinError?.let {
                        Text(it, style = MaterialTheme.typography.bodySmall, color = RiskHighColor)
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        when {
                            newPin.length !in 4..6 -> pinError = "PIN must be 4 to 6 digits."
                            newPin != confirmPin -> pinError = "PINs do not match."
                            onSaveAppLockPin(newPin) -> {
                                showPinDialog = false
                                newPin = ""
                                confirmPin = ""
                                pinError = null
                            }
                        }
                    }
                ) {
                    Text("Save & Lock")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showPinDialog = false
                        newPin = ""
                        confirmPin = ""
                        pinError = null
                    }
                ) {
                    Text("Cancel")
                }
            }
        )
    }

    if (showFingerprintConfirmDialog) {
        val freshStatus = BiometricHelper.checkAvailability(context)
        AlertDialog(
            onDismissRequest = { showFingerprintConfirmDialog = false },
            title = { Text("Confirm This Phone's Fingerprint") },
            text = {
                Text(
                    if (freshStatus.canPrompt) {
                        "Are you sure you want to use THIS phone's enrolled fingerprint to lock and unlock Invisible Shield?\n\n" +
                            "Each phone only uses its own local fingerprint sensor — no fingerprint data is saved, copied, or shared with other phones. " +
                            "Tap 'Confirm & Verify' to scan your fingerprint once before applying."
                    } else {
                        "${freshStatus.title}: ${freshStatus.detail}\n\n" +
                            "Fingerprint unlock cannot be enabled until a fingerprint is enrolled on this phone. Your backup PIN stays active."
                    },
                    style = MaterialTheme.typography.bodySmall
                )
            },
            confirmButton = {
                if (freshStatus.canPrompt) {
                    Button(
                        onClick = {
                            showFingerprintConfirmDialog = false
                            val host = context as? FragmentActivity
                            if (host != null) {
                                BiometricHelper.showFingerprintPrompt(
                                    activity = host,
                                    title = "Confirm Fingerprint for App Lock",
                                    subtitle = "Scan your finger once to enable fingerprint unlock on this phone",
                                    negativeButtonText = "Cancel",
                                    onAuthenticated = {
                                        onConfirmFingerprintEnabled()
                                        bioTestMessage = "Fingerprint confirmed and enabled on this phone."
                                    },
                                    onError = { err ->
                                        bioTestMessage = "Fingerprint not applied: $err"
                                    }
                                )
                            } else {
                                bioTestMessage = "Could not start fingerprint prompt."
                            }
                        }
                    ) {
                        Text("Confirm & Verify")
                    }
                } else {
                    Button(
                        onClick = {
                            showFingerprintConfirmDialog = false
                            BiometricHelper.openBiometricEnrollSettings(context)
                        }
                    ) {
                        Text("Open Security Settings")
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { showFingerprintConfirmDialog = false }) {
                    Text("Cancel")
                }
            }
        )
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
                    Text("App Lock & Fingerprint", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                            Text("Lock Invisible Shield on open", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                            Text(
                                "Ask for your fingerprint (or backup PIN) every time you open Invisible Shield.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = appLockEnabled,
                            onCheckedChange = { enable ->
                                if (enable) {
                                    when {
                                        biometricStatus.canPrompt && !appLockFingerprintConfirmed -> showFingerprintConfirmDialog = true
                                        !hasAppLockPin && !(appLockUseFingerprint && appLockFingerprintConfirmed) -> showPinDialog = true
                                        else -> onToggleAppLock(true)
                                    }
                                } else {
                                    onToggleAppLock(false)
                                }
                            }
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                            Text("Use fingerprint first", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                            Text(
                                if (appLockUseFingerprint && appLockFingerprintConfirmed) {
                                    "Confirmed for this phone only. Asks for this phone's fingerprint before PIN."
                                } else {
                                    "Off by default on every phone. Requires confirmation + 1 fingerprint scan before enabling."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = appLockUseFingerprint && appLockFingerprintConfirmed,
                            onCheckedChange = { wantEnable ->
                                if (wantEnable) {
                                    showFingerprintConfirmDialog = true
                                } else {
                                    onDisableFingerprint()
                                }
                            },
                            enabled = appLockEnabled
                        )
                    }
                    Text(
                        text = "Sensor status: ${biometricStatus.title} · Phone screen lock: ${if (deviceLockSecure) "ON" else "OFF"}",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = when {
                            biometricStatus == BiometricAvailability.READY -> RiskLowColor
                            !deviceLockSecure -> RiskHighColor
                            else -> RiskUncertainColor
                        }
                    )
                    Text(
                        text = biometricStatus.detail,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    bioTestMessage?.let { msg ->
                        Text(msg, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { showPinDialog = true },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (hasAppLockPin) "Change PIN" else "Set Backup PIN")
                        }
                        OutlinedButton(
                            onClick = { BiometricHelper.openBiometricEnrollSettings(context) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Security Settings")
                        }
                    }
                    if (biometricStatus.canPrompt) {
                        OutlinedButton(
                            onClick = {
                                val host = context as? FragmentActivity
                                if (host != null) {
                                    BiometricHelper.showFingerprintPrompt(
                                        activity = host,
                                        title = "Test Fingerprint",
                                        subtitle = "Verify your fingerprint sensor works with Invisible Shield",
                                        negativeButtonText = "Cancel",
                                        onAuthenticated = { bioTestMessage = "Fingerprint verified successfully." },
                                        onError = { err -> bioTestMessage = err }
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Test Fingerprint Prompt")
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
