package com.invisibleshield

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import com.invisibleshield.notify.SecurityNotifier
import com.invisibleshield.security.CheckResult
import com.invisibleshield.security.PermissionDetail
import com.invisibleshield.security.RiskFactor
import com.invisibleshield.security.RiskLevel
import com.invisibleshield.security.SignatureCertInfo
import com.invisibleshield.ui.components.CheckStatusChip
import com.invisibleshield.ui.components.formatTimestamp
import com.invisibleshield.ui.components.parseRiskLevel
import com.invisibleshield.ui.theme.InvisibleShieldTheme
import com.invisibleshield.ui.theme.RiskHighColor
import com.invisibleshield.ui.theme.RiskLowColor
import com.invisibleshield.ui.theme.RiskUncertainColor
import com.invisibleshield.util.AndroidSystemActions

/**
 * Full-screen post-install security result screen, inspired by Xiaomi Redmi Security Scanner.
 * Opened immediately when the user taps the automatic install/update scan result notification.
 *
 * Shows one of three clear results:
 * - SAFE (green, LOW_RISK — always accompanied by an honest non-guarantee note)
 * - NOT SURE (amber, UNCERTAIN — automatically added to Quarantine Review Queue)
 * - RISKY (red, HIGH_RISK — urgent warning + user-confirmed uninstall & App Settings actions)
 */
class ScanResultActivity : ComponentActivity() {

    private val targetPackage = mutableStateOf<String?>(null)

    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        targetPackage.value = intent?.getStringExtra(SecurityNotifier.EXTRA_OPEN_PACKAGE)
        val appInstance = application as InvisibleShieldApp
        val gson = Gson()

        setContent {
            InvisibleShieldTheme {
                val pkgName by targetPackage
                val pkg = pkgName
                val appEntity by (if (pkg != null) {
                    appInstance.repository.observeApp(pkg)
                } else {
                    null
                })?.collectAsState(initial = null) ?: remember { mutableStateOf(null) }

                Scaffold(
                    topBar = {
                        TopAppBar(
                            title = { Text("Security Scan Result") },
                            actions = {
                                IconButton(onClick = { finish() }) {
                                    Icon(Icons.Outlined.Close, contentDescription = "Close")
                                }
                            }
                        )
                    }
                ) { padding ->
                    val record = appEntity
                    if (pkg == null || record == null) {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(padding)
                                .padding(24.dp),
                            verticalArrangement = Arrangement.Center,
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Text(
                                text = "Loading scan result…",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                text = "If this app was uninstalled or cleared from history, no report is stored.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(modifier = Modifier.height(16.dp))
                            OutlinedButton(onClick = { finish() }) {
                                Text("Close")
                            }
                        }
                        return@Scaffold
                    }

                    val level = parseRiskLevel(record.riskLevel)
                    val bannerColor = when (level) {
                        RiskLevel.LOW_RISK -> RiskLowColor
                        RiskLevel.UNCERTAIN -> RiskUncertainColor
                        RiskLevel.HIGH_RISK -> RiskHighColor
                    }
                    val headlineText = when (level) {
                        RiskLevel.LOW_RISK -> "SAFE"
                        RiskLevel.UNCERTAIN -> "NOT SURE"
                        RiskLevel.HIGH_RISK -> "RISKY"
                    }
                    val subtitleText = when (level) {
                        RiskLevel.LOW_RISK -> "Low risk based on completed checks (${record.riskScore}/100). Not a guarantee of safety."
                        RiskLevel.UNCERTAIN -> "Automatically added to your Quarantine Review Queue (${record.riskScore}/100)."
                        RiskLevel.HIGH_RISK -> "Urgent security warning (${record.riskScore}/100). Review permissions or uninstall."
                    }

                    val checks: List<CheckResult> = remember(record.checksJson) {
                        runCatching {
                            gson.fromJson<List<CheckResult>>(
                                record.checksJson,
                                object : TypeToken<List<CheckResult>>() {}.type
                            )
                        }.getOrDefault(emptyList())
                    }
                    val factors: List<RiskFactor> = remember(record.factorsJson) {
                        runCatching {
                            gson.fromJson<List<RiskFactor>>(
                                record.factorsJson,
                                object : TypeToken<List<RiskFactor>>() {}.type
                            )
                        }.getOrDefault(emptyList())
                    }
                    val permissions: List<PermissionDetail> = remember(record.permissionsJson) {
                        runCatching {
                            gson.fromJson<List<PermissionDetail>>(
                                record.permissionsJson,
                                object : TypeToken<List<PermissionDetail>>() {}.type
                            )
                        }.getOrDefault(emptyList())
                    }
                    val certs: List<SignatureCertInfo> = remember(record.signingCertificatesJson) {
                        runCatching {
                            gson.fromJson<List<SignatureCertInfo>>(
                                record.signingCertificatesJson,
                                object : TypeToken<List<SignatureCertInfo>>() {}.type
                            )
                        }.getOrDefault(emptyList())
                    }
                    val dangerousPerms = permissions.filter { it.isDangerous }

                    LazyColumn(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(padding),
                        contentPadding = PaddingValues(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        // Full-width Xiaomi-style colored security result hero banner
                        item {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(bannerColor, RoundedCornerShape(16.dp))
                                    .padding(22.dp)
                            ) {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        Icon(
                                            imageVector = Icons.Outlined.Shield,
                                            contentDescription = null,
                                            tint = Color.White
                                        )
                                        Text(
                                            text = headlineText,
                                            style = MaterialTheme.typography.headlineMedium,
                                            fontWeight = FontWeight.Bold,
                                            color = Color.White
                                        )
                                    }
                                    Text(
                                        text = record.appLabel,
                                        style = MaterialTheme.typography.titleLarge,
                                        fontWeight = FontWeight.SemiBold,
                                        color = Color.White
                                    )
                                    Text(
                                        text = record.packageName,
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = Color.White.copy(alpha = 0.9f)
                                    )
                                    Text(
                                        text = subtitleText,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = Color.White.copy(alpha = 0.95f)
                                    )
                                    Text(
                                        text = "v${record.versionName} · Trigger: ${record.scanTrigger} · Scanned ${formatTimestamp(record.lastScannedAtMillis)}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = Color.White.copy(alpha = 0.85f)
                                    )
                                }
                            }
                        }

                        // Primary actions matching risk classification
                        item {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                if (level == RiskLevel.HIGH_RISK) {
                                    Button(
                                        onClick = { AndroidSystemActions.requestUserConfirmedUninstall(this@ScanResultActivity, record.packageName) },
                                        colors = ButtonDefaults.buttonColors(containerColor = RiskHighColor),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text("Uninstall App (User Confirmed)")
                                    }
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    OutlinedButton(
                                        onClick = { AndroidSystemActions.openAppInfoSettings(this@ScanResultActivity, record.packageName) },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text("App Settings")
                                    }
                                    Button(
                                        onClick = {
                                            val mainIntent = Intent(this@ScanResultActivity, MainActivity::class.java).apply {
                                                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                                                putExtra(SecurityNotifier.EXTRA_OPEN_PACKAGE, record.packageName)
                                            }
                                            startActivity(mainIntent)
                                            finish()
                                        },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text("Full Report")
                                    }
                                }
                                OutlinedButton(
                                    onClick = { finish() },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("Done")
                                }
                            }
                        }

                        // Honest isolation / safety disclosure
                        item {
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                            ) {
                                Text(
                                    text = when (level) {
                                        RiskLevel.LOW_RISK -> "Permission and certificate analysis alone cannot detect every threat. SAFE means low risk based on available checks, not a guarantee."
                                        RiskLevel.UNCERTAIN -> "This app is listed in your local Quarantine Review Queue. Ordinary Android apps cannot silently isolate other apps — use App Settings to restrict permissions or battery if needed."
                                        RiskLevel.HIGH_RISK -> "Urgent: Strong risk indicators were found. Invisible Shield cannot silently uninstall or suspend apps without Device Owner/OEM access. Use Uninstall or App Settings above."
                                    },
                                    modifier = Modifier.padding(12.dp),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }

                        if (factors.isNotEmpty()) {
                            item {
                                Text("Risk Findings", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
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
                            Text(
                                "Permission Findings (${dangerousPerms.size} dangerous / ${permissions.size} total)",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                        if (dangerousPerms.isEmpty()) {
                            item {
                                Text(
                                    text = if (permissions.isEmpty()) "No permissions declared." else "No dangerous-level permissions declared.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        } else {
                            items(dangerousPerms, key = { it.name }) { perm ->
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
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
                                        text = if (perm.isGranted) "Granted" else "Not granted",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (perm.isGranted) RiskHighColor else MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }

                        item {
                            Text("Signing Certificate", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        }
                        if (certs.isEmpty()) {
                            item {
                                Text(
                                    "NOT CHECKED — Signing certificate information was unavailable.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        } else {
                            items(certs) { cert ->
                                Card(
                                    modifier = Modifier.fillMaxWidth(),
                                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                                ) {
                                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                        Text("SHA-256: ${cert.sha256}", style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                                        Text("Subject: ${cert.subjectDn}", style = MaterialTheme.typography.bodySmall)
                                        Text("Issuer: ${cert.issuerDn}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }
                        }

                        item {
                            Text("Completed Security Checks (${checks.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        }
                        items(checks, key = { it.id }) { check ->
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
                            ) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(check.title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f).padding(end = 8.dp))
                                        CheckStatusChip(check.status)
                                    }
                                    Text(check.summary, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        targetPackage.value = intent.getStringExtra(SecurityNotifier.EXTRA_OPEN_PACKAGE)
    }
}
