package com.invisibleshield.ui.screens

import android.content.Intent
import android.net.Uri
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.invisibleshield.LinkGuardActivity
import com.invisibleshield.data.local.BlockedDomainEntity
import com.invisibleshield.data.local.ScannedLinkEntity
import com.invisibleshield.security.RiskLevel
import com.invisibleshield.ui.components.RiskLabelChip
import com.invisibleshield.ui.components.formatTimestamp
import com.invisibleshield.ui.components.parseRiskLevel
import com.invisibleshield.ui.theme.RiskHighColor
import com.invisibleshield.ui.theme.RiskLowColor
import com.invisibleshield.ui.theme.RiskUncertainColor
import com.invisibleshield.util.AndroidSystemActions

@Composable
fun LinkGuardScreen(
    scannedLinks: List<ScannedLinkEntity>,
    blockedDomains: List<BlockedDomainEntity>,
    autoOpenSafeLinks: Boolean,
    onToggleAutoOpenSafe: (Boolean) -> Unit,
    onBlockDomain: (String) -> Unit,
    onUnblockDomain: (String) -> Unit
) {
    val context = LocalContext.current
    var urlInput by remember { mutableStateOf("") }
    var blockInput by remember { mutableStateOf("") }

    val safeCount = scannedLinks.count { it.riskLevel == RiskLevel.LOW_RISK.name }
    val notSureCount = scannedLinks.count { it.riskLevel == RiskLevel.UNCERTAIN.name }
    val riskyCount = scannedLinks.count { it.riskLevel == RiskLevel.HIGH_RISK.name }

    fun openInLinkGuard(raw: String) {
        val cleaned = raw.trim()
        if (cleaned.isEmpty()) return
        val normalized = if (cleaned.contains("://")) cleaned else "https://$cleaned"
        val intent = Intent(context, LinkGuardActivity::class.java).apply {
            action = Intent.ACTION_VIEW
            data = Uri.parse(normalized)
        }
        context.startActivity(intent)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Link Guard", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                Text(
                    text = "Scan unknown links before opening. SAFE links forward to your browser; NOT SURE / RISKY links stop with a Leave Site button.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Scan Any Link", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = { urlInput = it },
                        placeholder = { Text("Paste link (e.g. https://example.com)") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    Button(
                        onClick = {
                            openInLinkGuard(urlInput)
                            urlInput = ""
                        },
                        enabled = urlInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Scan Link Now")
                    }
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                LinkStatCard("SAFE", safeCount.toString(), Modifier.weight(1f), RiskLowColor)
                LinkStatCard("NOT SURE", notSureCount.toString(), Modifier.weight(1f), RiskUncertainColor)
                LinkStatCard("RISKY", riskyCount.toString(), Modifier.weight(1f), RiskHighColor)
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Automatic Link Protection", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                            Text("Auto-open SAFE links", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                            Text(
                                "When a scanned link is SAFE, automatically forward it to your browser.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = autoOpenSafeLinks, onCheckedChange = onToggleAutoOpenSafe)
                    }
                    Text(
                        text = "How to scan WhatsApp / SMS links automatically:\n" +
                            "1) Set 'Invisible Shield Link Guard' as your default Browser App below (or choose it when Android asks 'Open with').\n" +
                            "2) Or long-press any suspicious message and tap Share → Invisible Shield Link Guard.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedButton(
                        onClick = { AndroidSystemActions.openDefaultAppsSettings(context) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Open Default Apps Settings")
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
                    Text("Blocked Domains (${blockedDomains.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = blockInput,
                            onValueChange = { blockInput = it },
                            placeholder = { Text("scam-site.xyz") },
                            modifier = Modifier.weight(1f),
                            singleLine = true
                        )
                        OutlinedButton(
                            onClick = {
                                if (blockInput.isNotBlank()) {
                                    onBlockDomain(blockInput)
                                    blockInput = ""
                                }
                            }
                        ) {
                            Text("Block")
                        }
                    }
                    blockedDomains.take(8).forEach { entry ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = entry.domain,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(onClick = { onUnblockDomain(entry.domain) }) {
                                Text("Unblock")
                            }
                        }
                    }
                }
            }
        }

        item {
            Text("Scanned Links History (${scannedLinks.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        }

        if (scannedLinks.isEmpty()) {
            item {
                Text(
                    text = "No links scanned yet. Paste a link above or share a message into Invisible Shield.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            items(scannedLinks, key = { it.id }) { item ->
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
                            Text(
                                text = item.host,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f).padding(end = 8.dp)
                            )
                            RiskLabelChip(parseRiskLevel(item.riskLevel), item.riskScore)
                        }
                        Text(
                            text = item.url,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = "Action: ${item.actionTaken} · ${formatTimestamp(item.scannedAtMillis)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun LinkStatCard(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    color: androidx.compose.ui.graphics.Color
) {
    Card(
        modifier = modifier,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, color = color)
        }
    }
}
