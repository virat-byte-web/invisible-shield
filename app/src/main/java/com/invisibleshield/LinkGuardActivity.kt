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
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.invisibleshield.security.LinkAssessment
import com.invisibleshield.security.RiskLevel
import com.invisibleshield.security.UrlScanner
import com.invisibleshield.ui.components.CheckStatusChip
import com.invisibleshield.ui.theme.InvisibleShieldTheme
import com.invisibleshield.ui.theme.RiskHighColor
import com.invisibleshield.ui.theme.RiskLowColor
import com.invisibleshield.ui.theme.RiskUncertainColor
import com.invisibleshield.util.AndroidSystemActions
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Invisible Shield Link Guard — intercepts http/https links (via ACTION_VIEW when selected as
 * default or via Open With) and shared messages/URLs (via ACTION_SEND).
 *
 * Behavior:
 * - SAFE: automatically opens the link in a real external web browser (excluding Invisible Shield
 *   to prevent intent loops) and closes cleanly (if autoOpenSafeLinks is enabled).
 * - NOT SURE / RISKY: blocks auto-opening and displays a clear full-screen warning with
 *   a prominent "Leave Site" button, Block Domain option, and confirmation-gated "Open Anyway".
 */
class LinkGuardActivity : ComponentActivity() {

    private val incomingUrl = mutableStateOf<String?>(null)
    private val incomingSource = mutableStateOf("LINK_INTERCEPT")

    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        extractIncomingIntent(intent)

        val appInstance = application as InvisibleShieldApp

        setContent {
            InvisibleShieldTheme {
                val url by incomingUrl
                val source by incomingSource
                val scope = rememberCoroutineScope()

                var assessment by remember { mutableStateOf<LinkAssessment?>(null) }
                var recordId by remember { mutableLongStateOf(-1L) }
                var isOpeningSafe by remember { mutableStateOf(false) }
                var showOpenAnywayDialog by remember { mutableStateOf(false) }
                var domainBlocked by remember { mutableStateOf(false) }

                LaunchedEffect(url) {
                    val target = url
                    if (target.isNullOrBlank()) return@LaunchedEffect
                    assessment = null
                    isOpeningSafe = false
                    domainBlocked = false
                    val (id, result) = appInstance.repository.scanAndRecordLink(
                        rawUrl = target,
                        source = source,
                        initialAction = "SCANNED"
                    )
                    recordId = id
                    assessment = result

                    if (result.riskLevel == RiskLevel.LOW_RISK &&
                        result.isValidWebUrl &&
                        appInstance.repository.preferences.autoOpenSafeLinks
                    ) {
                        isOpeningSafe = true
                        appInstance.repository.updateLinkAction(id, "AUTO_OPENED")
                        delay(550)
                        AndroidSystemActions.openUrlInExternalBrowser(this@LinkGuardActivity, result.normalizedUrl)
                        finish()
                    }
                }

                val current = assessment

                if (showOpenAnywayDialog && current != null) {
                    AlertDialog(
                        onDismissRequest = { showOpenAnywayDialog = false },
                        title = {
                            Text(
                                text = if (current.riskLevel == RiskLevel.HIGH_RISK) "Open RISKY Link?" else "Open Unverified Link?"
                            )
                        },
                        text = {
                            Text(
                                "This link scored ${current.score}/100 (${current.riskLevel.displayLabel}). " +
                                    "Do NOT enter OTPs, banking PINs, passwords, or install APK files from this website.\n\n${current.host}"
                            )
                        },
                        confirmButton = {
                            TextButton(
                                onClick = {
                                    showOpenAnywayDialog = false
                                    scope.launch {
                                        appInstance.repository.updateLinkAction(recordId, "OPENED_ANYWAY")
                                        AndroidSystemActions.openUrlInExternalBrowser(this@LinkGuardActivity, current.normalizedUrl)
                                        finish()
                                    }
                                }
                            ) {
                                Text("Open Anyway", color = RiskHighColor)
                            }
                        },
                        dismissButton = {
                            Button(onClick = { showOpenAnywayDialog = false }) {
                                Text("Leave Site")
                            }
                        }
                    )
                }

                Scaffold(
                    topBar = {
                        TopAppBar(
                            title = { Text("Link Guard") },
                            actions = {
                                IconButton(
                                    onClick = {
                                        scope.launch {
                                            if (recordId > 0L) appInstance.repository.updateLinkAction(recordId, "LEFT_SITE")
                                            finish()
                                        }
                                    }
                                ) {
                                    Icon(Icons.Outlined.Close, contentDescription = "Close")
                                }
                            }
                        )
                    }
                ) { padding ->
                    if (url.isNullOrBlank()) {
                        Column(
                            modifier = Modifier.fillMaxSize().padding(padding).padding(24.dp),
                            verticalArrangement = Arrangement.Center,
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Icon(Icons.Outlined.Link, contentDescription = null)
                            Spacer(modifier = Modifier.height(10.dp))
                            Text("No web link found in this message.", style = MaterialTheme.typography.titleMedium)
                            Spacer(modifier = Modifier.height(16.dp))
                            Button(onClick = { finish() }) {
                                Text("Close")
                            }
                        }
                        return@Scaffold
                    }

                    if (current == null || isOpeningSafe) {
                        Column(
                            modifier = Modifier.fillMaxSize().padding(padding).padding(24.dp),
                            verticalArrangement = Arrangement.Center,
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            CircularProgressIndicator()
                            Spacer(modifier = Modifier.height(16.dp))
                            Text(
                                text = if (isOpeningSafe) "SAFE — Opening in your browser…" else "Scanning link before opening…",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = if (isOpeningSafe) RiskLowColor else MaterialTheme.colorScheme.onSurface
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = current?.host ?: url.orEmpty(),
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(modifier = Modifier.height(16.dp))
                            OutlinedButton(onClick = { finish() }) {
                                Text("Cancel")
                            }
                        }
                        return@Scaffold
                    }

                    LinkResultBody(
                        modifier = Modifier.fillMaxSize().padding(padding),
                        assessment = current,
                        domainBlocked = domainBlocked,
                        onLeaveSite = {
                            scope.launch {
                                appInstance.repository.updateLinkAction(recordId, "LEFT_SITE")
                                finish()
                            }
                        },
                        onBlockAndLeave = {
                            if (current.host.isNotEmpty()) {
                                scope.launch {
                                    appInstance.repository.blockDomain(
                                        domain = current.host,
                                        reason = "Blocked from Link Guard (${current.riskLevel.displayLabel} · ${current.score}/100)"
                                    )
                                    appInstance.repository.updateLinkAction(recordId, "BLOCKED")
                                    domainBlocked = true
                                    delay(350)
                                    finish()
                                }
                            }
                        },
                        onOpenSite = {
                            if (current.riskLevel == RiskLevel.LOW_RISK) {
                                scope.launch {
                                    appInstance.repository.updateLinkAction(recordId, "AUTO_OPENED")
                                    AndroidSystemActions.openUrlInExternalBrowser(this@LinkGuardActivity, current.normalizedUrl)
                                    finish()
                                }
                            } else {
                                showOpenAnywayDialog = true
                            }
                        }
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        extractIncomingIntent(intent)
    }

    private fun extractIncomingIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            Intent.ACTION_VIEW -> {
                incomingSource.value = "LINK_INTERCEPT"
                incomingUrl.value = intent.dataString
            }
            Intent.ACTION_SEND -> {
                incomingSource.value = "SHARED_TEXT"
                val shared = intent.getStringExtra(Intent.EXTRA_TEXT)
                incomingUrl.value = UrlScanner.extractFirstUrl(shared)
            }
        }
    }
}

@Composable
private fun LinkResultBody(
    modifier: Modifier = Modifier,
    assessment: LinkAssessment,
    domainBlocked: Boolean,
    onLeaveSite: () -> Unit,
    onBlockAndLeave: () -> Unit,
    onOpenSite: () -> Unit
) {
    val bannerColor = when (assessment.riskLevel) {
        RiskLevel.LOW_RISK -> RiskLowColor
        RiskLevel.UNCERTAIN -> RiskUncertainColor
        RiskLevel.HIGH_RISK -> RiskHighColor
    }

    LazyColumn(
        modifier = modifier,
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(bannerColor, RoundedCornerShape(16.dp))
                    .padding(20.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(Icons.Outlined.Shield, contentDescription = null, tint = Color.White)
                        Text(
                            text = assessment.riskLevel.displayLabel,
                            style = MaterialTheme.typography.headlineMedium,
                            fontWeight = FontWeight.Bold,
                            color = Color.White
                        )
                    }
                    Text(
                        text = if (assessment.host.isNotEmpty()) assessment.host else "Unknown link",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = Color.White
                    )
                    Text(
                        text = assessment.summaryStatement,
                        style = MaterialTheme.typography.bodyMedium,
                        color = Color.White.copy(alpha = 0.95f)
                    )
                    Text(
                        text = assessment.normalizedUrl,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = Color.White.copy(alpha = 0.85f)
                    )
                }
            }
        }

        // Primary safe action buttons: Leave Site is prominent whenever harmful/uncertain
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (assessment.riskLevel == RiskLevel.LOW_RISK && assessment.isValidWebUrl) {
                    Button(
                        onClick = onOpenSite,
                        colors = ButtonDefaults.buttonColors(containerColor = RiskLowColor),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Open Link in Browser")
                    }
                    OutlinedButton(onClick = onLeaveSite, modifier = Modifier.fillMaxWidth()) {
                        Text("Close")
                    }
                } else {
                    Button(
                        onClick = onLeaveSite,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (assessment.riskLevel == RiskLevel.HIGH_RISK) RiskHighColor else RiskUncertainColor
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Leave Site (Stay Safe)")
                    }
                    if (assessment.host.isNotEmpty() && !domainBlocked) {
                        OutlinedButton(onClick = onBlockAndLeave, modifier = Modifier.fillMaxWidth()) {
                            Text("Block Domain & Leave")
                        }
                    }
                    if (assessment.isValidWebUrl) {
                        TextButton(onClick = onOpenSite, modifier = Modifier.fillMaxWidth()) {
                            Text(
                                text = "Open Anyway (Not Recommended)",
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Text(
                    text = "Privacy note: Links are analyzed locally on your phone without uploading your browsing history. " +
                        "Never enter OTPs, passwords, or banking PINs on unknown websites.",
                    modifier = Modifier.padding(12.dp),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        if (assessment.factors.isNotEmpty()) {
            item {
                Text("Why This Link Was Flagged", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            }
            items(assessment.factors) { factor ->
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
            Text("Security Checks (${assessment.checks.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        }
        items(assessment.checks, key = { it.id }) { check ->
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
                    Text(check.summary, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
                    Text(check.details, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}
