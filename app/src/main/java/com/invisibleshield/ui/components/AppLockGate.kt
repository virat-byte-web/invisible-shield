package com.invisibleshield.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.invisibleshield.ui.theme.RiskHighColor
import com.invisibleshield.ui.theme.RiskLowColor
import com.invisibleshield.ui.theme.RiskUncertainColor
import com.invisibleshield.util.BiometricAvailability
import com.invisibleshield.util.BiometricHelper

/**
 * Shown ONCE on first launch on each phone (yours or a friend's) before enabling fingerprint lock.
 * Never activates or shares any fingerprint silently: requires explicit confirmation + 1 live scan.
 */
@Composable
fun FirstLaunchFingerprintSetup(
    activity: FragmentActivity,
    onConfirmedFingerprint: () -> Unit,
    onSkip: () -> Unit
) {
    val availability = remember { BiometricHelper.checkAvailability(activity) }
    var message by remember { mutableStateOf<String?>(null) }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Box(
                modifier = Modifier
                    .size(72.dp)
                    .background(MaterialTheme.colorScheme.primaryContainer, CircleShape),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Outlined.Fingerprint,
                    contentDescription = "Fingerprint setup",
                    modifier = Modifier.size(38.dp),
                    tint = MaterialTheme.colorScheme.onPrimaryContainer
                )
            }

            Spacer(modifier = Modifier.height(16.dp))

            Text(
                text = "Lock Invisible Shield?",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = if (availability.canPrompt) {
                    "Use THIS phone's fingerprint to open Invisible Shield directly every time?\n\n" +
                        "Each phone uses only its own local sensor — nothing is copied or shared between phones."
                } else {
                    "${availability.title}\n\n${availability.detail}"
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(22.dp))

            if (availability.canPrompt) {
                Button(
                    onClick = {
                        message = null
                        BiometricHelper.showFingerprintPrompt(
                            activity = activity,
                            title = "Confirm This Phone's Fingerprint",
                            subtitle = "Scan once to enable direct fingerprint lock",
                            negativeButtonText = "Cancel",
                            onAuthenticated = onConfirmedFingerprint,
                            onError = { err -> message = err }
                        )
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Outlined.Fingerprint, contentDescription = null)
                    Spacer(modifier = Modifier.size(8.dp))
                    Text("Confirm & Scan Fingerprint")
                }
            } else {
                Button(
                    onClick = { BiometricHelper.openBiometricEnrollSettings(activity) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Open Android Security Settings")
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            TextButton(
                onClick = onSkip,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Not Now (Change Later in Settings)")
            }

            message?.let { msg ->
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = msg,
                    style = MaterialTheme.typography.bodySmall,
                    color = RiskHighColor,
                    textAlign = TextAlign.Center
                )
            }
        }
    }
}

/**
 * Full-screen lock gate shown immediately before Invisible Shield's UI when App Lock is enabled.
 * After one-time per-device confirmation, launches Android's native fingerprint prompt directly.
 */
@Composable
fun AppLockGate(
    activity: FragmentActivity,
    useFingerprint: Boolean,
    fingerprintConfirmed: Boolean,
    hasPin: Boolean,
    onVerifyPin: (String) -> Boolean,
    onResetUnavailableLock: () -> Unit,
    onUnlocked: () -> Unit
) {
    val availability = remember { BiometricHelper.checkAvailability(activity) }
    val canUseBiometric = useFingerprint && fingerprintConfirmed && availability.canPrompt
    var pinInput by remember { mutableStateOf("") }
    var feedbackMessage by remember { mutableStateOf<String?>(null) }
    var autoPrompted by remember { mutableStateOf(false) }

    fun triggerFingerprint() {
        feedbackMessage = null
        BiometricHelper.showFingerprintPrompt(
            activity = activity,
            title = "Unlock Invisible Shield",
            subtitle = "Touch fingerprint sensor to continue",
            negativeButtonText = if (hasPin) "Use PIN" else "Cancel",
            allowDeviceCredentialFallback = !hasPin,
            onAuthenticated = onUnlocked,
            onError = { msg -> feedbackMessage = msg }
        )
    }

    fun submitPin() {
        if (onVerifyPin(pinInput)) {
            pinInput = ""
            feedbackMessage = null
            onUnlocked()
        } else {
            pinInput = ""
            feedbackMessage = "Incorrect PIN. Please try again."
        }
    }

    LaunchedEffect(canUseBiometric) {
        if (canUseBiometric && !autoPrompted) {
            autoPrompted = true
            triggerFingerprint()
        }
    }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Box(
                modifier = Modifier
                    .size(72.dp)
                    .background(MaterialTheme.colorScheme.primaryContainer, CircleShape),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = if (canUseBiometric) Icons.Outlined.Fingerprint else Icons.Outlined.Lock,
                    contentDescription = "Locked",
                    modifier = Modifier.size(36.dp),
                    tint = MaterialTheme.colorScheme.onPrimaryContainer
                )
            }

            Spacer(modifier = Modifier.height(16.dp))

            Text(
                text = "Invisible Shield Locked",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = when {
                    canUseBiometric && hasPin -> "Scan your fingerprint or enter your backup PIN."
                    canUseBiometric -> "Scan your fingerprint to open Invisible Shield."
                    hasPin -> "Enter your Invisible Shield backup PIN to unlock."
                    else -> "No enrolled fingerprint or backup PIN found on this phone."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(20.dp))

            if (canUseBiometric) {
                Button(
                    onClick = { triggerFingerprint() },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Outlined.Fingerprint, contentDescription = null)
                    Spacer(modifier = Modifier.size(8.dp))
                    Text("Unlock with Fingerprint")
                }
                Spacer(modifier = Modifier.height(12.dp))
            } else {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = availability.title,
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = if (availability == BiometricAvailability.READY) RiskLowColor else RiskUncertainColor
                        )
                        Text(
                            text = availability.detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                Spacer(modifier = Modifier.height(12.dp))
            }

            if (hasPin) {
                OutlinedTextField(
                    value = pinInput,
                    onValueChange = { next ->
                        if (next.length <= 6 && next.all { it in '0'..'9' }) {
                            pinInput = next
                            feedbackMessage = null
                        }
                    },
                    label = { Text("Backup PIN (4–6 digits)") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.NumberPassword,
                        imeAction = ImeAction.Done
                    ),
                    keyboardActions = KeyboardActions(onDone = { if (pinInput.length >= 4) submitPin() }),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                Button(
                    onClick = { submitPin() },
                    enabled = pinInput.length >= 4,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Outlined.Shield, contentDescription = null)
                    Spacer(modifier = Modifier.size(8.dp))
                    Text("Unlock with PIN")
                }
            }

            if (!canUseBiometric) {
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { BiometricHelper.openBiometricEnrollSettings(activity) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Open Android Security Settings")
                }
                if (!hasPin) {
                    Spacer(modifier = Modifier.height(8.dp))
                    TextButton(
                        onClick = onResetUnavailableLock,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Reset App Lock & Open")
                    }
                }
            }

            feedbackMessage?.let { msg ->
                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = msg,
                    style = MaterialTheme.typography.bodySmall,
                    color = RiskHighColor,
                    textAlign = TextAlign.Center
                )
            }
        }
    }
}
