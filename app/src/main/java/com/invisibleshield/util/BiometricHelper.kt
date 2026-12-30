package com.invisibleshield.util

import android.app.KeyguardManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

enum class BiometricAvailability(val canPrompt: Boolean, val title: String, val detail: String) {
    READY(
        canPrompt = true,
        title = "Fingerprint / Biometric Ready",
        detail = "Android has an enrolled fingerprint or biometric. Invisible Shield will ask for it first when opened."
    ),
    NONE_ENROLLED(
        canPrompt = false,
        title = "No Fingerprint Enrolled",
        detail = "Sensor hardware may be present, but no fingerprint is registered in Android Settings yet. Use your backup PIN now — or enroll a fingerprint in Security Settings to enable automatic fingerprint unlock."
    ),
    NO_HARDWARE(
        canPrompt = false,
        title = "Not Reported by Android OS",
        detail = "Android reports no usable biometric sensor on this device/firmware. Your in-app backup PIN will protect Invisible Shield."
    ),
    HARDWARE_UNAVAILABLE(
        canPrompt = false,
        title = "Sensor Temporarily Unavailable",
        detail = "The biometric sensor is currently unavailable or disabled in system settings. Unlock with your backup PIN."
    ),
    SECURITY_UPDATE_REQUIRED(
        canPrompt = false,
        title = "Security Update Required",
        detail = "Android requires a system security update before biometric unlock can be used. Use your backup PIN."
    ),
    UNSUPPORTED(
        canPrompt = false,
        title = "Biometric Unsupported",
        detail = "This Android configuration does not support BiometricPrompt. Use your backup PIN."
    )
}

object BiometricHelper {
    private const val ALLOWED_BIOMETRICS = BIOMETRIC_STRONG or BIOMETRIC_WEAK

    fun checkAvailability(context: Context): BiometricAvailability {
        val manager = BiometricManager.from(context)
        return when (manager.canAuthenticate(ALLOWED_BIOMETRICS)) {
            BiometricManager.BIOMETRIC_SUCCESS -> BiometricAvailability.READY
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> BiometricAvailability.NONE_ENROLLED
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> BiometricAvailability.NO_HARDWARE
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> BiometricAvailability.HARDWARE_UNAVAILABLE
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> BiometricAvailability.SECURITY_UPDATE_REQUIRED
            else -> BiometricAvailability.UNSUPPORTED
        }
    }

    fun isDeviceLockScreenSecure(context: Context): Boolean {
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager ?: return false
        return km.isDeviceSecure
    }

    fun showFingerprintPrompt(
        activity: FragmentActivity,
        title: String = "Unlock Invisible Shield",
        subtitle: String = "Confirm your fingerprint to continue",
        negativeButtonText: String = "Use PIN",
        allowDeviceCredentialFallback: Boolean = false,
        onAuthenticated: () -> Unit,
        onError: (String) -> Unit
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                super.onAuthenticationSucceeded(result)
                onAuthenticated()
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                super.onAuthenticationError(errorCode, errString)
                if (errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON &&
                    errorCode != BiometricPrompt.ERROR_USER_CANCELED
                ) {
                    onError(errString.toString())
                }
            }

            override fun onAuthenticationFailed() {
                super.onAuthenticationFailed()
                onError("Fingerprint not recognized. Try again.")
            }
        }

        val useDeviceCred = allowDeviceCredentialFallback &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            isDeviceLockScreenSecure(activity)

        val builder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)

        if (useDeviceCred) {
            builder.setAllowedAuthenticators(
                BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
        } else {
            builder
                .setAllowedAuthenticators(ALLOWED_BIOMETRICS)
                .setNegativeButtonText(negativeButtonText)
        }

        runCatching {
            BiometricPrompt(activity, executor, callback).authenticate(builder.build())
        }.onFailure { err ->
            onError(err.message ?: "Could not open fingerprint prompt.")
        }
    }

    fun openBiometricEnrollSettings(context: Context): Boolean {
        val candidates = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                add(
                    Intent(Settings.ACTION_BIOMETRIC_ENROLL).apply {
                        putExtra(Settings.EXTRA_BIOMETRIC_AUTHENTICATORS_ALLOWED, ALLOWED_BIOMETRICS)
                    }
                )
            }
            add(Intent(Settings.ACTION_SECURITY_SETTINGS))
            add(Intent(Settings.ACTION_SETTINGS))
        }
        for (intent in candidates) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            try {
                context.startActivity(intent)
                return true
            } catch (_: ActivityNotFoundException) {
                continue
            } catch (_: Exception) {
                continue
            }
        }
        return false
    }
}
