package com.invisibleshield.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.content.pm.Signature
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date

/**
 * Real Android PackageManager security analyzer.
 * Collects metadata, permissions, accessibility declarations, signing certificates,
 * APK SHA-256 digest, and historical signature consistency without executing APK code.
 */
class PackageScanner(
    private val context: Context,
    private val threatIntelProvider: ThreatIntelProvider
) {
    private val pm: PackageManager = context.packageManager

    fun listVisiblePackages(): List<PackageInfo> {
        val flags = baseFlags()
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(flags)
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    suspend fun inspectAndAssess(
        packageName: String,
        previousSignatureSha256: Set<String>?,
        trigger: ScanTrigger
    ): Pair<AppInspectionData, RiskAssessment>? = withContext(Dispatchers.IO) {
        val pkgInfo = fetchPackageInfo(packageName) ?: return@withContext null
        val appInfo = pkgInfo.applicationInfo ?: return@withContext null

        val appLabel = try {
            pm.getApplicationLabel(appInfo).toString().ifBlank { packageName }
        } catch (_: Exception) {
            packageName
        }

        val isSystemApp = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val isUpdatedSystemApp = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        val isDebuggable = (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val isTestOnly = (appInfo.flags and ApplicationInfo.FLAG_TEST_ONLY) != 0
        val allowBackup = (appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0

        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.versionCode.toLong()
        }

        val (installerPkg, initiatingPkg) = readInstallerInfo(packageName)
        val (permissions, permissionsAvailable) = readPermissions(pkgInfo)
        val (accessibilityServices, servicesAvailable) = readAccessibilityServices(pkgInfo)
        val (certs, signingAvailable, hasMultipleSigners) = readSigningCertificates(pkgInfo)

        val (apkSize, apkSha256, apkHashError) = computeApkSha256(appInfo.sourceDir)
        val threatResult = if (apkSha256 != null) {
            threatIntelProvider.lookupSha256(apkSha256)
        } else {
            ThreatIntelLookupResult(configured = false, matchLabel = null, sourceName = null, error = null)
        }

        val inspection = AppInspectionData(
            packageName = packageName,
            appLabel = appLabel,
            versionName = pkgInfo.versionName ?: "Unknown",
            versionCode = versionCode,
            isSystemApp = isSystemApp,
            isUpdatedSystemApp = isUpdatedSystemApp,
            isDebuggable = isDebuggable,
            isTestOnly = isTestOnly,
            allowBackup = allowBackup,
            targetSdkVersion = appInfo.targetSdkVersion,
            minSdkVersion = appInfo.minSdkVersion,
            firstInstallTimeMillis = pkgInfo.firstInstallTime,
            lastUpdateTimeMillis = pkgInfo.lastUpdateTime,
            installerPackageName = installerPkg,
            initiatingPackageName = initiatingPkg,
            apkSizeBytes = apkSize,
            apkSha256 = apkSha256,
            apkHashError = apkHashError,
            permissions = permissions,
            permissionsAvailable = permissionsAvailable,
            accessibilityServices = accessibilityServices,
            servicesCheckAvailable = servicesAvailable,
            signingCertificates = certs,
            signingInfoAvailable = signingAvailable,
            hasMultipleSigners = hasMultipleSigners,
            previousSignatureSha256 = previousSignatureSha256,
            threatIntelConfigured = threatResult.configured,
            threatIntelMatchLabel = threatResult.matchLabel,
            threatIntelSourceName = threatResult.sourceName,
            threatIntelError = threatResult.error,
            scanTrigger = trigger
        )

        val assessment = RiskEngine.evaluate(inspection)
        inspection to assessment
    }

    private fun baseFlags(): Int {
        val signingFlag = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_SIGNATURES
        }
        return PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SERVICES or
            PackageManager.GET_META_DATA or
            signingFlag
    }

    private fun fetchPackageInfo(packageName: String): PackageInfo? {
        val flags = baseFlags()
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, flags)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            null
        } catch (_: Exception) {
            null
        }
    }

    private fun readInstallerInfo(packageName: String): Pair<String?, String?> {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val info = pm.getInstallSourceInfo(packageName)
                info.installingPackageName to info.initiatingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName) to null
            }
        } catch (_: Exception) {
            null to null
        }
    }

    private fun readPermissions(pkgInfo: PackageInfo): Pair<List<PermissionDetail>, Boolean> {
        val requested = pkgInfo.requestedPermissions ?: return emptyList<PermissionDetail>() to true
        val flags = pkgInfo.requestedPermissionsFlags
        val list = requested.mapIndexed { index, permName ->
            val isGranted = flags != null && index < flags.size &&
                (flags[index] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            val (isDangerous, protectionLabel) = resolveProtectionLevel(permName)
            PermissionDetail(
                name = permName,
                isDangerous = isDangerous,
                isGranted = isGranted,
                protectionLevelLabel = protectionLabel
            )
        }
        return list to true
    }

    private fun resolveProtectionLevel(permissionName: String): Pair<Boolean, String> {
        return try {
            val permInfo = pm.getPermissionInfo(permissionName, 0)
            val baseProtection = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                permInfo.protection
            } else {
                @Suppress("DEPRECATION")
                permInfo.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE
            }
            when (baseProtection) {
                PermissionInfo.PROTECTION_DANGEROUS -> true to "Dangerous"
                PermissionInfo.PROTECTION_SIGNATURE -> false to "Signature"
                PermissionInfo.PROTECTION_NORMAL -> false to "Normal"
                else -> false to "Other"
            }
        } catch (_: Exception) {
            false to "Unknown"
        }
    }

    private fun readAccessibilityServices(pkgInfo: PackageInfo): Pair<List<String>, Boolean> {
        val services = pkgInfo.services ?: return emptyList<String>() to true
        val matched = services
            .filter { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" }
            .map { it.name }
        return matched to true
    }

    private fun readSigningCertificates(pkgInfo: PackageInfo): Triple<List<SignatureCertInfo>, Boolean, Boolean> {
        val rawSignatures: Array<Signature>?
        var multipleSigners = false

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = pkgInfo.signingInfo ?: return Triple(emptyList(), false, false)
            multipleSigners = signingInfo.hasMultipleSigners()
            rawSignatures = if (multipleSigners) {
                signingInfo.apkContentsSigners
            } else {
                signingInfo.signingCertificateHistory
            }
        } else {
            @Suppress("DEPRECATION")
            rawSignatures = pkgInfo.signatures
            multipleSigners = (rawSignatures?.size ?: 0) > 1
        }

        if (rawSignatures.isNullOrEmpty()) {
            return Triple(emptyList(), false, multipleSigners)
        }

        val now = Date()
        val parsed = rawSignatures.mapNotNull { signature ->
            parseCertificate(signature.toByteArray(), now)
        }
        return Triple(parsed, parsed.isNotEmpty(), multipleSigners)
    }

    private fun parseCertificate(bytes: ByteArray, now: Date): SignatureCertInfo? {
        return try {
            val sha256 = digestHex(bytes, "SHA-256")
            val sha1 = digestHex(bytes, "SHA-1")
            val factory = CertificateFactory.getInstance("X.509")
            val cert = factory.generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
            val subjectDn = cert.subjectX500Principal?.name ?: "Unknown"
            val issuerDn = cert.issuerX500Principal?.name ?: "Unknown"
            val isDebugCert = subjectDn.contains("CN=Android Debug", ignoreCase = true) ||
                issuerDn.contains("CN=Android Debug", ignoreCase = true)
            SignatureCertInfo(
                sha256 = sha256,
                sha1 = sha1,
                subjectDn = subjectDn,
                issuerDn = issuerDn,
                validFromMillis = cert.notBefore.time,
                validUntilMillis = cert.notAfter.time,
                isExpired = now.after(cert.notAfter),
                isNotYetValid = now.before(cert.notBefore),
                isDebugCert = isDebugCert
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun computeApkSha256(sourceDir: String?): Triple<Long?, String?, String?> {
        if (sourceDir.isNullOrBlank()) {
            return Triple(null, null, "APK source directory unavailable.")
        }
        return try {
            val file = File(sourceDir)
            if (!file.exists() || !file.canRead()) {
                return Triple(null, null, "APK file cannot be read on this Android version or path.")
            }
            val digest = MessageDigest.getInstance("SHA-256")
            val buffer = ByteArray(16 * 1024)
            FileInputStream(file).use { input ->
                var read = input.read(buffer)
                while (read > 0) {
                    digest.update(buffer, 0, read)
                    read = input.read(buffer)
                }
            }
            Triple(file.length(), digest.digest().toHex(), null)
        } catch (ex: Exception) {
            Triple(null, null, "Unable to hash APK: ${ex.message ?: ex.javaClass.simpleName}")
        }
    }

    private fun digestHex(bytes: ByteArray, algorithm: String): String {
        val md = MessageDigest.getInstance(algorithm)
        return md.digest(bytes).toHex()
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02X".format(it) }
}
