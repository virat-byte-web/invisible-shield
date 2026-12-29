package com.invisibleshield.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RiskEngineTest {

    private fun baseInspection(
        packageName: String = "com.example.harmless",
        installer: String? = "com.android.vending",
        permissions: List<PermissionDetail> = emptyList(),
        accessibilityServices: List<String> = emptyList(),
        signingCerts: List<SignatureCertInfo> = listOf(
            SignatureCertInfo(
                sha256 = "A".repeat(64),
                sha1 = "B".repeat(40),
                subjectDn = "CN=Example Release",
                issuerDn = "CN=Example Release",
                validFromMillis = System.currentTimeMillis() - 10_000_000L,
                validUntilMillis = System.currentTimeMillis() + 100_000_000L,
                isExpired = false,
                isNotYetValid = false,
                isDebugCert = false
            )
        ),
        signingAvailable: Boolean = true,
        permissionsAvailable: Boolean = true,
        previousSig: Set<String>? = null,
        threatConfigured: Boolean = false,
        threatMatch: String? = null
    ) = AppInspectionData(
        packageName = packageName,
        appLabel = "Test App",
        versionName = "1.0.0",
        versionCode = 1L,
        isSystemApp = false,
        isUpdatedSystemApp = false,
        isDebuggable = false,
        isTestOnly = false,
        allowBackup = false,
        targetSdkVersion = 34,
        minSdkVersion = 26,
        firstInstallTimeMillis = System.currentTimeMillis(),
        lastUpdateTimeMillis = System.currentTimeMillis(),
        installerPackageName = installer,
        initiatingPackageName = installer,
        apkSizeBytes = 1024L * 1024L,
        apkSha256 = "C".repeat(64),
        apkHashError = null,
        permissions = permissions,
        permissionsAvailable = permissionsAvailable,
        accessibilityServices = accessibilityServices,
        servicesCheckAvailable = true,
        signingCertificates = signingCerts,
        signingInfoAvailable = signingAvailable,
        hasMultipleSigners = false,
        previousSignatureSha256 = previousSig,
        threatIntelConfigured = threatConfigured,
        threatIntelMatchLabel = threatMatch,
        threatIntelSourceName = if (threatConfigured) "UnitTestFeed" else null,
        threatIntelError = null,
        scanTrigger = ScanTrigger.PACKAGE_ADDED
    )

    @Test
    fun harmlessStoreApp_getsLowRisk_andUnconfiguredThreatFeedIsNotChecked() {
        val result = RiskEngine.evaluate(baseInspection())
        assertEquals(RiskLevel.LOW_RISK, result.riskLevel)
        assertEquals("SAFE", result.riskLevel.displayLabel)
        assertTrue(result.score <= RiskEngine.LOW_RISK_MAX)
        val threatCheck = result.checks.first { it.id == "threat_intel" }
        assertEquals(CheckStatus.NOT_CHECKED, threatCheck.status)
    }

    @Test
    fun unknownInstallerApp_isNeverAutomaticallySafe() {
        val result = RiskEngine.evaluate(baseInspection(installer = null))
        assertEquals(RiskLevel.UNCERTAIN, result.riskLevel)
        assertEquals("NOT SURE", result.riskLevel.displayLabel)
        assertNotNull(result.quarantineReason)
        assertTrue(result.hasMissingCriticalInfo)
    }

    @Test
    fun missingPermissionsAndSignature_areMarkedNotChecked_andForceUncertain() {
        val result = RiskEngine.evaluate(
            baseInspection(
                permissionsAvailable = false,
                signingAvailable = false,
                signingCerts = emptyList()
            )
        )
        assertTrue(result.riskLevel != RiskLevel.LOW_RISK)
        assertEquals(
            CheckStatus.NOT_CHECKED,
            result.checks.first { it.id == "permissions_inventory" }.status
        )
        assertEquals(
            CheckStatus.NOT_CHECKED,
            result.checks.first { it.id == "signing_cert" }.status
        )
    }

    @Test
    fun accessibilityPlusSms_triggersHighRisk() {
        val perms = listOf(
            PermissionDetail("android.permission.READ_SMS", isDangerous = true, isGranted = true, protectionLevelLabel = "Dangerous"),
            PermissionDetail("android.permission.INTERNET", isDangerous = false, isGranted = true, protectionLevelLabel = "Normal")
        )
        val result = RiskEngine.evaluate(
            baseInspection(
                installer = null,
                permissions = perms,
                accessibilityServices = listOf("com.bad.AccessibilitySpy")
            )
        )
        assertEquals(RiskLevel.HIGH_RISK, result.riskLevel)
        assertEquals("RISKY", result.riskLevel.displayLabel)
        assertTrue(result.score >= 65)
    }

    @Test
    fun signatureMismatchAcrossUpdate_triggersHighRisk() {
        val result = RiskEngine.evaluate(
            baseInspection(previousSig = setOf("D".repeat(64)))
        )
        assertEquals(RiskLevel.HIGH_RISK, result.riskLevel)
        assertEquals(
            CheckStatus.FAILED,
            result.checks.first { it.id == "signature_consistency" }.status
        )
    }

    @Test
    fun threatIntelMatch_triggersHighRisk() {
        val result = RiskEngine.evaluate(
            baseInspection(
                threatConfigured = true,
                threatMatch = "Android.Trojan.Banker.Test"
            )
        )
        assertEquals(RiskLevel.HIGH_RISK, result.riskLevel)
        assertEquals(
            CheckStatus.FAILED,
            result.checks.first { it.id == "threat_intel" }.status
        )
    }
}
