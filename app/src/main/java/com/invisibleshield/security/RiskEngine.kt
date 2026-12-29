package com.invisibleshield.security

/**
 * Transparent, deterministic risk engine.
 *
 * Security principles enforced by design:
 * 1. Permission analysis alone cannot detect all malware; every report states this explicitly.
 * 2. Unknown or newly sideloaded apps are NOT automatically classified as safe (LOW_RISK).
 * 3. Missing data (unreadable signing info, missing installer source, unconfigured threat feed)
 *    is explicitly marked NOT_CHECKED rather than assumed clean.
 * 4. Strong indicators (known threat intel match, signature mismatch on update, toxic
 *    permission combinations) force a HIGH_RISK classification.
 * 5. A LOW_RISK score is strictly informational and is never a guarantee of safety.
 */
object RiskEngine {

    const val LOW_RISK_MAX = 24
    const val UNCERTAIN_MAX = 59

    val KNOWN_TRUSTED_STORES = setOf(
        "com.android.vending",          // Google Play Store
        "com.amazon.venezia",           // Amazon Appstore
        "com.sec.android.app.samsungapps", // Samsung Galaxy Store
        "org.fdroid.fdroid",            // F-Droid
        "com.huawei.appmarket"          // Huawei AppGallery
    )

    private val SMS_PERMISSIONS = setOf(
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_MMS",
        "android.permission.RECEIVE_WAP_PUSH"
    )

    private val CONTACTS_PERMISSIONS = setOf(
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS"
    )

    private val CAMERA_MIC_PERMISSIONS = setOf(
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO"
    )

    private val LOCATION_PERMISSIONS = setOf(
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION"
    )

    private val CALL_LOG_PERMISSIONS = setOf(
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS"
    )

    private const val PERM_INTERNET = "android.permission.INTERNET"
    private const val PERM_OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
    private const val PERM_INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
    private const val PERM_BG_LOCATION = "android.permission.ACCESS_BACKGROUND_LOCATION"

    fun evaluate(data: AppInspectionData): RiskAssessment {
        val checks = mutableListOf<CheckResult>()
        val factors = mutableListOf<RiskFactor>()
        var score = 0
        var forceUncertainFloor = false
        var forceHighRiskFloor = false
        var missingCriticalInfo = false

        fun addPoints(checkId: String, points: Int, reason: String) {
            if (points > 0) {
                score += points
                factors += RiskFactor(checkId = checkId, points = points, reason = reason)
            }
        }

        val reqNames = data.permissions.map { it.name }.toSet()
        val dangerousPerms = data.permissions.filter { it.isDangerous }
        val installer = data.installerPackageName?.takeIf { it.isNotBlank() }
        val isKnownStore = installer != null && installer in KNOWN_TRUSTED_STORES
        val isUnknownInstaller = !data.isSystemApp && !isKnownStore

        // 1. Package metadata & install origin
        val metaIssues = mutableListOf<String>()
        if (data.isDebuggable && !data.isSystemApp) {
            metaIssues += "App is flagged debuggable"
            addPoints("metadata", 18, "Non-system app has android:debuggable=true")
        }
        if (data.isTestOnly && !data.isSystemApp) {
            metaIssues += "App is flagged testOnly"
            addPoints("metadata", 10, "App is flagged android:testOnly=true")
        }
        if (data.targetSdkVersion in 1..28 && !data.isSystemApp) {
            metaIssues += "Targets legacy Android API ${data.targetSdkVersion}"
            addPoints("metadata", 10, "Targets outdated Android API level ${data.targetSdkVersion}")
        }
        when {
            data.isSystemApp -> {
                checks += CheckResult(
                    id = "metadata",
                    title = "Package Metadata & Install Source",
                    status = if (metaIssues.isEmpty()) CheckStatus.PASSED else CheckStatus.WARNING,
                    summary = "System app (API ${data.targetSdkVersion})",
                    details = "Package: ${data.packageName} · Version: ${data.versionName} (${data.versionCode}) · Backup allowed: ${data.allowBackup}. " +
                        if (metaIssues.isEmpty()) "No unusual metadata flags." else metaIssues.joinToString("; ")
                )
            }
            installer == null -> {
                missingCriticalInfo = true
                forceUncertainFloor = true
                addPoints("metadata", 16, "Install source is unknown (sideloaded or installer cleared)")
                checks += CheckResult(
                    id = "metadata",
                    title = "Package Metadata & Install Source",
                    status = CheckStatus.WARNING,
                    summary = "Unknown install source",
                    details = "PackageManager returned no installer package. Unknown apps are not automatically marked safe. " +
                        "Version: ${data.versionName} (${data.versionCode}) · Target SDK: ${data.targetSdkVersion}." +
                        if (metaIssues.isNotEmpty()) " Additional flags: ${metaIssues.joinToString("; ")}" else ""
                )
            }
            isKnownStore -> {
                checks += CheckResult(
                    id = "metadata",
                    title = "Package Metadata & Install Source",
                    status = if (metaIssues.isEmpty()) CheckStatus.PASSED else CheckStatus.WARNING,
                    summary = "Installed via $installer",
                    details = "Installed from recognized store package ($installer). Note: store origin reduces sideload risk but does not guarantee safety. " +
                        "Target SDK: ${data.targetSdkVersion} · Debuggable: ${data.isDebuggable} · Backup allowed: ${data.allowBackup}."
                )
            }
            else -> {
                forceUncertainFloor = true
                addPoints("metadata", 14, "Installed outside recognized stores ($installer)")
                checks += CheckResult(
                    id = "metadata",
                    title = "Package Metadata & Install Source",
                    status = CheckStatus.WARNING,
                    summary = "Third-party installer: $installer",
                    details = "App was installed by $installer rather than a recognized store. " +
                        "Target SDK: ${data.targetSdkVersion} · Debuggable: ${data.isDebuggable}. " +
                        "Verify you trust this installation source."
                )
            }
        }

        // 2. Requested permissions inventory
        if (!data.permissionsAvailable) {
            missingCriticalInfo = true
            forceUncertainFloor = true
            checks += CheckResult(
                id = "permissions_inventory",
                title = "Requested Permissions Inventory",
                status = CheckStatus.NOT_CHECKED,
                summary = "Permissions could not be read",
                details = "PackageManager did not provide requested permissions for this package."
            )
        } else {
            val total = data.permissions.size
            val grantedCount = data.permissions.count { it.isGranted }
            val status = when {
                total > 40 -> CheckStatus.WARNING
                else -> CheckStatus.PASSED
            }
            if (total > 40) {
                addPoints("permissions_inventory", 6, "Requests a high total number of permissions ($total)")
            }
            checks += CheckResult(
                id = "permissions_inventory",
                title = "Requested Permissions Inventory",
                status = status,
                summary = "$total requested · $grantedCount granted",
                details = if (total == 0) {
                    "Application requests no permissions."
                } else {
                    "Total declared permissions: $total (${dangerousPerms.size} classified dangerous)."
                }
            )
        }

        // 3. Dangerous permissions count
        if (!data.permissionsAvailable) {
            checks += CheckResult(
                id = "dangerous_permissions",
                title = "Dangerous Permissions",
                status = CheckStatus.NOT_CHECKED,
                summary = "Unavailable",
                details = "Cannot evaluate dangerous permissions because package permission list was unavailable."
            )
        } else {
            val count = dangerousPerms.size
            val grantedDangerous = dangerousPerms.count { it.isGranted }
            val status = when {
                count >= 7 -> CheckStatus.FAILED
                count >= 4 -> CheckStatus.WARNING
                else -> CheckStatus.PASSED
            }
            if (count >= 7) {
                addPoints("dangerous_permissions", 18, "Requests $count dangerous permissions ($grantedDangerous granted)")
            } else if (count >= 4) {
                addPoints("dangerous_permissions", 8, "Requests $count dangerous permissions ($grantedDangerous granted)")
            }
            checks += CheckResult(
                id = "dangerous_permissions",
                title = "Dangerous Permissions",
                status = status,
                summary = "$count dangerous · $grantedDangerous granted",
                details = if (count == 0) {
                    "No Android dangerous-level permissions requested."
                } else {
                    dangerousPerms.joinToString(", ") { it.name.substringAfterLast('.') }
                }
            )
        }

        // 4. SMS access
        if (!data.permissionsAvailable) {
            checks += CheckResult(
                id = "sms_access",
                title = "SMS Access",
                status = CheckStatus.NOT_CHECKED,
                summary = "Unavailable",
                details = "Permission data unavailable."
            )
        } else {
            val smsFound = reqNames.intersect(SMS_PERMISSIONS)
            val smsGranted = data.permissions.filter { it.name in smsFound && it.isGranted }.map { it.name.substringAfterLast('.') }
            if (smsFound.isEmpty()) {
                checks += CheckResult(
                    id = "sms_access",
                    title = "SMS Access",
                    status = CheckStatus.PASSED,
                    summary = "No SMS permissions",
                    details = "App does not declare SMS reading, receiving, or sending permissions."
                )
            } else {
                val points = if (isUnknownInstaller) 18 else 10
                addPoints("sms_access", points, "Requests sensitive SMS permissions: ${smsFound.joinToString { it.substringAfterLast('.') }}")
                checks += CheckResult(
                    id = "sms_access",
                    title = "SMS Access",
                    status = if (isUnknownInstaller || smsGranted.isNotEmpty()) CheckStatus.FAILED else CheckStatus.WARNING,
                    summary = "${smsFound.size} SMS permission(s) declared",
                    details = "Declared: ${smsFound.joinToString { it.substringAfterLast('.') }}. " +
                        "Granted: ${if (smsGranted.isEmpty()) "none" else smsGranted.joinToString()}."
                )
            }
        }

        // 5. Contacts access
        if (!data.permissionsAvailable) {
            checks += CheckResult(
                id = "contacts_access",
                title = "Contacts Access",
                status = CheckStatus.NOT_CHECKED,
                summary = "Unavailable",
                details = "Permission data unavailable."
            )
        } else {
            val contactsFound = reqNames.intersect(CONTACTS_PERMISSIONS)
            if (contactsFound.isEmpty()) {
                checks += CheckResult(
                    id = "contacts_access",
                    title = "Contacts Access",
                    status = CheckStatus.PASSED,
                    summary = "No contacts permissions",
                    details = "App does not declare contacts or account enumeration permissions."
                )
            } else {
                addPoints("contacts_access", if (isUnknownInstaller) 8 else 4, "Requests contacts access: ${contactsFound.joinToString { it.substringAfterLast('.') }}")
                checks += CheckResult(
                    id = "contacts_access",
                    title = "Contacts Access",
                    status = CheckStatus.WARNING,
                    summary = "${contactsFound.size} contacts permission(s)",
                    details = "Declared: ${contactsFound.joinToString { it.substringAfterLast('.') }}."
                )
            }
        }

        // 6. Camera & microphone access
        if (!data.permissionsAvailable) {
            checks += CheckResult(
                id = "camera_mic",
                title = "Camera & Microphone Access",
                status = CheckStatus.NOT_CHECKED,
                summary = "Unavailable",
                details = "Permission data unavailable."
            )
        } else {
            val mediaFound = reqNames.intersect(CAMERA_MIC_PERMISSIONS)
            if (mediaFound.isEmpty()) {
                checks += CheckResult(
                    id = "camera_mic",
                    title = "Camera & Microphone Access",
                    status = CheckStatus.PASSED,
                    summary = "No camera or mic permissions",
                    details = "App does not declare CAMERA or RECORD_AUDIO."
                )
            } else {
                val points = if (mediaFound.size == 2 && isUnknownInstaller) 10 else if (isUnknownInstaller) 5 else 2
                addPoints("camera_mic", points, "Requests media capture permission(s): ${mediaFound.joinToString { it.substringAfterLast('.') }}")
                checks += CheckResult(
                    id = "camera_mic",
                    title = "Camera & Microphone Access",
                    status = CheckStatus.WARNING,
                    summary = mediaFound.joinToString(" & ") { it.substringAfterLast('.') },
                    details = "Declared: ${mediaFound.joinToString { it.substringAfterLast('.') }}. Review whether this app needs camera or microphone access."
                )
            }
        }

        // 7. Location permissions
        if (!data.permissionsAvailable) {
            checks += CheckResult(
                id = "location_access",
                title = "Location Permissions",
                status = CheckStatus.NOT_CHECKED,
                summary = "Unavailable",
                details = "Permission data unavailable."
            )
        } else {
            val locFound = reqNames.intersect(LOCATION_PERMISSIONS)
            val hasBgLoc = PERM_BG_LOCATION in locFound
            if (locFound.isEmpty()) {
                checks += CheckResult(
                    id = "location_access",
                    title = "Location Permissions",
                    status = CheckStatus.PASSED,
                    summary = "No location permissions",
                    details = "App does not request foreground or background location."
                )
            } else {
                val points = when {
                    hasBgLoc && isUnknownInstaller -> 12
                    hasBgLoc -> 6
                    isUnknownInstaller -> 4
                    else -> 1
                }
                addPoints("location_access", points, "Requests location access${if (hasBgLoc) " including background location" else ""}")
                checks += CheckResult(
                    id = "location_access",
                    title = "Location Permissions",
                    status = CheckStatus.WARNING,
                    summary = if (hasBgLoc) "Background location declared" else "Foreground location declared",
                    details = "Declared: ${locFound.joinToString { it.substringAfterLast('.') }}."
                )
            }
        }

        // 8. Accessibility Service declarations
        if (!data.servicesCheckAvailable) {
            missingCriticalInfo = true
            checks += CheckResult(
                id = "accessibility_service",
                title = "Accessibility Service Declarations",
                status = CheckStatus.NOT_CHECKED,
                summary = "Service manifest unavailable",
                details = "PackageManager did not return service component records."
            )
        } else if (data.accessibilityServices.isEmpty()) {
            checks += CheckResult(
                id = "accessibility_service",
                title = "Accessibility Service Declarations",
                status = CheckStatus.PASSED,
                summary = "None declared",
                details = "No service declares android.permission.BIND_ACCESSIBILITY_SERVICE."
            )
        } else {
            val points = if (isUnknownInstaller) 24 else 14
            forceUncertainFloor = true
            addPoints("accessibility_service", points, "Declares ${data.accessibilityServices.size} Accessibility Service(s)")
            checks += CheckResult(
                id = "accessibility_service",
                title = "Accessibility Service Declarations",
                status = if (isUnknownInstaller) CheckStatus.FAILED else CheckStatus.WARNING,
                summary = "${data.accessibilityServices.size} service(s) declared",
                details = "Accessibility services can observe screen content and perform gestures when enabled by the user. " +
                    "Services: ${data.accessibilityServices.joinToString()}."
            )
        }

        // 9. App signing certificate information
        if (!data.signingInfoAvailable || data.signingCertificates.isEmpty()) {
            missingCriticalInfo = true
            forceUncertainFloor = true
            addPoints("signing_cert", 15, "Signing certificate information could not be verified")
            checks += CheckResult(
                id = "signing_cert",
                title = "Signing Certificate Information",
                status = CheckStatus.NOT_CHECKED,
                summary = "Certificate unavailable",
                details = "Android PackageManager did not expose signing certificates for this package."
            )
        } else {
            val certs = data.signingCertificates
            val hasExpired = certs.any { it.isExpired }
            val hasNotYetValid = certs.any { it.isNotYetValid }
            val hasDebugCert = certs.any { it.isDebugCert }
            val primary = certs.first()

            val issues = mutableListOf<String>()
            if (hasDebugCert && !data.isSystemApp) {
                issues += "Signed with Android debug certificate"
                addPoints("signing_cert", 22, "App is signed with a development/debug certificate")
                forceUncertainFloor = true
            }
            if (hasExpired) {
                issues += "Certificate is past validity period"
                addPoints("signing_cert", 8, "Signing certificate validity period has expired")
            }
            if (hasNotYetValid) {
                issues += "Certificate validity starts in the future"
                addPoints("signing_cert", 10, "Signing certificate is not yet valid")
            }
            if (data.hasMultipleSigners) {
                issues += "Multiple active signers (${certs.size})"
            }

            checks += CheckResult(
                id = "signing_cert",
                title = "Signing Certificate Information",
                status = when {
                    hasDebugCert && !data.isSystemApp -> CheckStatus.FAILED
                    issues.isNotEmpty() -> CheckStatus.WARNING
                    else -> CheckStatus.PASSED
                },
                summary = if (issues.isEmpty()) "SHA-256: ${primary.sha256.take(16)}…" else issues.joinToString(" · "),
                details = "SHA-256: ${primary.sha256}\nSHA-1: ${primary.sha1}\nSubject: ${primary.subjectDn}\nIssuer: ${primary.issuerDn}"
            )
        }

        // 10. Package signature consistency across versions
        val prevSigs = data.previousSignatureSha256
        val currSigs = data.signingCertificates.map { it.sha256 }.toSet()
        when {
            prevSigs == null || prevSigs.isEmpty() -> {
                checks += CheckResult(
                    id = "signature_consistency",
                    title = "Signature Consistency History",
                    status = CheckStatus.NOT_CHECKED,
                    summary = "Baseline scan — no prior signature",
                    details = "First time Invisible Shield has scanned this package. Current signature is stored locally to verify future updates."
                )
            }
            currSigs.isEmpty() -> {
                missingCriticalInfo = true
                checks += CheckResult(
                    id = "signature_consistency",
                    title = "Signature Consistency History",
                    status = CheckStatus.NOT_CHECKED,
                    summary = "Current signature unavailable",
                    details = "Unable to compare against stored signature baseline because current signing info was unavailable."
                )
            }
            currSigs != prevSigs -> {
                forceHighRiskFloor = true
                addPoints("signature_consistency", 65, "Signing certificate changed since previous scan")
                checks += CheckResult(
                    id = "signature_consistency",
                    title = "Signature Consistency History",
                    status = CheckStatus.FAILED,
                    summary = "SIGNATURE CHANGED",
                    details = "Previous SHA-256: ${prevSigs.joinToString()}\nCurrent SHA-256: ${currSigs.joinToString()}\n" +
                        "A changed signing certificate can indicate tampering, sideload replacement, or key rotation."
                )
            }
            else -> {
                checks += CheckResult(
                    id = "signature_consistency",
                    title = "Signature Consistency History",
                    status = CheckStatus.PASSED,
                    summary = "Matches prior scan baseline",
                    details = "Current signing certificate SHA-256 matches the previously recorded baseline."
                )
            }
        }

        // 11. Suspicious permission combinations
        if (!data.permissionsAvailable) {
            checks += CheckResult(
                id = "permission_combos",
                title = "Suspicious Permission Combinations",
                status = CheckStatus.NOT_CHECKED,
                summary = "Unavailable",
                details = "Cannot analyze combinations because permission data was unavailable."
            )
        } else {
            val hasInternet = PERM_INTERNET in reqNames
            val hasSms = reqNames.intersect(SMS_PERMISSIONS).isNotEmpty()
            val hasContacts = reqNames.intersect(CONTACTS_PERMISSIONS).isNotEmpty()
            val hasCallLog = reqNames.intersect(CALL_LOG_PERMISSIONS).isNotEmpty()
            val hasAccessibility = data.accessibilityServices.isNotEmpty()
            val hasOverlay = PERM_OVERLAY in reqNames
            val hasInstall = PERM_INSTALL_PACKAGES in reqNames
            val hasBgLoc = PERM_BG_LOCATION in reqNames
            val hasMicOrCam = reqNames.intersect(CAMERA_MIC_PERMISSIONS).isNotEmpty()

            val combos = mutableListOf<Pair<String, Int>>()
            if (hasAccessibility && hasSms) {
                combos += "Accessibility Service + SMS access (high OTP/banking interception risk)" to 35
                forceHighRiskFloor = true
            }
            if (hasAccessibility && hasOverlay && hasInternet) {
                combos += "Accessibility Service + System Overlay + Internet (common overlay/credential phishing pattern)" to 32
                forceHighRiskFloor = true
            }
            if (hasAccessibility && hasInstall) {
                combos += "Accessibility Service + Install Packages (potential automated dropper pattern)" to 28
            }
            if (hasSms && hasInternet && isUnknownInstaller) {
                combos += "Sideloaded app with SMS + Internet access" to 22
            }
            if (hasSms && hasCallLog && hasContacts && hasInternet) {
                combos += "SMS + Call Log + Contacts + Internet (broad surveillance/exfiltration capability)" to 24
            }
            if (hasBgLoc && hasMicOrCam && isUnknownInstaller) {
                combos += "Sideloaded app with Background Location + Camera/Microphone" to 18
            }

            if (combos.isEmpty()) {
                checks += CheckResult(
                    id = "permission_combos",
                    title = "Suspicious Permission Combinations",
                    status = CheckStatus.PASSED,
                    summary = "No high-risk combinations detected",
                    details = "No monitored toxic permission pairs were found. Note: permission checks cannot detect every form of malware."
                )
            } else {
                combos.forEach { (label, pts) ->
                    addPoints("permission_combos", pts, label)
                }
                val severe = combos.any { it.second >= 28 }
                checks += CheckResult(
                    id = "permission_combos",
                    title = "Suspicious Permission Combinations",
                    status = if (severe) CheckStatus.FAILED else CheckStatus.WARNING,
                    summary = "${combos.size} risky combination(s) matched",
                    details = combos.joinToString("\n") { "• ${it.first} (+${it.second})" }
                )
            }
        }

        // 12. Threat intelligence hash check (strictly honest — NOT_CHECKED if unconfigured)
        when {
            data.apkSha256 == null -> {
                checks += CheckResult(
                    id = "threat_intel",
                    title = "Threat Intelligence Hash Check",
                    status = CheckStatus.NOT_CHECKED,
                    summary = "APK hash unavailable",
                    details = data.apkHashError ?: "Could not compute SHA-256 hash for the base APK file."
                )
            }
            !data.threatIntelConfigured -> {
                checks += CheckResult(
                    id = "threat_intel",
                    title = "Threat Intelligence Hash Check",
                    status = CheckStatus.NOT_CHECKED,
                    summary = "No threat feed configured",
                    details = "APK SHA-256: ${data.apkSha256}\nNo local or external threat intelligence feed is configured in Settings. Invisible Shield does not upload APKs or pretend to run cloud malware detection."
                )
            }
            data.threatIntelError != null -> {
                checks += CheckResult(
                    id = "threat_intel",
                    title = "Threat Intelligence Hash Check",
                    status = CheckStatus.NOT_CHECKED,
                    summary = "Feed lookup error",
                    details = "APK SHA-256: ${data.apkSha256}\nError: ${data.threatIntelError}"
                )
            }
            data.threatIntelMatchLabel != null -> {
                forceHighRiskFloor = true
                addPoints("threat_intel", 85, "APK SHA-256 matched threat indicator: ${data.threatIntelMatchLabel}")
                checks += CheckResult(
                    id = "threat_intel",
                    title = "Threat Intelligence Hash Check",
                    status = CheckStatus.FAILED,
                    summary = "MATCH: ${data.threatIntelMatchLabel}",
                    details = "APK SHA-256: ${data.apkSha256}\nMatched entry in ${data.threatIntelSourceName ?: "configured threat feed"}."
                )
            }
            else -> {
                checks += CheckResult(
                    id = "threat_intel",
                    title = "Threat Intelligence Hash Check",
                    status = CheckStatus.PASSED,
                    summary = "No match in configured feed",
                    details = "APK SHA-256: ${data.apkSha256}\nChecked against ${data.threatIntelSourceName ?: "local hash list"}. Absence of a match does not guarantee safety."
                )
            }
        }

        var finalScore = score.coerceIn(0, 100)
        if (forceHighRiskFloor && finalScore < 65) {
            finalScore = 65
        } else if (forceUncertainFloor && finalScore <= LOW_RISK_MAX) {
            finalScore = LOW_RISK_MAX + 5
        }

        val riskLevel = when {
            finalScore > UNCERTAIN_MAX -> RiskLevel.HIGH_RISK
            finalScore > LOW_RISK_MAX -> RiskLevel.UNCERTAIN
            else -> RiskLevel.LOW_RISK
        }

        val quarantineReason = when (riskLevel) {
            RiskLevel.UNCERTAIN -> {
                val topReasons = factors.sortedByDescending { it.points }.take(2).joinToString("; ") { it.reason }
                if (topReasons.isNotBlank()) topReasons else "Missing critical verification data or unverified install source."
            }
            RiskLevel.HIGH_RISK -> {
                val topReasons = factors.sortedByDescending { it.points }.take(2).joinToString("; ") { it.reason }
                if (topReasons.isNotBlank()) topReasons else "Strong risk indicators detected."
            }
            RiskLevel.LOW_RISK -> null
        }

        val summaryStatement = when (riskLevel) {
            RiskLevel.HIGH_RISK -> "RISKY — High risk indicators detected (${finalScore}/100). Review findings immediately and consider restricting or uninstalling via Android Settings."
            RiskLevel.UNCERTAIN -> "NOT SURE — Uncertain classification (${finalScore}/100). Automatically placed in the quarantine review queue. Verify source and permissions before trusting."
            RiskLevel.LOW_RISK -> "SAFE (Low risk: ${finalScore}/100). Note: a low score is not a guarantee of safety — permission and certificate checks alone cannot detect all malware."
        }

        return RiskAssessment(
            score = finalScore,
            riskLevel = riskLevel,
            checks = checks,
            factors = factors.sortedByDescending { it.points },
            quarantineReason = quarantineReason,
            summaryStatement = summaryStatement,
            hasMissingCriticalInfo = missingCriticalInfo
        )
    }
}
