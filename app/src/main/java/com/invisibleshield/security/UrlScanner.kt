package com.invisibleshield.security

import java.net.URI
import java.util.Locale

data class LinkAssessment(
    val originalUrl: String,
    val normalizedUrl: String,
    val host: String,
    val scheme: String,
    val score: Int,
    val riskLevel: RiskLevel,
    val checks: List<CheckResult>,
    val factors: List<RiskFactor>,
    val summaryStatement: String,
    val isValidWebUrl: Boolean
)

/**
 * Pure Kotlin, local-first URL security scanner (no network calls, no browsing history uploads).
 *
 * Security principles:
 * 1. Never blindly trusts any link; external reputation lookup is honestly marked NOT CHECKED
 *    unless a local blocklist or user-configured threat feed is present.
 * 2. Detects common phishing, smishing, APK-dropper, homograph/punycode, IP-host, embedded `@`
 *    credential tricks, URL shorteners, and brand-impersonation patterns.
 * 3. SAFE means low risk from structural/heuristic checks — never a guarantee of complete safety.
 */
object UrlScanner {

    private val URL_EXTRACT_REGEX = Regex(
        """(https?://[^\s<>"'\]\)]+)""",
        RegexOption.IGNORE_CASE
    )

    private val IPV4_REGEX = Regex("""^(\d{1,3}\.){3}\d{1,3}$""")
    private val HEX_OR_INT_IP_REGEX = Regex("""^(0x[0-9a-f]+|\d{7,10})$""", RegexOption.IGNORE_CASE)
    private val PERCENT_ENCODING_REGEX = Regex("""%[0-9a-fA-F]{2}""")

    private val SHORTENER_DOMAINS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "shorturl.at",
        "cutt.ly", "ow.ly", "rebrand.ly", "t.ly", "tiny.cc", "soo.gd",
        "s.id", "v.gd", "lnkd.in", "buff.ly", "bit.do"
    )

    private val SUSPICIOUS_TLDS = setOf(
        "xyz", "top", "click", "zip", "mov", "loan", "gq", "tk", "ml",
        "cf", "ga", "buzz", "rest", "cfd", "sbs", "shop", "icu", "work",
        "monster", "quest", "cam", "support", "help"
    )

    private val PHISHING_KEYWORDS = setOf(
        "login", "signin", "verify", "kyc", "pan-update", "update-pan",
        "reward", "cashback", "lottery", "free-recharge", "recharge-free",
        "suspended", "blocked", "urgent", "otp", "refund", "parcel",
        "customs", "challan", "electricity-bill", "disconnect", "gift-card",
        "claim", "winner", "bonus", "banking", "netbanking", "password"
    )

    // Legitimate official domain suffixes mapped to high-value Indian/global brand keywords.
    private val BRAND_DOMAINS: Map<String, Set<String>> = mapOf(
        "phonepe" to setOf("phonepe.com"),
        "paytm" to setOf("paytm.com", "paytm.in"),
        "gpay" to setOf("pay.google.com", "google.com"),
        "googlepay" to setOf("pay.google.com", "google.com"),
        "sbi" to setOf("onlinesbi.sbi", "sbi.co.in", "sbi.bank.in"),
        "hdfc" to setOf("hdfcbank.com", "hdfcbank.in"),
        "icici" to setOf("icicibank.com"),
        "axisbank" to setOf("axisbank.com"),
        "kotak" to setOf("kotak.com"),
        "amazon" to setOf("amazon.in", "amazon.com", "amzn.to", "amzn.in"),
        "flipkart" to setOf("flipkart.com"),
        "whatsapp" to setOf("whatsapp.com", "wa.me"),
        "google" to setOf("google.com", "google.co.in", "googleapis.com"),
        "paypal" to setOf("paypal.com"),
        "uidai" to setOf("uidai.gov.in"),
        "irctc" to setOf("irctc.co.in"),
        "indiapost" to setOf("indiapost.gov.in"),
        "fedex" to setOf("fedex.com"),
        "dhl" to setOf("dhl.com")
    )

    fun extractFirstUrl(sharedText: String?): String? {
        if (sharedText.isNullOrBlank()) return null
        val match = URL_EXTRACT_REGEX.find(sharedText) ?: return null
        return match.value.trimEnd('.', ',', ';', ')', ']')
    }

    fun normalizeInputUrl(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        return if (trimmed.contains("://")) trimmed else "https://$trimmed"
    }

    fun evaluate(
        rawInput: String,
        blockedDomains: Set<String> = emptySet(),
        threatFeedConfigured: Boolean = false,
        threatFeedMatchLabel: String? = null
    ): LinkAssessment {
        val checks = mutableListOf<CheckResult>()
        val factors = mutableListOf<RiskFactor>()
        var score = 0
        var forceUncertainFloor = false
        var forceHighFloor = false

        fun addPoints(checkId: String, points: Int, reason: String) {
            if (points > 0) {
                score += points
                factors += RiskFactor(checkId = checkId, points = points, reason = reason)
            }
        }

        val normalized = normalizeInputUrl(rawInput)
        val parsedUri = runCatching { URI(normalized) }.getOrNull()
        val scheme = parsedUri?.scheme?.lowercase(Locale.ROOT) ?: ""

        if (normalized.isEmpty() || parsedUri == null || scheme !in setOf("http", "https")) {
            val isDangerousScheme = scheme in setOf("javascript", "data", "file", "intent", "vbscript")
            checks += CheckResult(
                id = "scheme",
                title = "URL Format & Scheme",
                status = if (isDangerousScheme) CheckStatus.FAILED else CheckStatus.WARNING,
                summary = if (isDangerousScheme) "Dangerous scheme: $scheme" else "Invalid or unsupported link format",
                details = "Only http:// and https:// web links can be safely forwarded to a browser."
            )
            return LinkAssessment(
                originalUrl = rawInput,
                normalizedUrl = normalized,
                host = parsedUri?.host ?: "",
                scheme = scheme,
                score = if (isDangerousScheme) 90 else 45,
                riskLevel = if (isDangerousScheme) RiskLevel.HIGH_RISK else RiskLevel.UNCERTAIN,
                checks = checks,
                factors = listOf(
                    RiskFactor(
                        "scheme",
                        if (isDangerousScheme) 90 else 45,
                        if (isDangerousScheme) "Dangerous non-web URL scheme ($scheme:)" else "Malformed or unsupported URL"
                    )
                ),
                summaryStatement = if (isDangerousScheme) {
                    "RISKY — Dangerous non-web link scheme detected. Do not open."
                } else {
                    "NOT SURE — Could not parse this link safely."
                },
                isValidWebUrl = false
            )
        }

        val rawHost = (parsedUri.host ?: parsedUri.rawAuthority?.substringAfterLast('@')?.substringBefore(':') ?: "")
            .lowercase(Locale.ROOT)
            .trimEnd('.')
        val port = parsedUri.port
        val userInfo = parsedUri.rawUserInfo
        val pathLower = (parsedUri.rawPath ?: "").lowercase(Locale.ROOT)
        val queryLower = (parsedUri.rawQuery ?: "").lowercase(Locale.ROOT)
        val fullLower = normalized.lowercase(Locale.ROOT)

        if (rawHost.isEmpty()) {
            return LinkAssessment(
                originalUrl = rawInput,
                normalizedUrl = normalized,
                host = "",
                scheme = scheme,
                score = 50,
                riskLevel = RiskLevel.UNCERTAIN,
                checks = listOf(
                    CheckResult(
                        "host",
                        "Domain Verification",
                        CheckStatus.FAILED,
                        "Missing domain host",
                        "URL contains no recognizable domain name."
                    )
                ),
                factors = listOf(RiskFactor("host", 50, "Missing or unreadable domain host")),
                summaryStatement = "NOT SURE — This link does not contain a readable domain.",
                isValidWebUrl = false
            )
        }

        // 1. Transport security (HTTPS vs HTTP)
        if (scheme == "http") {
            forceUncertainFloor = true
            addPoints("scheme", 26, "Uses unencrypted http:// instead of https://")
            checks += CheckResult(
                id = "scheme",
                title = "Connection Security (HTTPS)",
                status = CheckStatus.WARNING,
                summary = "Unencrypted HTTP",
                details = "Data sent to http:// sites is not encrypted and can be intercepted or tampered with."
            )
        } else {
            checks += CheckResult(
                id = "scheme",
                title = "Connection Security (HTTPS)",
                status = CheckStatus.PASSED,
                summary = "Uses HTTPS",
                details = "Connection scheme uses TLS encryption. Note: phishing sites can also use HTTPS."
            )
        }

        // 2. Local blocked domains & optional threat intelligence
        val normalizedBlocked = blockedDomains.map { it.lowercase(Locale.ROOT).trim().trimEnd('.') }.toSet()
        val matchedBlock = normalizedBlocked.firstOrNull { rawHost == it || rawHost.endsWith(".$it") }
        when {
            matchedBlock != null -> {
                forceHighFloor = true
                addPoints("blocklist", 85, "Domain is on your local Blocked Domains list ($matchedBlock)")
                checks += CheckResult(
                    id = "blocklist",
                    title = "Local Blocklist & Threat Feed",
                    status = CheckStatus.FAILED,
                    summary = "BLOCKED: $matchedBlock",
                    details = "You previously blocked this domain locally inside Invisible Shield."
                )
            }
            threatFeedMatchLabel != null -> {
                forceHighFloor = true
                addPoints("blocklist", 85, "Matched threat indicator: $threatFeedMatchLabel")
                checks += CheckResult(
                    id = "blocklist",
                    title = "Local Blocklist & Threat Feed",
                    status = CheckStatus.FAILED,
                    summary = "MATCH: $threatFeedMatchLabel",
                    details = "Matched configured local threat intelligence entry."
                )
            }
            threatFeedConfigured -> {
                checks += CheckResult(
                    id = "blocklist",
                    title = "Local Blocklist & Threat Feed",
                    status = CheckStatus.PASSED,
                    summary = "No match in local list",
                    details = "Domain is not in your blocked list or configured threat entries. Absence of a match is not a guarantee."
                )
            }
            else -> {
                checks += CheckResult(
                    id = "blocklist",
                    title = "Local Blocklist & Threat Feed",
                    status = CheckStatus.NOT_CHECKED,
                    summary = "No external URL feed configured",
                    details = "Checked against your local blocked domains list only. Invisible Shield never uploads your browsing links."
                )
            }
        }

        // 3. Embedded credentials / '@' deception trick
        if (!userInfo.isNullOrEmpty() || parsedUri.rawAuthority?.contains('@') == true) {
            forceHighFloor = true
            addPoints("at_trick", 65, "Uses '@' credential deception to hide the real domain ($rawHost)")
            checks += CheckResult(
                id = "at_trick",
                title = "Hidden Domain ('@' Trick)",
                status = CheckStatus.FAILED,
                summary = "Real destination: $rawHost",
                details = "Text before '@' looks like a trusted site, but browsers actually connect to $rawHost."
            )
        } else {
            checks += CheckResult(
                id = "at_trick",
                title = "Hidden Domain ('@' Trick)",
                status = CheckStatus.PASSED,
                summary = "No '@' deception",
                details = "Authority section does not contain hidden credential prefixes."
            )
        }

        // 4. Raw IP address host check
        val isRawIp = IPV4_REGEX.matches(rawHost) || HEX_OR_INT_IP_REGEX.matches(rawHost) || rawHost.contains(':')
        if (isRawIp) {
            forceHighFloor = true
            addPoints("ip_host", 60, "Link points directly to an IP address ($rawHost) instead of a registered domain")
            checks += CheckResult(
                id = "ip_host",
                title = "IP Address Host Check",
                status = CheckStatus.FAILED,
                summary = "Direct IP: $rawHost",
                details = "Legitimate banking, shopping, and messaging services rarely send users to raw IP addresses."
            )
        } else {
            checks += CheckResult(
                id = "ip_host",
                title = "IP Address Host Check",
                status = CheckStatus.PASSED,
                summary = "Named domain",
                details = "Host uses a standard domain name ($rawHost)."
            )
        }

        // 5. Punycode / homograph Unicode spoofing
        val hasPunycode = rawHost.split('.').any { it.startsWith("xn--") }
        val hasNonAsciiHost = rawHost.any { it.code > 127 }
        if (hasPunycode || hasNonAsciiHost) {
            forceHighFloor = true
            addPoints("homograph", 55, "Internationalized / punycode domain ($rawHost) may imitate a known brand")
            checks += CheckResult(
                id = "homograph",
                title = "Lookalike Characters (Punycode)",
                status = CheckStatus.FAILED,
                summary = "Suspicious encoded characters",
                details = "Domain contains xn-- punycode or non-ASCII characters often used in visual lookalike attacks."
            )
        } else {
            checks += CheckResult(
                id = "homograph",
                title = "Lookalike Characters (Punycode)",
                status = CheckStatus.PASSED,
                summary = "Standard ASCII domain",
                details = "No punycode or mixed-script characters found in the hostname."
            )
        }

        // 6. URL shortener detection (destination hidden — do not silently resolve over network)
        val isShortener = SHORTENER_DOMAINS.any { rawHost == it || rawHost.endsWith(".$it") }
        if (isShortener) {
            forceUncertainFloor = true
            addPoints("shortener", 32, "Shortened URL ($rawHost) hides the real destination website")
            checks += CheckResult(
                id = "shortener",
                title = "URL Shortener Check",
                status = CheckStatus.WARNING,
                summary = "Hidden destination ($rawHost)",
                details = "Short links hide where they redirect. Invisible Shield does not auto-follow short links to protect your privacy."
            )
        } else {
            checks += CheckResult(
                id = "shortener",
                title = "URL Shortener Check",
                status = CheckStatus.PASSED,
                summary = "Not a known shortener",
                details = "Domain is not on the common URL shortener list."
            )
        }

        // 7. Brand impersonation / lookalike check
        val impersonatedBrands = mutableListOf<String>()
        for ((brand, officialDomains) in BRAND_DOMAINS) {
            val isOfficial = officialDomains.any { rawHost == it || rawHost.endsWith(".$it") }
            if (!isOfficial && rawHost.contains(brand)) {
                impersonatedBrands += brand
            }
        }
        if (impersonatedBrands.isNotEmpty()) {
            forceHighFloor = true
            val names = impersonatedBrands.joinToString(", ")
            addPoints("brand_spoof", 62, "Possible brand impersonation: '$names' inside unofficial domain $rawHost")
            checks += CheckResult(
                id = "brand_spoof",
                title = "Brand Impersonation Check",
                status = CheckStatus.FAILED,
                summary = "Unofficial domain using '$names'",
                details = "Host '$rawHost' contains a trusted brand name but does not match its official domain."
            )
        } else {
            checks += CheckResult(
                id = "brand_spoof",
                title = "Brand Impersonation Check",
                status = CheckStatus.PASSED,
                summary = "No brand spoof detected",
                details = "Hostname does not place monitored brand names inside an unofficial domain."
            )
        }

        // 8. Suspicious TLD & excessive subdomains
        val hostLabels = rawHost.split('.').filter { it.isNotEmpty() }
        val tld = hostLabels.lastOrNull() ?: ""
        val isSuspiciousTld = tld in SUSPICIOUS_TLDS
        val tooManySubdomains = hostLabels.size >= 4
        if (isSuspiciousTld || tooManySubdomains) {
            val pts = (if (isSuspiciousTld) 18 else 0) + (if (tooManySubdomains) 16 else 0)
            val note = buildList {
                if (isSuspiciousTld) add("High-abuse domain ending '.$tld'")
                if (tooManySubdomains) add("Excessive subdomains (${hostLabels.size} labels)")
            }.joinToString(" · ")
            addPoints("domain_structure", pts, note)
            checks += CheckResult(
                id = "domain_structure",
                title = "Domain Structure & TLD",
                status = if (isSuspiciousTld && tooManySubdomains) CheckStatus.FAILED else CheckStatus.WARNING,
                summary = note,
                details = "Scammers frequently combine cheap/high-abuse TLDs with nested subdomains to look legitimate."
            )
        } else {
            checks += CheckResult(
                id = "domain_structure",
                title = "Domain Structure & TLD",
                status = CheckStatus.PASSED,
                summary = "Standard domain structure",
                details = "Domain has ${hostLabels.size} label(s) ending in '.$tld'."
            )
        }

        // 9. Phishing / scam keywords & direct APK download lure
        val matchedKeywords = PHISHING_KEYWORDS.filter { kw ->
            rawHost.contains(kw) || pathLower.contains(kw) || queryLower.contains(kw)
        }
        val isDirectApk = pathLower.endsWith(".apk") || queryLower.contains(".apk")
        if (isDirectApk) {
            forceHighFloor = true
            addPoints("phishing_keywords", 65, "Direct APK file download link — high risk of sideloaded malware")
            checks += CheckResult(
                id = "phishing_keywords",
                title = "Scam Keywords & APK Download Lure",
                status = CheckStatus.FAILED,
                summary = "Direct .apk download link",
                details = "Unknown APK links sent via SMS or WhatsApp are a common source of banking trojans and spyware."
            )
        } else if (matchedKeywords.isNotEmpty()) {
            val pts = when {
                matchedKeywords.size >= 3 -> 36
                matchedKeywords.size == 2 -> 24
                else -> 12
            }
            if (isSuspiciousTld || matchedKeywords.size >= 2) {
                forceUncertainFloor = true
            }
            addPoints("phishing_keywords", pts, "Suspicious keyword(s): ${matchedKeywords.take(4).joinToString(", ")}")
            checks += CheckResult(
                id = "phishing_keywords",
                title = "Scam Keywords & APK Download Lure",
                status = if (matchedKeywords.size >= 3) CheckStatus.FAILED else CheckStatus.WARNING,
                summary = matchedKeywords.take(3).joinToString(", "),
                details = "Link contains terms frequently used in KYC, OTP, bill, reward, or login phishing scams."
            )
        } else {
            checks += CheckResult(
                id = "phishing_keywords",
                title = "Scam Keywords & APK Download Lure",
                status = CheckStatus.PASSED,
                summary = "No scam or APK lure patterns",
                details = "No monitored phishing keywords or direct .apk file path detected."
            )
        }

        // 10. Non-standard port & obfuscation
        val hasCustomPort = port != -1 && port != 80 && port != 443
        val encodedCount = PERCENT_ENCODING_REGEX.findAll(fullLower).count()
        val isVeryLong = normalized.length > 220
        if (hasCustomPort || encodedCount >= 6 || isVeryLong) {
            val pts = (if (hasCustomPort) 22 else 0) + (if (encodedCount >= 6) 14 else 0) + (if (isVeryLong) 8 else 0)
            val reason = buildList {
                if (hasCustomPort) add("Non-standard port :$port")
                if (encodedCount >= 6) add("Heavy URL encoding ($encodedCount sequences)")
                if (isVeryLong) add("Unusually long URL (${normalized.length} chars)")
            }.joinToString(" · ")
            addPoints("obfuscation", pts, reason)
            checks += CheckResult(
                id = "obfuscation",
                title = "Port & Obfuscation Check",
                status = CheckStatus.WARNING,
                summary = reason,
                details = "Unusual ports, long links, or heavy percent-encoding can obscure the true target page."
            )
        } else {
            checks += CheckResult(
                id = "obfuscation",
                title = "Port & Obfuscation Check",
                status = CheckStatus.PASSED,
                summary = "Standard port & clean format",
                details = "No unusual port or heavy URL obfuscation detected."
            )
        }

        var finalScore = score.coerceIn(0, 100)
        if (forceHighFloor && finalScore < 65) finalScore = 65
        else if (forceUncertainFloor && finalScore <= RiskEngine.LOW_RISK_MAX) finalScore = 29

        val riskLevel = when {
            finalScore > RiskEngine.UNCERTAIN_MAX -> RiskLevel.HIGH_RISK
            finalScore > RiskEngine.LOW_RISK_MAX -> RiskLevel.UNCERTAIN
            else -> RiskLevel.LOW_RISK
        }

        val summary = when (riskLevel) {
            RiskLevel.HIGH_RISK -> "RISKY (${finalScore}/100) — Harmful or phishing patterns detected. Leave site immediately."
            RiskLevel.UNCERTAIN -> "NOT SURE (${finalScore}/100) — Could not confirm this link is safe. Review before opening."
            RiskLevel.LOW_RISK -> "SAFE (${finalScore}/100) — Low risk from local checks. Not a guarantee of safety."
        }

        return LinkAssessment(
            originalUrl = rawInput,
            normalizedUrl = normalized,
            host = rawHost,
            scheme = scheme,
            score = finalScore,
            riskLevel = riskLevel,
            checks = checks,
            factors = factors.sortedByDescending { it.points },
            summaryStatement = summary,
            isValidWebUrl = true
        )
    }
}
