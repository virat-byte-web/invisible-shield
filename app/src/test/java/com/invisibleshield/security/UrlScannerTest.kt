package com.invisibleshield.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlScannerTest {

    @Test
    fun officialHttpsWebsite_getsSafe() {
        val result = UrlScanner.evaluate("https://www.wikipedia.org/wiki/Android")
        assertEquals(RiskLevel.LOW_RISK, result.riskLevel)
        assertEquals("SAFE", result.riskLevel.displayLabel)
    }

    @Test
    fun officialPhonePeDomain_isNotFlaggedAsBrandSpoof() {
        val result = UrlScanner.evaluate("https://www.phonepe.com/")
        assertEquals(RiskLevel.LOW_RISK, result.riskLevel)
        assertEquals(CheckStatus.PASSED, result.checks.first { it.id == "brand_spoof" }.status)
    }

    @Test
    fun brandImpersonationSbiKyc_triggersRisky() {
        val result = UrlScanner.evaluate("http://sbi-kyc-verify.xyz/login")
        assertEquals(RiskLevel.HIGH_RISK, result.riskLevel)
        assertEquals("RISKY", result.riskLevel.displayLabel)
        assertEquals(CheckStatus.FAILED, result.checks.first { it.id == "brand_spoof" }.status)
    }

    @Test
    fun atSymbolDeceptionTrick_triggersRisky() {
        val result = UrlScanner.evaluate("https://phonepe.com@evil-site.xyz/pay")
        assertEquals(RiskLevel.HIGH_RISK, result.riskLevel)
        assertEquals(CheckStatus.FAILED, result.checks.first { it.id == "at_trick" }.status)
    }

    @Test
    fun rawIpHost_triggersRisky() {
        val result = UrlScanner.evaluate("http://185.220.101.4/login")
        assertEquals(RiskLevel.HIGH_RISK, result.riskLevel)
        assertEquals(CheckStatus.FAILED, result.checks.first { it.id == "ip_host" }.status)
    }

    @Test
    fun urlShortener_getsNotSure() {
        val result = UrlScanner.evaluate("https://bit.ly/3xyzAbc")
        assertEquals(RiskLevel.UNCERTAIN, result.riskLevel)
        assertEquals("NOT SURE", result.riskLevel.displayLabel)
    }

    @Test
    fun directApkDownloadLink_triggersRisky() {
        val result = UrlScanner.evaluate("https://random-offers.top/free-update.apk")
        assertEquals(RiskLevel.HIGH_RISK, result.riskLevel)
        assertEquals(CheckStatus.FAILED, result.checks.first { it.id == "phishing_keywords" }.status)
    }

    @Test
    fun localBlockedDomain_triggersRisky() {
        val result = UrlScanner.evaluate(
            "https://scam-example.com/offer",
            blockedDomains = setOf("scam-example.com")
        )
        assertEquals(RiskLevel.HIGH_RISK, result.riskLevel)
        assertTrue(result.score >= 65)
    }

    @Test
    fun extractFirstUrl_fromSharedWhatsAppMessage() {
        val msg = "Urgent! Update KYC here: https://example.xyz/kyc?id=123 before midnight."
        assertEquals("https://example.xyz/kyc?id=123", UrlScanner.extractFirstUrl(msg))
    }

    @Test
    fun punycodeDomain_triggersRisky() {
        val result = UrlScanner.evaluate("https://xn--pypal-4ve.com/login")
        assertEquals(RiskLevel.HIGH_RISK, result.riskLevel)
        assertEquals(CheckStatus.FAILED, result.checks.first { it.id == "homograph" }.status)
    }
}
