package com.invisibleshield.security

import com.google.gson.Gson
import com.google.gson.annotations.SerializedName
import com.invisibleshield.data.local.ThreatIntelDao
import com.invisibleshield.data.local.ThreatIntelHashEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

data class ThreatIntelLookupResult(
    val configured: Boolean,
    val matchLabel: String?,
    val sourceName: String?,
    val error: String?
)

data class RemoteThreatFeedPayload(
    @SerializedName("source") val source: String? = null,
    @SerializedName("indicators") val indicators: List<RemoteThreatIndicator> = emptyList()
)

data class RemoteThreatIndicator(
    @SerializedName("sha256") val sha256: String,
    @SerializedName("label") val label: String
)

/**
 * Local-first threat intelligence lookup.
 *
 * Privacy guarantee:
 * - Never uploads APK files, package lists, or personal data.
 * - By default the local hash database is empty, so checks honestly report NOT CHECKED.
 * - Users may explicitly import local SHA-256 hashes or sync a public HTTPS JSON feed they trust.
 */
class ThreatIntelProvider(
    private val dao: ThreatIntelDao
) {
    private val gson = Gson()

    suspend fun lookupSha256(sha256: String): ThreatIntelLookupResult = withContext(Dispatchers.IO) {
        val totalEntries = dao.count()
        if (totalEntries == 0) {
            return@withContext ThreatIntelLookupResult(
                configured = false,
                matchLabel = null,
                sourceName = null,
                error = null
            )
        }
        val normalized = sha256.trim().uppercase()
        val match = dao.findBySha256(normalized)
        ThreatIntelLookupResult(
            configured = true,
            matchLabel = match?.label,
            sourceName = match?.sourceName ?: "Local threat intelligence list ($totalEntries hashes)",
            error = null
        )
    }

    suspend fun addLocalHash(sha256: String, label: String): Result<Unit> = withContext(Dispatchers.IO) {
        val cleanHash = sha256.trim().uppercase()
        val hexRegex = Regex("^[0-9A-F]{64}$")
        if (!hexRegex.matches(cleanHash)) {
            return@withContext Result.failure(IllegalArgumentException("SHA-256 must be exactly 64 hexadecimal characters."))
        }
        val cleanLabel = label.trim().ifEmpty { "User-flagged SHA-256 indicator" }
        dao.insertAll(
            listOf(
                ThreatIntelHashEntity(
                    sha256 = cleanHash,
                    label = cleanLabel,
                    sourceName = "Local user entry",
                    addedAtMillis = System.currentTimeMillis()
                )
            )
        )
        Result.success(Unit)
    }

    /**
     * Pulls an HTTPS JSON feed of known-bad SHA-256 hashes initiated explicitly by the user.
     * No device metadata is sent in the request.
     */
    suspend fun syncHttpsFeed(feedUrl: String): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            val url = URL(feedUrl.trim())
            require(url.protocol.equals("https", ignoreCase = true)) {
                "Only HTTPS URLs are permitted for threat intelligence feeds."
            }
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 10_000
                readTimeout = 15_000
                setRequestProperty("Accept", "application/json")
            }
            try {
                val code = conn.responseCode
                if (code !in 200..299) {
                    error("Feed returned HTTP $code")
                }
                val body = conn.inputStream.bufferedReader().use { it.readText() }
                val payload = gson.fromJson(body, RemoteThreatFeedPayload::class.java)
                    ?: error("Invalid JSON payload")
                val hexRegex = Regex("^[0-9A-F]{64}$")
                val source = payload.source?.takeIf { it.isNotBlank() } ?: url.host
                val now = System.currentTimeMillis()
                val entities = payload.indicators.mapNotNull { item ->
                    val normalized = item.sha256.trim().uppercase()
                    if (!hexRegex.matches(normalized)) null
                    else ThreatIntelHashEntity(
                        sha256 = normalized,
                        label = item.label.trim().ifEmpty { "Matched indicator" },
                        sourceName = source,
                        addedAtMillis = now
                    )
                }
                dao.replaceSource(source, entities)
                entities.size
            } finally {
                conn.disconnect()
            }
        }
    }
}
