package com.invisibleshield.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Dao
interface ScannedAppDao {
    @Query("SELECT * FROM scanned_apps WHERE isInstalled = 1 ORDER BY riskScore DESC, appLabel ASC")
    fun observeInstalledApps(): Flow<List<ScannedAppEntity>>

    @Query("SELECT * FROM scanned_apps WHERE isInstalled = 1 AND isSystemApp = 0 ORDER BY firstInstallTimeMillis DESC LIMIT 10")
    fun observeRecentlyInstalled(): Flow<List<ScannedAppEntity>>

    @Query("SELECT * FROM scanned_apps WHERE packageName = :packageName LIMIT 1")
    fun observeByPackage(packageName: String): Flow<ScannedAppEntity?>

    @Query("SELECT * FROM scanned_apps WHERE packageName = :packageName LIMIT 1")
    suspend fun getByPackage(packageName: String): ScannedAppEntity?

    @Query("SELECT * FROM scanned_apps WHERE isInstalled = 1")
    suspend fun getAllInstalled(): List<ScannedAppEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: ScannedAppEntity)

    @Query("UPDATE scanned_apps SET isInstalled = 0, isQuarantined = 0 WHERE packageName = :packageName")
    suspend fun markUninstalled(packageName: String)

    @Query("UPDATE scanned_apps SET isQuarantined = :quarantined WHERE packageName = :packageName")
    suspend fun setQuarantined(packageName: String, quarantined: Boolean)

    @Query("DELETE FROM scanned_apps")
    suspend fun deleteAll()
}

@Dao
interface ScanHistoryDao {
    @Query("SELECT * FROM scan_history WHERE packageName = :packageName ORDER BY scannedAtMillis DESC")
    fun observeForPackage(packageName: String): Flow<List<ScanHistoryEntity>>

    @Query("SELECT * FROM scan_history ORDER BY scannedAtMillis DESC LIMIT 50")
    fun observeRecent(): Flow<List<ScanHistoryEntity>>

    @Insert
    suspend fun insert(entry: ScanHistoryEntity)

    @Query("DELETE FROM scan_history")
    suspend fun deleteAll()
}

@Dao
interface ObservationDao {
    @Query("SELECT * FROM observation_records WHERE status IN ('QUARANTINED', 'UNDER_OBSERVATION') ORDER BY lastScannedAtMillis DESC")
    fun observeActive(): Flow<List<ObservationRecordEntity>>

    @Query("SELECT * FROM observation_records ORDER BY lastScannedAtMillis DESC")
    fun observeAll(): Flow<List<ObservationRecordEntity>>

    @Query("SELECT * FROM observation_records WHERE packageName = :packageName LIMIT 1")
    fun observeByPackage(packageName: String): Flow<ObservationRecordEntity?>

    @Query("SELECT * FROM observation_records WHERE packageName = :packageName LIMIT 1")
    suspend fun getByPackage(packageName: String): ObservationRecordEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(record: ObservationRecordEntity)

    @Query("UPDATE observation_records SET status = :status WHERE packageName = :packageName")
    suspend fun updateStatus(packageName: String, status: String)

    @Query("UPDATE observation_records SET userNotes = :notes WHERE packageName = :packageName")
    suspend fun updateNotes(packageName: String, notes: String)

    @Query("DELETE FROM observation_records")
    suspend fun deleteAll()
}

@Dao
interface SecurityAlertDao {
    @Query("SELECT * FROM security_alerts ORDER BY createdAtMillis DESC LIMIT 100")
    fun observeAll(): Flow<List<SecurityAlertEntity>>

    @Query("SELECT * FROM security_alerts ORDER BY createdAtMillis DESC LIMIT 5")
    fun observeRecent(): Flow<List<SecurityAlertEntity>>

    @Query("SELECT COUNT(*) FROM security_alerts WHERE isRead = 0")
    fun observeUnreadCount(): Flow<Int>

    @Insert
    suspend fun insert(alert: SecurityAlertEntity)

    @Query("UPDATE security_alerts SET isRead = 1 WHERE id = :id")
    suspend fun markRead(id: Long)

    @Query("UPDATE security_alerts SET isRead = 1")
    suspend fun markAllRead()

    @Query("DELETE FROM security_alerts")
    suspend fun deleteAll()
}

@Dao
interface ScanQueueDao {
    @Query("SELECT * FROM scan_queue WHERE state IN ('PENDING', 'SCANNING') ORDER BY enqueuedAtMillis ASC")
    fun observeActiveQueue(): Flow<List<ScanQueueEntity>>

    @Query("SELECT * FROM scan_queue ORDER BY enqueuedAtMillis DESC LIMIT 30")
    fun observeRecent(): Flow<List<ScanQueueEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun enqueue(item: ScanQueueEntity)

    @Query("UPDATE scan_queue SET state = :state WHERE packageName = :packageName")
    suspend fun updateState(packageName: String, state: String)

    @Query("DELETE FROM scan_queue")
    suspend fun deleteAll()
}

@Dao
interface ThreatIntelDao {
    @Query("SELECT COUNT(*) FROM threat_intel_hashes")
    suspend fun count(): Int

    @Query("SELECT COUNT(*) FROM threat_intel_hashes")
    fun observeCount(): Flow<Int>

    @Query("SELECT * FROM threat_intel_hashes WHERE sha256 = :sha256 LIMIT 1")
    suspend fun findBySha256(sha256: String): ThreatIntelHashEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(items: List<ThreatIntelHashEntity>)

    @Query("DELETE FROM threat_intel_hashes WHERE sourceName = :sourceName")
    suspend fun deleteBySource(sourceName: String)

    @Transaction
    suspend fun replaceSource(sourceName: String, items: List<ThreatIntelHashEntity>) {
        deleteBySource(sourceName)
        if (items.isNotEmpty()) insertAll(items)
    }

    @Query("DELETE FROM threat_intel_hashes")
    suspend fun deleteAll()
}

@Dao
interface ScannedLinkDao {
    @Query("SELECT * FROM scanned_links ORDER BY scannedAtMillis DESC LIMIT 100")
    fun observeAll(): Flow<List<ScannedLinkEntity>>

    @Insert
    suspend fun insert(entry: ScannedLinkEntity): Long

    @Query("UPDATE scanned_links SET actionTaken = :action WHERE id = :id")
    suspend fun updateAction(id: Long, action: String)

    @Query("DELETE FROM scanned_links")
    suspend fun deleteAll()
}

@Dao
interface BlockedDomainDao {
    @Query("SELECT * FROM blocked_domains ORDER BY addedAtMillis DESC")
    fun observeAll(): Flow<List<BlockedDomainEntity>>

    @Query("SELECT domain FROM blocked_domains")
    suspend fun getAllDomains(): List<String>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entry: BlockedDomainEntity)

    @Query("DELETE FROM blocked_domains WHERE domain = :domain")
    suspend fun delete(domain: String)

    @Query("DELETE FROM blocked_domains")
    suspend fun deleteAll()
}
