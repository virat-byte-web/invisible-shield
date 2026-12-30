package com.invisibleshield.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        ScannedAppEntity::class,
        ScanHistoryEntity::class,
        ObservationRecordEntity::class,
        SecurityAlertEntity::class,
        ScanQueueEntity::class,
        ThreatIntelHashEntity::class,
        ScannedLinkEntity::class,
        BlockedDomainEntity::class
    ],
    version = 2,
    exportSchema = true
)
abstract class ShieldDatabase : RoomDatabase() {
    abstract fun scannedAppDao(): ScannedAppDao
    abstract fun scanHistoryDao(): ScanHistoryDao
    abstract fun observationDao(): ObservationDao
    abstract fun securityAlertDao(): SecurityAlertDao
    abstract fun scanQueueDao(): ScanQueueDao
    abstract fun threatIntelDao(): ThreatIntelDao
    abstract fun scannedLinkDao(): ScannedLinkDao
    abstract fun blockedDomainDao(): BlockedDomainDao

    companion object {
        @Volatile
        private var instance: ShieldDatabase? = null

        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `scanned_links` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `url` TEXT NOT NULL,
                        `host` TEXT NOT NULL,
                        `riskScore` INTEGER NOT NULL,
                        `riskLevel` TEXT NOT NULL,
                        `summaryStatement` TEXT NOT NULL,
                        `checksJson` TEXT NOT NULL,
                        `factorsJson` TEXT NOT NULL,
                        `source` TEXT NOT NULL,
                        `actionTaken` TEXT NOT NULL,
                        `scannedAtMillis` INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_scanned_links_scannedAtMillis` ON `scanned_links` (`scannedAtMillis`)")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_scanned_links_host` ON `scanned_links` (`host`)")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `blocked_domains` (
                        `domain` TEXT NOT NULL,
                        `reason` TEXT NOT NULL,
                        `addedAtMillis` INTEGER NOT NULL,
                        PRIMARY KEY(`domain`)
                    )
                    """.trimIndent()
                )
            }
        }

        fun getInstance(context: Context): ShieldDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    ShieldDatabase::class.java,
                    "invisible_shield.db"
                )
                    .addMigrations(MIGRATION_1_2)
                    .build()
                    .also { instance = it }
            }
        }
    }
}
