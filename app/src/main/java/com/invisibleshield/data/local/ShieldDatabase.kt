package com.invisibleshield.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        ScannedAppEntity::class,
        ScanHistoryEntity::class,
        ObservationRecordEntity::class,
        SecurityAlertEntity::class,
        ScanQueueEntity::class,
        ThreatIntelHashEntity::class
    ],
    version = 1,
    exportSchema = true
)
abstract class ShieldDatabase : RoomDatabase() {
    abstract fun scannedAppDao(): ScannedAppDao
    abstract fun scanHistoryDao(): ScanHistoryDao
    abstract fun observationDao(): ObservationDao
    abstract fun securityAlertDao(): SecurityAlertDao
    abstract fun scanQueueDao(): ScanQueueDao
    abstract fun threatIntelDao(): ThreatIntelDao

    companion object {
        @Volatile
        private var instance: ShieldDatabase? = null

        fun getInstance(context: Context): ShieldDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    ShieldDatabase::class.java,
                    "invisible_shield.db"
                )
                    .fallbackToDestructiveMigration()
                    .build()
                    .also { instance = it }
            }
        }
    }
}
