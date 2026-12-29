# Keep Room entities and Gson serialized data models intact under R8
-keep class com.invisibleshield.data.local.** { *; }
-keep class com.invisibleshield.security.** { *; }

# Keep WorkManager worker constructors
-keep class * extends androidx.work.ListenableWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}

# Gson type tokens and annotations
-keepattributes Signature
-keepattributes *Annotation*
-dontwarn sun.misc.**
