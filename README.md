# Invisible Shield — Native Kotlin Android Application

**Invisible Shield** is a native Kotlin Android security scanner with a **Xiaomi Redmi Security Scanner-style automatic post-install result experience**, built using real Android SDK APIs, Room, WorkManager (expedited jobs + 15-minute package diff), BroadcastReceiver, NotificationManager, and Jetpack Compose Material 3.

> **Honest Build & Testing Note:** This project was generated inside a cloud web container without JDK, Gradle, Android SDK, or a physical Redmi smartphone. No fake APK binary is bundled here, and every physical-device test — including Xiaomi Redmi / HyperOS / MIUI checks — is explicitly labeled **NOT TESTED**.

## Automatic Post-Install Result Flow (Redmi-Style UX)

Whenever a new app is installed or updated:
1. `PackageEventReceiver` (static manifest receiver + dynamic receiver inside `PackageMonitorService`) detects `ACTION_PACKAGE_ADDED` / `ACTION_PACKAGE_REPLACED`.
2. An immediate `"Scanning new app…"` notification appears and an **expedited** `ScanPackageWorker` runs genuine `PackageManager` & X.509 signing checks.
3. Immediately after the scan finishes, a heads-up notification posts one of three results:
   - **SAFE** (green — `LOW_RISK`, with explicit reminder that low risk is not a guarantee of safety)
   - **NOT SURE** (amber — `UNCERTAIN`, automatically added to the Quarantine Review Queue)
   - **RISKY** (red — `HIGH_RISK`, urgent warning with Uninstall & App Settings options)
4. Tapping the notification opens the dedicated full-screen **`ScanResultActivity`** showing the color-coded result banner, actual permission findings, signing certificate info, all 12 security checks (`PASSED` / `WARNING` / `FAILED` / `NOT CHECKED`), and genuine Android actions.
5. Invisible Shield **never modifies or replaces Xiaomi's built-in Redmi Security app**.

## Link Guard (v1.1.0) — Unknown Link Scanner

Before opening an unknown `http`/`https` link, Invisible Shield can inspect it locally on-device:
1. **`LinkGuardActivity`** handles `ACTION_VIEW` (`http`/`https`) when selected as default Browser / Open With, plus `ACTION_SEND` (`text/plain`) when a user shares a WhatsApp/SMS message containing a link.
2. **`UrlScanner.kt`** runs 10 pure-Kotlin local checks (HTTPS vs HTTP, local blocklist, `@` deception, raw/hex/int IP host, punycode/Unicode homograph, URL shorteners → `NOT SURE`, brand impersonation, suspicious TLD/subdomains, phishing keywords/`.apk` download lure, and non-standard port/obfuscation). External online threat-intelligence feeds are honestly reported as **`NOT CHECKED`** unless configured.
3. **SAFE (`LOW_RISK`)** links automatically open in the user's real external browser (explicitly excluding Invisible Shield to prevent intent loops) when **Auto-open SAFE links** is enabled.
4. **NOT SURE (`UNCERTAIN`)** and **RISKY (`HIGH_RISK`)** links are stopped before opening and display a full-screen warning with **Leave Site (Stay Safe)**, **Block Domain & Leave**, and confirmation-gated **Open Anyway (Not Recommended)**.
5. **`LinkGuardScreen`** (the **Links** tab) provides manual link checking, auto-open toggle, Default Apps Settings shortcut, local Blocked Domains management, and scan history.
6. **Non-destructive upgrade:** Room database upgrades from `version = 1` to `version = 2` via `MIGRATION_1_2` (`scanned_links` + `blocked_domains`), keeping all existing app scan history, alerts, and quarantine records intact.
7. **Honest Android limitation:** Ordinary Android apps cannot silently hijack every link click inside other apps. The user must choose **Invisible Shield Link Guard** in Default Apps / "Open with", or use **Share**.

## App Lock & Fingerprint (v1.2.0)

Protects Invisible Shield's scan history, blocked domains, and settings with per-device authentication (stored strictly in local `SharedPreferences` — no Room migration needed from v1.1.0):
1. **Direct first-launch confirmation (no hunting in Settings):** On the first launch on any phone (yours or a friend's), `FirstLaunchFingerprintSetup` asks once whether to use **this phone's** fingerprint and runs 1 live `BiometricPrompt` scan to apply it directly — no forced backup PIN setup needed first. You can also skip and enable it later in **Settings → App Lock & Fingerprint** (with an optional 4–6 digit salted PBKDF2 backup PIN via `AppLockHasher.kt`).
2. **Explicit per-device fingerprint confirmation:** Fingerprint unlock is OFF by default on every phone. Turning on **Use fingerprint first** shows a confirmation dialog asking whether to use **this phone's** enrolled fingerprint, then launches Android's real `BiometricPrompt` once to verify before saving. Nothing is copied or shared between phones (`allowBackup="false"`).
3. **Honest biometric diagnostic:** Uses `BiometricManager` and `KeyguardManager.isDeviceSecure` to report accurately whether a fingerprint is ready, not enrolled yet, or unavailable on the OS, with a direct **Security Settings** button.
4. **No lock-out:** Re-locks when returning from background (`onStop` → `onStart`, skipping screen rotation), automatically triggers `BiometricPrompt` when confirmed & enrolled, and always allows backup PIN fallback. `LinkGuardActivity` stays fast and unblocked so phishing links are still stopped immediately.


## Phone par Download & Install kaise karein (How to Download & Install on Your Phone)

> You cannot download a ready-made `.apk` straight onto your phone from this cloud web page because Android APK compilation requires JDK 17 + Android SDK on a computer.

1. **PC / Laptop par ZIP download karein:** Download `InvisibleShield-Android.zip` from this workspace and extract it.
2. **Android Studio mein build karein:** Open the extracted `InvisibleShield-Android` folder in Android Studio → wait for Gradle sync → click **Build → Build Bundle(s) / APK(s) → Build APK(s)**.
3. **APK location:** `app/build/outputs/apk/debug/app-debug.apk`.
4. **Phone par transfer & install karein:**
   - **Option A (USB / Direct on phone):** Copy `app-debug.apk` to your Redmi phone (USB cable, Google Drive, or messaging app) → tap the `.apk` file in File Manager → allow **Install unknown apps** when HyperOS/MIUI asks → tap **Install**.
   - **Option B (ADB):** Connect phone with USB debugging ON and run:
     ```bash
     adb devices
     adb install -r app/build/outputs/apk/debug/app-debug.apk
     ```
5. **Redmi / HyperOS Post-Install Setup (Inside Invisible Shield → Settings):**
   - Tap **Check / Request Notification Permission** (Android 13+).
   - Tap **Notifications** and enable **Floating notifications** (banner pop-up) for `SAFE`, `NOT SURE`, and `RISKY` channels.
   - Tap **AutoStart** and turn **ON** for Invisible Shield.
   - Tap **Battery Saver** and select **No restrictions**.
   - Turn **Real-time foreground monitor** **ON** and run one **Full Scan** from **Home**.

## Command-Line Build

If `gradlew` is not yet generated on your machine:
```bash
cd InvisibleShield-Android
gradle wrapper --gradle-version 8.9
./gradlew testDebugUnitTest
./gradlew assembleDebug
```

## Optional Threat Intelligence Feed Schema

By default the local SHA-256 table is empty, so Threat Intelligence checks honestly report **NOT CHECKED**. Configure hashes manually in Settings or sync a trusted HTTPS JSON feed:
```json
{
  "source": "My Trusted SHA-256 Feed",
  "indicators": [
    {
      "sha256": "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
      "label": "Example indicator label"
    }
  ]
}
```
Only public SHA-256 hash lists are downloaded — APKs and installed package lists are never uploaded.

## Android & Redmi / HyperOS Limitations

- Ordinary Android apps cannot silently suspend, freeze, or isolate arbitrary third-party apps. True isolation requires Device Owner (`DevicePolicyManager.setPackagesSuspended`), OEM integration, or root.
- Android 10–15 restricts apps from forcibly launching full-screen activities from the background while another app is active; Invisible Shield uses a high-priority heads-up notification that immediately opens the full-screen `ScanResultActivity` when tapped.
- Does not modify or replace Xiaomi's built-in Security scanner.

## Physical Device Test Matrix

| # | Scenario | Status |
|---|---|---|
| 1 | Install Invisible Shield on Redmi phone | NOT TESTED |
| 2 | Enable Notifications, Floating Banner, AutoStart & No Restrictions on HyperOS/MIUI | NOT TESTED |
| 3 | Install a separate harmless test app | NOT TESTED |
| 4 | Verify automatic installation event detection (without pressing Scan) | NOT TESTED |
| 5 | Verify immediate scanning & result notification (SAFE / NOT SURE / RISKY) | NOT TESTED |
| 6 | Tap notification and verify full-screen ScanResultActivity report | NOT TESTED |
| 7 | Verify actual permissions, signing certificate & 12 checks displayed | NOT TESTED |
| 8 | Verify NOT SURE app auto-added to quarantine review queue | NOT TESTED |
| 9 | Verify RISKY app urgent warning & user-confirmed Uninstall button | NOT TESTED |
| 10 | Update an installed app and verify automatic rescanning | NOT TESTED |
| 11 | Restart phone and verify scan history persistence & monitor recovery | NOT TESTED |
| 12 | Confirm built-in Xiaomi Redmi Security app remains untouched | NOT TESTED |
| 13 | Upgrade from v1.0 (versionCode 1) to v1.1.0 (versionCode 2) and confirm old history preserved via Room MIGRATION_1_2 | NOT TESTED |
| 14 | Open a safe HTTPS link via Link Guard and confirm auto-open into external browser without loop | NOT TESTED |
| 15 | Open a suspicious/HTTP/phishing/shortened link via Link Guard and confirm Leave Site, Block Domain, and Open Anyway dialog | NOT TESTED |
| 16 | Share a WhatsApp/SMS text containing a URL into Link Guard and verify extraction + scan | NOT TESTED |
| 17 | Run `./gradlew testDebugUnitTest` including `UrlScannerTest` and `AppLockHasherTest` | NOT TESTED |
| 18 | Enable App Lock with backup PIN, close/reopen app, and verify PIN unlock works | NOT TESTED |
| 19 | Confirm fingerprint dialog appears, requires 1 live scan before enabling, and stays OFF on cancel | NOT TESTED |
| 20 | Verify clean installation on a second phone starts with fingerprint unlock OFF until confirmed there | NOT TESTED |
