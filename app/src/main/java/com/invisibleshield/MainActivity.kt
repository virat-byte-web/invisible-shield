package com.invisibleshield

import android.Manifest
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.fragment.app.FragmentActivity
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.invisibleshield.notify.SecurityNotifier
import com.invisibleshield.ui.ShieldViewModel
import com.invisibleshield.ui.components.AppLockGate
import com.invisibleshield.ui.components.FirstLaunchFingerprintSetup
import com.invisibleshield.ui.screens.AlertsScreen
import com.invisibleshield.ui.screens.AppReportScreen
import com.invisibleshield.ui.screens.AppsScreen
import com.invisibleshield.ui.screens.DashboardScreen
import com.invisibleshield.ui.screens.LinkGuardScreen
import com.invisibleshield.ui.screens.QuarantineScreen
import com.invisibleshield.ui.screens.SettingsScreen
import com.invisibleshield.ui.theme.InvisibleShieldTheme

private data class NavTab(val route: String, val label: String, val icon: ImageVector)

class MainActivity : FragmentActivity() {

    private val pendingDeepLinkPackage = mutableStateOf<String?>(null)
    private val isUnlocked = mutableStateOf(true)

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* Result handled silently; UI reflects actual system permission state */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = (application as InvisibleShieldApp).repository.preferences
        isUnlocked.value = !prefs.appLockEnabled
        pendingDeepLinkPackage.value = intent?.getStringExtra(SecurityNotifier.EXTRA_OPEN_PACKAGE)

        val tabs = listOf(
            NavTab("dashboard", "Home", Icons.Outlined.Dashboard),
            NavTab("apps", "Apps", Icons.Outlined.Apps),
            NavTab("links", "Links", Icons.Outlined.Link),
            NavTab("quarantine", "Quarantine", Icons.Outlined.Shield),
            NavTab("settings", "Settings", Icons.Outlined.Settings)
        )

        setContent {
            InvisibleShieldTheme {
                val vm: ShieldViewModel = viewModel()
                val navController = rememberNavController()
                val snackbarHostState = remember { SnackbarHostState() }

                val metrics by vm.dashboardMetrics.collectAsState()
                val filteredApps by vm.filteredApps.collectAsState()
                val recentInstalls by vm.recentlyInstalled.collectAsState()
                val recentAlerts by vm.recentAlerts.collectAsState()
                val allAlerts by vm.alerts.collectAsState()
                val unreadAlerts by vm.unreadAlertsCount.collectAsState()
                val observations by vm.activeObservations.collectAsState()
                val scannedLinks by vm.scannedLinks.collectAsState()
                val blockedDomains by vm.blockedDomains.collectAsState()
                val autoOpenSafeLinks by vm.autoOpenSafeLinks.collectAsState()
                val appLockEnabled by vm.appLockEnabled.collectAsState()
                val appLockUseFingerprint by vm.appLockUseFingerprint.collectAsState()
                val appLockFingerprintConfirmed by vm.appLockFingerprintConfirmed.collectAsState()
                val appLockSetupShown by vm.appLockSetupShown.collectAsState()
                val hasAppLockPin by vm.hasAppLockPin.collectAsState()
                val unlocked by isUnlocked
                val searchQuery by vm.searchQuery.collectAsState()
                val activeFilter by vm.appFilter.collectAsState()
                val monitorEnabled by vm.monitorEnabled.collectAsState()
                val includeSystem by vm.includeSystemApps.collectAsState()
                val threatFeedUrl by vm.threatFeedUrl.collectAsState()
                val threatIntelCount by vm.threatIntelCount.collectAsState()
                val isBusy by vm.isBusy.collectAsState()
                val statusMessage by vm.statusMessage.collectAsState()
                val deepLinkPkg by pendingDeepLinkPackage

                if (!appLockSetupShown && !appLockEnabled) {
                    FirstLaunchFingerprintSetup(
                        activity = this@MainActivity,
                        onConfirmedFingerprint = {
                            vm.confirmAndEnableFingerprint()
                            isUnlocked.value = true
                        },
                        onSkip = {
                            vm.skipFirstLaunchLockSetup()
                            isUnlocked.value = true
                        }
                    )
                    return@InvisibleShieldTheme
                }

                if (appLockEnabled && !unlocked) {
                    AppLockGate(
                        activity = this@MainActivity,
                        useFingerprint = appLockUseFingerprint,
                        fingerprintConfirmed = appLockFingerprintConfirmed,
                        hasPin = hasAppLockPin,
                        onVerifyPin = vm::verifyAppLockPin,
                        onResetUnavailableLock = {
                            vm.resetAppLockIfUnavailable()
                            isUnlocked.value = true
                        },
                        onUnlocked = { isUnlocked.value = true }
                    )
                    return@InvisibleShieldTheme
                }

                val backStackEntry by navController.currentBackStackEntryAsState()
                val currentRoute = backStackEntry?.destination?.route

                LaunchedEffect(statusMessage) {
                    statusMessage?.let {
                        snackbarHostState.showSnackbar(it)
                        vm.clearStatusMessage()
                    }
                }

                LaunchedEffect(deepLinkPkg) {
                    deepLinkPkg?.let { pkg ->
                        pendingDeepLinkPackage.value = null
                        navController.navigate("report/$pkg")
                    }
                }

                val showBottomBar = currentRoute in tabs.map { it.route }

                Scaffold(
                    snackbarHost = { SnackbarHost(snackbarHostState) },
                    bottomBar = {
                        if (showBottomBar) {
                            NavigationBar {
                                tabs.forEach { tab ->
                                    val selected = currentRoute == tab.route
                                    NavigationBarItem(
                                        selected = selected,
                                        onClick = {
                                            navController.navigate(tab.route) {
                                                popUpTo("dashboard") { saveState = true }
                                                launchSingleTop = true
                                                restoreState = true
                                            }
                                        },
                                        icon = {
                                            val badgeCount = when (tab.route) {
                                                "dashboard" -> unreadAlerts
                                                "quarantine" -> observations.size
                                                else -> 0
                                            }
                                            if (badgeCount > 0) {
                                                BadgedBox(badge = { Badge { Text(badgeCount.toString()) } }) {
                                                    Icon(tab.icon, contentDescription = tab.label)
                                                }
                                            } else {
                                                Icon(tab.icon, contentDescription = tab.label)
                                            }
                                        },
                                        label = { Text(tab.label) }
                                    )
                                }
                            }
                        }
                    }
                ) { padding ->
                    NavHost(
                        navController = navController,
                        startDestination = "dashboard",
                        modifier = Modifier.padding(padding)
                    ) {
                        composable("dashboard") {
                            val allApps = vm.installedApps.collectAsState().value
                            DashboardScreen(
                                metrics = metrics,
                                recentInstalls = recentInstalls,
                                recentAlerts = recentAlerts,
                                isBusy = isBusy,
                                monitorEnabled = monitorEnabled,
                                onRunFullScan = { vm.triggerFullScan() },
                                onReconcileNow = { vm.reconcileNow() },
                                onOpenApp = { pkg ->
                                    if (allApps.any { it.packageName == pkg }) {
                                        navController.navigate("report/$pkg")
                                    } else {
                                        navController.navigate("links")
                                    }
                                },
                                onOpenQuarantine = { navController.navigate("quarantine") },
                                onOpenAlerts = { navController.navigate("alerts") }
                            )
                        }
                        composable("apps") {
                            AppsScreen(
                                apps = filteredApps,
                                searchQuery = searchQuery,
                                activeFilter = activeFilter,
                                onSearchChange = vm::setSearchQuery,
                                onFilterChange = vm::setAppFilter,
                                onOpenApp = { pkg -> navController.navigate("report/$pkg") }
                            )
                        }
                        composable("links") {
                            LinkGuardScreen(
                                scannedLinks = scannedLinks,
                                blockedDomains = blockedDomains,
                                autoOpenSafeLinks = autoOpenSafeLinks,
                                onToggleAutoOpenSafe = vm::setAutoOpenSafeLinks,
                                onBlockDomain = vm::blockDomain,
                                onUnblockDomain = vm::unblockDomain
                            )
                        }
                        composable("quarantine") {
                            QuarantineScreen(
                                observations = observations,
                                onOpenApp = { pkg -> navController.navigate("report/$pkg") },
                                onRescan = vm::rescanPackage,
                                onMarkReviewed = vm::markReviewed
                            )
                        }
                        composable("alerts") {
                            val allApps = vm.installedApps.collectAsState().value
                            AlertsScreen(
                                alerts = allAlerts,
                                onOpenApp = { pkg ->
                                    if (allApps.any { it.packageName == pkg }) {
                                        navController.navigate("report/$pkg")
                                    } else {
                                        navController.navigate("links")
                                    }
                                },
                                onMarkRead = vm::markAlertRead,
                                onMarkAllRead = vm::markAllAlertsRead
                            )
                        }
                        composable("settings") {
                            SettingsScreen(
                                monitorEnabled = monitorEnabled,
                                includeSystemApps = includeSystem,
                                threatFeedUrl = threatFeedUrl,
                                threatIntelCount = threatIntelCount,
                                appLockEnabled = appLockEnabled,
                                appLockUseFingerprint = appLockUseFingerprint,
                                appLockFingerprintConfirmed = appLockFingerprintConfirmed,
                                hasAppLockPin = hasAppLockPin,
                                onToggleAppLock = vm::setAppLockEnabled,
                                onConfirmFingerprintEnabled = vm::confirmAndEnableFingerprint,
                                onDisableFingerprint = vm::disableFingerprintUnlock,
                                onSaveAppLockPin = vm::setAppLockPinAndEnable,
                                onToggleMonitor = { enabled ->
                                    if (enabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                        notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                    }
                                    vm.setMonitorEnabled(enabled)
                                },
                                onToggleSystemApps = vm::setIncludeSystemApps,
                                onThreatFeedUrlChange = vm::updateThreatFeedUrl,
                                onSyncThreatFeed = vm::syncThreatFeed,
                                onAddLocalHash = vm::addLocalThreatHash,
                                onRequestNotificationPermission = {
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                        notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                    }
                                },
                                onClearHistory = vm::clearLocalHistory
                            )
                        }
                        composable(
                            route = "report/{packageName}",
                            arguments = listOf(navArgument("packageName") { type = NavType.StringType })
                        ) { entry ->
                            val packageName = entry.arguments?.getString("packageName") ?: return@composable
                            val appEntity by vm.observeApp(packageName).collectAsState(initial = null)
                            val history by vm.observeHistory(packageName).collectAsState(initial = emptyList())
                            val observation by vm.observeObservation(packageName).collectAsState(initial = null)
                            AppReportScreen(
                                app = appEntity,
                                history = history,
                                observation = observation,
                                onBack = { navController.popBackStack() },
                                onRescan = { pkg -> vm.rescanPackage(pkg) },
                                onMarkReviewed = vm::markReviewed,
                                onKeepUnderObservation = vm::keepUnderObservation,
                                onSaveNotes = vm::saveObservationNotes
                            )
                        }
                    }
                }
            }
        }
    }

    override fun onStop() {
        super.onStop()
        val prefs = (application as InvisibleShieldApp).repository.preferences
        if (prefs.appLockEnabled && !isChangingConfigurations) {
            isUnlocked.value = false
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        pendingDeepLinkPackage.value = intent.getStringExtra(SecurityNotifier.EXTRA_OPEN_PACKAGE)
    }
}
