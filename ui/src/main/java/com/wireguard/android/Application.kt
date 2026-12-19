/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android

import android.content.res.Configuration
import android.os.Build
import android.os.StrictMode
import android.os.StrictMode.ThreadPolicy
import android.os.StrictMode.VmPolicy
import android.util.Log
import android.webkit.WebView
import androidx.appcompat.app.AppCompatDelegate
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.preferencesDataStoreFile
import com.wireguard.android.backend.Backend
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.TurnBackend
import com.wireguard.android.activity.CaptchaActivity
import com.wireguard.android.captcha.CaptchaDeviceProfile
import com.wireguard.android.captcha.CaptchaPersona
import com.wireguard.android.captcha.CaptchaWebViewManager
import com.wireguard.android.configStore.FileConfigStore
import com.wireguard.android.model.TunnelManager
import com.wireguard.android.model.TunnelStateTracker
import com.wireguard.android.tether.TetherManager
import com.wireguard.android.turn.ExpertSettings
import com.wireguard.android.turn.TurnProxyManager
import com.wireguard.android.turn.TurnSettingsStore
import com.wireguard.android.widget.WidgetStateObserver
import com.wireguard.android.widget.TunnelToggleAppWidgetProvider
import com.wireguard.android.util.AuthStore
import com.wireguard.android.util.PersistentLog
import com.wireguard.android.util.ProcessExitLog
import com.wireguard.android.util.UserKnobs
import com.wireguard.android.util.applicationScope
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.File
import java.lang.ref.WeakReference
import java.util.Locale

class Application : android.app.Application() {
    private val futureBackend = CompletableDeferred<Backend>()
    // Same reasoning as TurnProxyManager's scope: this one is shared by the
    // tunnel restore, the sharing manager and every applicationScope.launch in the
    // app. Under a plain Job a single unhandled throw cancelled the parent, so one
    // failing branch silently disabled every other feature on the scope — and,
    // with no handler installed, went on to reach uncaughtExceptionHandler and
    // kill the process. Now only the failing branch dies, and it dies logged.
    private val coroutineScope = CoroutineScope(
        SupervisorJob() + Dispatchers.Main.immediate +
            CoroutineExceptionHandler { _, e -> Log.e(TAG, "Unhandled exception in application scope", e) }
    )
    private var backend: Backend? = null
    private lateinit var preferencesDataStore: DataStore<Preferences>
    private lateinit var tunnelManager: TunnelManager
    private lateinit var turnProxyManager: TurnProxyManager
    private lateinit var tunnelStateTracker: TunnelStateTracker
    private lateinit var tetherManager: TetherManager
    private lateinit var persistentLog: PersistentLog

    private fun determineBackend(): Backend = GoBackend(applicationContext)

    override fun onCreate() {
        Log.i(TAG, USER_AGENT)
        super.onCreate()

        // First, so it is running before anything worth keeping is logged. It
        // replays what this pid logged so far, the line above included.
        persistentLog = PersistentLog(File(noBackupFilesDir, "logs")).also { it.start(coroutineScope) }
        // Why the processes before this one ended, into the journal just started.
        coroutineScope.launch(Dispatchers.IO) { ProcessExitLog.report(this@Application) }

        if (BuildConfig.DEBUG) {
            WebView.setWebContentsDebuggingEnabled(true)
            Log.d(TAG, "WebView debugging enabled for debug build")
        }

        CaptchaDeviceProfile.initialize(applicationContext)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            // Создаём канал уведомлений сразу при старте приложения
            val channel = android.app.NotificationChannel(
                "vpn_running",
                "VPN Running",
                android.app.NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Уведомление о работе туннеля"
                setShowBadge(false)
                lockscreenVisibility = android.app.Notification.VISIBILITY_PUBLIC
                setSound(null, null)
                enableVibration(false)
            }
            val nm = getSystemService(android.app.NotificationManager::class.java)
            nm?.createNotificationChannel(channel)
        }
        // Both themes share their palette with custom views. A wallpaper overlay
        // would recolor only the Material widgets and break that consistency.
        preferencesDataStore = PreferenceDataStoreFactory.create { applicationContext.preferencesDataStoreFile("settings") }
        val isTvDevice = (resources.configuration.uiMode and android.content.res.Configuration.UI_MODE_TYPE_MASK) ==
                android.content.res.Configuration.UI_MODE_TYPE_TELEVISION
        AppCompatDelegate.setDefaultNightMode(
            if (isTvDevice) AppCompatDelegate.MODE_NIGHT_YES
            else AuthStore.getInstance(this).getThemeMode().nightMode
        )
        tunnelManager = TunnelManager(
            FileConfigStore(applicationContext),
            TurnSettingsStore(applicationContext),
        )
        // Built off the main thread ahead of the first connect, which reads it
        // on main: the first getInstance opens a Keystore key and an encrypted
        // prefs file, and StrictMode put that at ~90 ms of the tap on "connect"
        // (log 23.10). Not an IO hop in setTunnelStateSerialized instead: a stop
        // landing in that suspension came before onTunnelEstablished, which
        // clears it, and the start went on to its prefetch (Codex review, 23.10).
        applicationScope.launch(Dispatchers.IO) { ExpertSettings.getInstance(this@Application) }
        // Here, on the main thread, and not with the backend: the service's
        // onStartCommand runs on main right after this onCreate and drops the
        // always-on signal while no callback is set. Registered on the IO coroutine
        // that builds the backend, they lost that race on a cold always-on start
        // (boot, an update), and with the running set empty — after a revoke or a
        // disconnect — nothing came up; under lockdown the phone had no network at
        // all (audit 2026-10-16). Both are static and need no backend.
        GoBackend.setAlwaysOnCallback { systemAlwaysOn ->
            get().applicationScope.launch { get().tunnelManager.restoreState(true, systemAlwaysOn) }
        }
        GoBackend.setRevokeCallback { get().applicationScope.launch { get().tunnelManager.onVpnRevoked() } }
        // Load wg-go library BEFORE creating TurnProxyManager to avoid UnsatisfiedLinkError
        com.wireguard.android.util.SharedLibraryLoader.loadSharedLibrary(applicationContext, "wg-go")
        turnProxyManager = TurnProxyManager(applicationContext)
        CaptchaWebViewManager.onTunnelStart(applicationContext)

        // Captcha strategy (the ladder itself lives in vk.go):
        // 1. Go HTTP auto-solve (captchaSolveModeAuto)
        //    └─ if slider advertised in settings → Go slider POC (dynamic, not in queue)
        //         └─ if slider POC fails → skip invisible WebView, jump to visible dialog
        // 2. Invisible WebView auto-click (captchaSolveModeManual)     ← visible=false
        //    (skipped when slider POC failed — invisible WebView can't solve sliders)
        // 3. Visible CaptchaActivity dialog (captchaSolveModeManualVisible) ← visible=true
        //
        // Which UI to run is decided by Go and passed in. This side used to infer it
        // from a local "have I run the invisible one yet" flag, which silently drifted
        // out of step whenever Go deviated from the plain 2-then-3 order: a slider
        // round that skipped step 2 got the invisible WebView anyway (on a captcha it
        // cannot solve, and its slider sentinel was then taken for a token), and a
        // captcha resolved by the POC left the flag set, so the next captcha opened
        // with a full-screen dialog nobody asked for.
        TurnBackend.setCaptchaHandler { redirectUri, visible ->
            Log.d(TAG, "Captcha handler invoked, visible=$visible")
            if (visible) {
                CaptchaActivity.solveCaptcha(applicationContext, redirectUri)
            } else {
                try {
                    val token = kotlinx.coroutines.runBlocking {
                        CaptchaWebViewManager.solveCaptchaAsync(redirectUri)
                    }
                    Log.d(TAG, "Auto captcha solved, got token")
                    token
                } catch (e: Exception) {
                    val isSlider = e.message == CaptchaWebViewManager.ERROR_SLIDER_DETECTED
                    val reason = if (isSlider) "slider detected" else e.message
                    Log.d(TAG, "Captcha failed ($reason), signalling Go for next mode")
                    // On slider: return a sentinel so Go runs the slider POC before
                    // falling back to the visible dialog. Otherwise empty → next mode.
                    if (isSlider) CAPTCHA_SLIDER_SENTINEL else ""
                }
            }
        }

        // The captcha handler above blocks its native worker until the user solves
        // the challenge (or the 120s dialog timeout expires), and neither the Go
        // context nor wgTurnProxyStop can reach a thread parked inside it. Native
        // calls this when it tears the proxy down, so a user who pressed disconnect
        // does not keep a dialog on screen — and the next connect does not queue
        // behind a captcha belonging to a session that is already gone.
        TurnBackend.setCaptchaCancelHandler {
            CaptchaWebViewManager.cancelActive()
            CaptchaActivity.cancelPending()
        }

        // VK refused the device identity the captcha layer presents (rate limit,
        // BOT verdict, exhausted solve ladder). Retire it so the next captcha is
        // attempted under a freshly minted persona instead of spending the rest of
        // this one's budget on an identity VK has already rejected.
        TurnBackend.setCaptchaPersonaBurnHandler { reason ->
            CaptchaPersona.burn(applicationContext, reason)
        }

        // Terminal TURN failure: every native worker gave up (an unsolvable captcha,
        // a call that no longer exists), so the tunnel has no transport left and no
        // retry will bring it back. Tell the user and take the tunnel down instead of
        // leaving a connected-looking VPN with a dead route.
        TurnBackend.setFatalHandler { reason ->
            tunnelManager.onTurnFatal(reason)
        }

        // Feed the Go captcha solver real device metrics (screen, DPR, cores,
        // memory) + a persisted stable browser_fp, instead of synthetic randoms.
        TurnBackend.setCaptchaDeviceProfileProvider {
            com.wireguard.android.captcha.CaptchaDeviceProfile.buildJson(applicationContext)
        }

        com.wireguard.android.util.ScreenStateMonitor.init(applicationContext)
        // After the monitor: the icon is also brought up to date when the screen goes off.
        com.wireguard.android.util.LauncherIcon.watch(this, coroutineScope)
        tunnelManager.onCreate()
        tunnelStateTracker = TunnelStateTracker(applicationContext)
        tunnelStateTracker.attach()
        // TetherManager's constructor subscribes to tunnelStateTracker.uiState right
        // away, so it must be created after tunnelStateTracker exists.
        tetherManager = TetherManager(applicationContext)
        // Pushed up from Go when the sharing proxy retires itself — a fatal accept
        // error, or the egress guard catching traffic that would have left outside
        // the tunnel. Without it the access point stands, SSID and password on
        // display, until the next stats poll notices; with the screen off that is
        // half a minute.
        TurnBackend.setTetherStoppedHandler { reason ->
            tetherManager.onNativeStopped(reason)
        }
        WidgetStateObserver(applicationContext).attach()
        // Every start of the process, a boot's included: a reboot drops all alarms.
        com.wireguard.android.util.SubscriptionReminder.sync(this)
        coroutineScope.launch(Dispatchers.IO) {
            backend = determineBackend()
            futureBackend.complete(backend!!)
        }
        if (BuildConfig.DEBUG) {
            StrictMode.setVmPolicy(VmPolicy.Builder().detectAll().penaltyLog().build())
            StrictMode.setThreadPolicy(ThreadPolicy.Builder().detectAll().penaltyLog().build())
        }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        // RemoteViews caches resolved colors and text; refresh when the launcher
        // changes theme, language or font size even if the VPN state is unchanged.
        TunnelToggleAppWidgetProvider.refreshAll(this)
    }

    override fun onTerminate() {
        CaptchaWebViewManager.onTunnelStop()
        coroutineScope.cancel()
        super.onTerminate()
    }

    companion object {
        val USER_AGENT = String.format(Locale.ENGLISH, "WireGuard/%s (Android %d; %s; %s; %s %s; %s; %s)", BuildConfig.VERSION_NAME, Build.VERSION.SDK_INT, if (Build.SUPPORTED_ABIS.isNotEmpty()) Build.SUPPORTED_ABIS[0] else "unknown ABI", Build.BOARD, Build.MANUFACTURER, Build.MODEL, Build.FINGERPRINT, BuildConfig.APPLICATION_ID)
        private const val TAG = "WireGuard/Application"
        // Sentinel returned from the captcha handler when the invisible WebView
        // positively identified a slider captcha. Go recognises this exact string
        // (see captchaSliderSentinel in vk.go) and runs the slider POC before
        // escalating to the visible dialog. Must stay in sync with vk.go.
        private const val CAPTCHA_SLIDER_SENTINEL = "__WGK_SLIDER_DETECTED__"
        private lateinit var weakSelf: WeakReference<Application>

        fun get(): Application {
            return weakSelf.get()!!
        }

        suspend fun getBackend() = get().futureBackend.await()

        fun getPreferencesDataStore() = get().preferencesDataStore

        fun getTunnelManager() = get().tunnelManager

        fun getTurnProxyManager() = get().turnProxyManager

        fun getTunnelStateTracker() = get().tunnelStateTracker

        fun getTetherManager() = get().tetherManager

        fun getPersistentLog() = get().persistentLog

        fun getCoroutineScope() = get().coroutineScope
    }

    init {
        weakSelf = WeakReference(this)
    }
}
