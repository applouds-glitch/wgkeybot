/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import android.app.Activity
import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DEFAULT
import android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DISABLED
import android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED
import android.content.pm.PackageManager.DONT_KILL_APP
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.util.Log
import androidx.annotation.RequiresApi
import com.wireguard.android.BuildConfig
import com.wireguard.android.turn.BenchOverrides
import com.wireguard.android.util.SeasonalIcon.Icon
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch
import java.io.File
import java.time.LocalDate

/**
 * Shows the launcher icon [SeasonalIcon] asks for.
 *
 * Android has no call to change an app's icon. The manifest holds two
 * `<activity-alias>` launcher entries for the main screen, one per icon, and
 * the icon is changed by enabling one and disabling the other.
 *
 * WHEN. Disabling the everyday alias makes Android finish every task that was
 * opened through it and drop it from the recents list (`finish-imm:
 * disabled-package`, Android 16 emulator, 2026-12-05); the process, and the
 * tunnel with it, stays. The way back closes nothing: an alias returned to its
 * manifest state does not count as disabled there. So the change is made only
 * while none of our screens is on display:
 *  - when the last of our activities stops: the user has just left the app;
 *  - when the screen goes off: a tunnel that runs for weeks keeps the process
 *    alive, and its user may not open the app once in the whole season.
 * Never at a process start with the screen on: a start from the launcher is on
 * its way to the very task the change would close.
 *
 * The Pixel launcher keeps an icon pinned to the home screen in its cell and
 * points it at the other alias (same check). Other launchers are not checked;
 * some are known to move such an icon to the end of the home screen.
 */
object LauncherIcon {
    private const val TAG = "WireGuard/LauncherIcon"

    // Component names of the manifest's aliases, not classes.
    private const val STANDARD_ALIAS = "com.wireguard.android.activity.MainActivity"
    private const val NEW_YEAR_ALIAS = "com.wireguard.android.activity.MainActivityNewYear"

    fun watch(app: Application, scope: CoroutineScope) {
        var started = 0
        app.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
            override fun onActivityStarted(activity: Activity) {
                started++
            }

            override fun onActivityStopped(activity: Activity) {
                started--
                // A rotation or a theme change stops the activity only to start
                // it again at once.
                if (started == 0 && !activity.isChangingConfigurations) {
                    scope.launch(Dispatchers.IO) { sync(app) }
                }
            }

            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
            override fun onActivityResumed(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        })
        val power = app.getSystemService(Context.POWER_SERVICE) as PowerManager
        ScreenStateMonitor.screenOn.onEach { on ->
            // isInteractive, and not the event alone: a process frozen in the
            // background gets its screen-off late, when it is thawed, and that
            // can be the user opening the app.
            if (!on && started == 0 && !power.isInteractive) {
                scope.launch(Dispatchers.IO) { sync(app) }
            }
        }.launchIn(scope)
    }

    @Synchronized
    private fun sync(context: Context) {
        try {
            val want = debugOverride(context) ?: SeasonalIcon.on(LocalDate.now())
            val pm = context.packageManager
            val standard = ComponentName(context, STANDARD_ALIAS)
            val newYear = ComponentName(context, NEW_YEAR_ALIAS)
            // Out of season both go back to what the manifest says, leaving no
            // setting of ours behind.
            val (standardState, newYearState) = when (want) {
                Icon.NEW_YEAR -> COMPONENT_ENABLED_STATE_DISABLED to COMPONENT_ENABLED_STATE_ENABLED
                Icon.STANDARD -> COMPONENT_ENABLED_STATE_DEFAULT to COMPONENT_ENABLED_STATE_DEFAULT
            }
            // Both are compared, not one: below API 33 the change is two calls,
            // and a process that died between them left one icon too many.
            if (pm.getComponentEnabledSetting(standard) == standardState &&
                pm.getComponentEnabledSetting(newYear) == newYearState
            ) return
            // DONT_KILL_APP: without it the change kills the process, and the
            // tunnel with it.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                Api33.setBoth(pm, standard, standardState, newYear, newYearState)
            } else if (want == Icon.NEW_YEAR) {
                // The icon to show first: a launcher that finds no entry at all
                // for a moment may drop the icon from the home screen.
                pm.setComponentEnabledSetting(newYear, newYearState, DONT_KILL_APP)
                pm.setComponentEnabledSetting(standard, standardState, DONT_KILL_APP)
            } else {
                pm.setComponentEnabledSetting(standard, standardState, DONT_KILL_APP)
                pm.setComponentEnabledSetting(newYear, newYearState, DONT_KILL_APP)
            }
            Log.i(TAG, "Launcher icon is now $want")
        } catch (e: Exception) {
            // An icon is not worth a crash: the next stop tries again.
            Log.w(TAG, "Cannot change the launcher icon", e)
        }
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private object Api33 {
        /** Both in one step: the launcher never sees two icons, or none. */
        fun setBoth(pm: PackageManager, standard: ComponentName, standardState: Int, newYear: ComponentName, newYearState: Int) {
            pm.setComponentEnabledSettings(
                listOf(
                    PackageManager.ComponentEnabledSetting(standard, standardState, DONT_KILL_APP),
                    PackageManager.ComponentEnabledSetting(newYear, newYearState, DONT_KILL_APP),
                )
            )
        }
    }

    private fun debugOverride(context: Context): Icon? {
        if (!BuildConfig.DEBUG) return null
        val file = File(context.filesDir, BenchOverrides.FILE_NAME)
        return if (file.isFile) SeasonalIcon.override(file.readLines()) else null
    }
}
