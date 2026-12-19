/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.activity

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.text.SpannableString
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.RelativeSizeSpan
import android.text.style.TypefaceSpan
import android.view.Menu
import android.view.MenuItem
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.addCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.ActionBar
import androidx.core.content.ContextCompat
import androidx.core.graphics.drawable.DrawableCompat
import androidx.fragment.app.FragmentManager
import androidx.fragment.app.FragmentTransaction
import androidx.fragment.app.commit
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.wireguard.android.Application
import com.wireguard.android.BuildConfig
import com.wireguard.android.R
import com.wireguard.android.fragment.TunnelDetailFragment
import com.wireguard.android.fragment.TunnelListFragment
import com.wireguard.android.fragment.TunnelState
import com.wireguard.android.model.ObservableTunnel
import com.wireguard.android.turn.ConnectionMode
import com.wireguard.android.util.BatteryPromptPolicy
import com.wireguard.android.util.ConnectionImport
import com.wireguard.android.util.ConnectionImportErrors
import com.wireguard.android.util.AuthStore
import com.wireguard.android.util.NotificationPromptPolicy
import com.wireguard.android.util.ThemeMode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class HomeActivity : BaseActivity(), FragmentManager.OnBackStackChangedListener {
    private var actionBar: ActionBar? = null
    private var backPressedCallback: OnBackPressedCallback? = null

    private val batteryOptLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { }

    private val notificationLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    /** The battery question was asked since the app was last opened ([NotificationPromptPolicy]). */
    private var batteryAskedNow = false

    private fun handleBackPressed() {
        val backStackEntries = supportFragmentManager.backStackEntryCount
        if (backStackEntries >= 1) supportFragmentManager.popBackStack()
        if (backStackEntries == 1) selectedTunnel = null
    }

    override fun onBackStackChanged() {
        val backStackEntries = supportFragmentManager.backStackEntryCount
        backPressedCallback?.isEnabled = backStackEntries >= 1
        if (actionBar == null) return
        actionBar!!.setDisplayHomeAsUpEnabled(backStackEntries >= 1)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.main_activity)
        actionBar = supportActionBar
        supportActionBar?.apply {
            // The build stamp rides on the title line instead of the subtitle it
            // used to have: a subtitle makes the bar two lines tall, and the
            // connect screen underneath is already height-bucketed
            // (values-h680dp / -h760dp) to survive short viewports. Monospace at
            // 0.55 of the title size and tinted a hair off the bar: a build stamp
            // riding on the wordmark, not a second piece of type. The separating
            // space sits inside the shrunk run, so the version stays tight
            // against the wordmark rather than a title-sized gap away.
            val wordmark = "WGKEYBOT"
            val stamp = " v${BuildConfig.VERSION_NAME}"
            title = SpannableString(wordmark + stamp).also {
                it.setSpan(TypefaceSpan("sans-serif-condensed"), 0, wordmark.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                it.setSpan(TypefaceSpan("monospace"), wordmark.length, it.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                it.setSpan(RelativeSizeSpan(0.55f), wordmark.length, it.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                it.setSpan(
                    ForegroundColorSpan(ContextCompat.getColor(this@HomeActivity, R.color.wgk_version_stamp)),
                    wordmark.length, it.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                )
            }
        }
        supportFragmentManager.addOnBackStackChangedListener(this)
        backPressedCallback = onBackPressedDispatcher.addCallback(this) { handleBackPressed() }
        onBackStackChanged()
        handleDeeplinkIntent(intent)
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.RESUMED) {
                Application.getTunnelStateTracker().uiState
                    .map { it.state }
                    .distinctUntilChanged()
                    .collect {
                        offerBatteryExemption(it)
                        offerNotifications(it)
                    }
            }
        }
        // The gear's tint depends on the config (ConnectionMode.inEffect),
        // which is not known until the tunnels have loaded.
        lifecycleScope.launch {
            Application.getTunnelManager().getTunnels()
            invalidateOptionsMenu()
        }
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menuInflater.inflate(R.menu.main_activity, menu)
        val barColor = if (isEffectivelyDark()) ContextCompat.getColor(this, R.color.wgk_on_surface)
            else android.graphics.Color.BLACK

        // The reserve transport used to tint a value on the connect screen, and
        // that signal has to survive the move into the settings screen: a
        // non-default mode shows as a warning-coloured gear — only while it
        // counts: a config without that mode (SRTP) connects as configured.
        val settingsColor =
            if (ConnectionMode.inEffect(this) != ConnectionMode.Mode.STANDARD) ContextCompat.getColor(this, R.color.wgk_warning)
            else barColor
        menu.findItem(R.id.menu_app_settings)?.setTintedIcon(R.drawable.ic_settings, settingsColor)
        return true
    }

    private fun MenuItem.setTintedIcon(iconRes: Int, tintColor: Int) {
        val drawable = ContextCompat.getDrawable(this@HomeActivity, iconRes)?.mutate() ?: return
        DrawableCompat.setTint(DrawableCompat.wrap(drawable), tintColor)
        icon = drawable
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            android.R.id.home -> {
                supportFragmentManager.popBackStack()
                true
            }
            R.id.menu_app_settings -> {
                startActivity(Intent(this, AppSettingsActivity::class.java))
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    override fun onStart() {
        super.onStart()
        // Not in onResume: the system's battery dialog only pauses this screen,
        // and the second question would come right behind it.
        batteryAskedNow = false
    }

    override fun onResume() {
        super.onResume()
        // The settings screen can flip the transport, and the gear carries that
        // state — rebuild the bar rather than let a stale tint stand.
        invalidateOptionsMenu()
    }

    /** Drives the tint of the bar's icons; the theme itself is set from the settings screen. */
    private fun isEffectivelyDark(): Boolean {
        return when (AuthStore.getInstance(this).getThemeMode()) {
            ThemeMode.DARK -> true
            ThemeMode.LIGHT -> false
            ThemeMode.SYSTEM -> (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
                    Configuration.UI_MODE_NIGHT_YES
        }
    }

    /**
     * Asks to be exempt from battery optimisation — once, ever, and only once a
     * session is up ([BatteryPromptPolicy]). The tunnel wants the exemption (a
     * doze-killed proxy is a dead VPN), but the system dialog alone says only
     * "may reduce battery life", so our own dialog says what it is for first.
     * Marked shown as soon as ours is up: "Not now", Back and a grant all count,
     * and the exemption can still be given later from the system settings.
     */
    private fun offerBatteryExemption(state: TunnelState) {
        val auth = AuthStore.getInstance(this)
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        if (!BatteryPromptPolicy.shouldOffer(state, auth.isBatteryPromptShown(),
                pm.isIgnoringBatteryOptimizations(packageName))) return
        auth.setBatteryPromptShown()
        batteryAskedNow = true
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.wgk_battery_prompt_title)
            .setMessage(R.string.wgk_battery_prompt_message)
            .setPositiveButton(R.string.wgk_battery_prompt_allow) { _, _ ->
                try {
                    batteryOptLauncher.launch(
                        Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                            data = Uri.parse("package:$packageName")
                        }
                    )
                } catch (_: Exception) { }
            }
            .setNegativeButton(R.string.wgk_battery_prompt_later, null)
            .show()
    }

    /**
     * Asks for the notification permission once ([NotificationPromptPolicy]),
     * saying first what the notifications are. Marked shown as soon as ours is
     * up, as with the battery question; the reminder's row in the settings leads
     * to the system's switch later.
     */
    private fun offerNotifications(state: TunnelState) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val auth = AuthStore.getInstance(this)
        val permission = Manifest.permission.POST_NOTIFICATIONS
        val granted = ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED
        if (!NotificationPromptPolicy.shouldOffer(state, needsPermission = true, granted,
                auth.isNotificationPromptShown(), batteryAskedNow)) return
        auth.setNotificationPromptShown()
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.wgk_notification_prompt_title)
            .setMessage(R.string.wgk_notification_prompt_message)
            .setPositiveButton(R.string.wgk_battery_prompt_allow) { _, _ -> notificationLauncher.launch(permission) }
            .setNegativeButton(R.string.wgk_battery_prompt_later, null)
            .show()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeeplinkIntent(intent)
    }

    private fun handleDeeplinkIntent(intent: Intent) {
        val uri = intent.data ?: return
        if (uri.scheme != "wgkeybot" || uri.host != "config") return

        val connectionInput = uri.toString()
        // Consume before importing, including offline links, so rotation cannot replay.
        intent.data = null

        lifecycleScope.launch {
            try {
                val prepared = withContext(Dispatchers.IO) {
                    ConnectionImport.prepare(connectionInput)
                }
                if (supportFragmentManager.backStackEntryCount > 0) {
                    supportFragmentManager.popBackStackImmediate(null, FragmentManager.POP_BACK_STACK_INCLUSIVE)
                    selectedTunnel = null
                }
                // TV installs the list asynchronously on cold start.
                supportFragmentManager.executePendingTransactions()
                val listFragment = supportFragmentManager.fragments
                    .filterIsInstance<TunnelListFragment>()
                    .firstOrNull() ?: throw IllegalStateException()
                // After the link has proved valid, so a bad one gets its error and
                // no question; before anything is stored.
                if (!confirmConfigReplacement()) return@launch
                listFragment.applyConnection(prepared)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Toast.makeText(this@HomeActivity, ConnectionImportErrors.message(this@HomeActivity, e), Toast.LENGTH_LONG).show()
            }
        }
    }

    override fun onSelectedTunnelChanged(
        oldTunnel: ObservableTunnel?,
        newTunnel: ObservableTunnel?
    ): Boolean {
        val fragmentManager = supportFragmentManager
        if (fragmentManager.isStateSaved) return false

        val backStackEntries = fragmentManager.backStackEntryCount
        if (newTunnel == null) {
            fragmentManager.popBackStackImmediate(0, FragmentManager.POP_BACK_STACK_INCLUSIVE)
            return true
        }
        if (backStackEntries == 2) {
            fragmentManager.popBackStackImmediate()
        } else if (backStackEntries == 0) {
            fragmentManager.commit {
                add(R.id.list_detail_container, TunnelDetailFragment())
                setTransition(FragmentTransaction.TRANSIT_FRAGMENT_FADE)
                addToBackStack(null)
            }
        }
        return true
    }
}
