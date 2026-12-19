/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.activity

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.text.InputType
import android.os.Bundle
import android.util.Log
import android.view.View
import android.widget.Toast
import androidx.activity.enableEdgeToEdge
import androidx.annotation.ColorRes
import androidx.annotation.RequiresApi
import androidx.annotation.StringRes
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.isVisible
import androidx.core.view.updatePadding
import androidx.databinding.Observable
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.wireguard.android.Application
import com.wireguard.android.BR
import com.wireguard.android.BuildConfig
import com.wireguard.android.R
import com.wireguard.android.databinding.AppSettingsActivityBinding
import com.wireguard.android.databinding.ViewWgkSettingsChoiceRowBinding
import com.wireguard.android.databinding.ViewWgkTvSectionRowBinding
import com.wireguard.android.fragment.TetherSheet
import com.wireguard.android.fragment.TunnelListFragment
import com.wireguard.android.fragment.TunnelState
import com.wireguard.android.tether.TetherRouting
import com.wireguard.android.tether.TetherSettings
import com.wireguard.android.tether.formatRoutingDate
import com.wireguard.android.tether.TetherState
import com.wireguard.android.tether.TetherToggle
import com.wireguard.android.tether.messageRes
import com.wireguard.android.turn.BatteryEconomy
import com.wireguard.android.turn.ConnectionMode
import com.wireguard.android.turn.ExpertOverrides
import com.wireguard.android.turn.ExpertSettings
import com.wireguard.android.turn.TurnConfigProcessor
import com.wireguard.android.turn.CredentialSource
import com.wireguard.android.turn.VkAccount
import com.wireguard.android.turn.VkLinks
import com.wireguard.android.turn.RelayTransport
import com.wireguard.android.updater.GithubReleases
import com.wireguard.android.updater.UpdateActivity
import com.wireguard.android.util.AuthStore
import com.wireguard.android.util.SubscriptionReminder
import com.wireguard.android.util.SubscriptionStatus
import com.wireguard.android.util.ThemeMode
import com.wireguard.android.util.applicationScope
import com.wireguard.android.util.formatConfigLoadedAt
import com.wireguard.android.util.formatSubscriptionDay
import com.wireguard.android.util.localeWrapped
import com.wireguard.android.util.isTv
import com.wireguard.android.util.lockPortraitOnPhone
import com.wireguard.android.xray.ProtocolChoice
import com.wireguard.android.xray.VlessRules
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant

/**
 * The app's own settings screen: everything that belongs to this fork and not to
 * upstream's androidx preferences screen.
 *
 * Each setting is grouped under a section header and answered in place — the
 * transport is picked from the two options themselves rather than from a dialog,
 * and sharing is switched on from its own row. Only what genuinely needs room of
 * its own still opens a sheet: the access point's credentials and QR code.
 */
class AppSettingsActivity : AppCompatActivity() {

    override fun attachBaseContext(newBase: Context) = super.attachBaseContext(newBase.localeWrapped())

    private lateinit var binding: AppSettingsActivityBinding
    private lateinit var tether: TetherToggle

    /**
     * Set when the user switches sharing on here, cleared once the sheet is up.
     *
     * Switching sharing on is itself the request for the QR: the passphrase is
     * generated per session, so the code has to be scanned right after the access
     * point comes up. It cannot be opened on the tap — there is nothing to encode
     * until the state turns Active — and the wait in between can span the
     * permission dialog, which takes this screen through onStop and back. Hence a
     * flag that outlives that round trip (and a rotation, through the saved
     * state) rather than a one-shot at the tap.
     */
    private var openSheetWhenActive = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        lockPortraitOnPhone()
        // Edge to edge on every API level, not just on 15+ where the platform
        // forces it: one inset path is far easier to reason about than two. This
        // also hands the bars their transparency and icon contrast, leaving only
        // the padding to applyInsets().
        enableEdgeToEdge()
        openSheetWhenActive = savedInstanceState?.getBoolean(STATE_OPEN_WHEN_ACTIVE) == true
        binding = AppSettingsActivityBinding.inflate(layoutInflater)
        setContentView(binding.root)
        applyInsets()
        binding.wgkSettingsToolbar.setNavigationOnClickListener { finish() }

        // Registers an activity result launcher, so it has to be built here and
        // not lazily on the first tap of the switch.
        tether = TetherToggle(this, this) { renderTether(Application.getTetherManager().state.value) }

        observeSummary()
        bindConnectionMode()
        observeConnectionModeOffer()
        bindRelayTransport()
        bindBatteryEconomy()
        bindCredentialSource()
        bindVkAccount()
        bindAutoRefresh()
        bindSubscriptionReminder()
        bindTheme()
        bindUpdateCheck()
        bindExpert()
        bindTvPanes()
        focusFirstRowOnTv()
        if (bindTether()) {
            observeTether()
            // Arrived from the chip on the connect screen, which is the sharing
            // session itself asking to be opened — go straight to the sheet
            // rather than making the user find the row. Only on a fresh start:
            // a rotation would otherwise stack a second sheet on the restored one.
            if (savedInstanceState == null && intent.getBooleanExtra(EXTRA_OPEN_TETHER, false)) {
                openTetherSheet()
            }
        }
    }

    /**
     * On a TV the window hands its first focus to the first focusable view, which
     * is the back arrow: a screen that opens with "leave" selected reads as if
     * there were nothing to do here. Focus is moved to the first row of the list
     * instead (on the TV layout, the first section shown), after the layout pass
     * has settled which sections are there.
     * Back on the remote still closes the screen through the default key
     * handling, so the arrow is one way out, not the only one. Not on a phone:
     * touch mode keeps the rows unfocusable until a key is pressed, and the
     * request would be refused anyway.
     */
    private fun focusFirstRowOnTv() {
        if (!isTv()) return
        binding.wgkSettingsColumn.post { binding.wgkSettingsColumn.requestFocus(View.FOCUS_DOWN) }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(STATE_OPEN_WHEN_ACTIVE, openSheetWhenActive)
    }

    /**
     * The window is edge to edge, so the bars are this screen's to account for:
     * the toolbar grows into the status bar and paints it, the scroll view keeps
     * its last row clear of the navigation bar, and both take the sides for a
     * cutout or a gesture pill in landscape.
     */
    private fun applyInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(binding.wgkSettingsRoot) { _, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            binding.wgkSettingsToolbar.updatePadding(top = bars.top, left = bars.left, right = bars.right)
            binding.wgkSettingsScroll.updatePadding(left = bars.left, right = bars.right, bottom = bars.bottom)
            WindowInsetsCompat.CONSUMED
        }
    }

    // ── Summary ────────────────────────────────────────────────────────────────

    /**
     * The card at the top: the date the subscription runs to and when the config
     * was last loaded, as on iOS (SettingsSummaryCard). Phone layout only: the TV
     * has the date in its header pill and the config's age in its config row.
     *
     * Rendered on every start of the screen and again whenever the config is
     * stamped as loaded while it is open; a refresh saves the new date before it
     * stamps the config, so the two lines move together.
     */
    private fun observeSummary() {
        if (binding.wgkSettingsSummary == null) return
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                Application.getTunnelStateTracker().uiState
                    .map { it.configLoadedAt }
                    .distinctUntilChanged()
                    .collect(::renderSummary)
            }
        }
    }

    private fun renderSummary(configLoadedAt: Long) {
        val card = binding.wgkSettingsSummary ?: return
        val auth = AuthStore.getInstance(this)
        val status = SubscriptionStatus.of(auth.getSubscriptionExpiresAt(), Instant.now())
        val subscription = when (status) {
            is SubscriptionStatus.Active -> getString(R.string.wgk_subscription_until, formatSubscriptionDay(status.until))
            SubscriptionStatus.Expired -> getString(R.string.wgk_expired_title)
            SubscriptionStatus.Unknown -> null
        }
        // Zero is "not known here", not "never loaded": the stamp is read from
        // storage by the connect screen, and a process the tether notification
        // started straight into this screen has not read it yet. A dash would
        // say the config never came, so the line goes instead.
        val loaded = configLoadedAt != 0L
        card.root.isVisible = auth.hasAuth() && (subscription != null || loaded)
        if (!card.root.isVisible) return

        card.wgkSummarySubscription.isVisible = subscription != null
        if (subscription != null) {
            val tint = ContextCompat.getColor(
                this,
                if (status is SubscriptionStatus.Active) R.color.wgk_success else R.color.wgk_warning,
            )
            card.wgkSummaryDot.backgroundTintList = ColorStateList.valueOf(tint)
            card.wgkSummarySubscriptionText.text = subscription
            card.wgkSummarySubscriptionText.setTextColor(tint)
        }
        card.wgkSummaryConfig.isVisible = loaded
        card.wgkSummaryConfig.text = getString(
            R.string.wgk_settings_summary_config,
            formatConfigLoadedAt(configLoadedAt, compact = true),
        )
        // "13.11 · 14:32" is read out as a string of numbers; TalkBack gets the
        // phrase the TV shows instead ("Загружено 13.11 14:32").
        card.root.contentDescription = listOfNotNull(
            subscription,
            if (loaded) "${getString(R.string.wgk_profile_name)}, ${formatConfigLoadedAt(configLoadedAt)}" else null,
        ).joinToString(". ")
    }

    // ── Connection mode ────────────────────────────────────────────────────────

    private fun bindConnectionMode() {
        binding.wgkChoiceStandard.apply {
            wgkChoiceTitle.setText(R.string.wgk_connection_mode_standard_value)
            wgkChoiceDesc.setText(R.string.wgk_connection_mode_standard_desc)
            wgkChoiceRoot.setOnClickListener { setConnectionMode(ConnectionMode.Mode.STANDARD) }
        }
        binding.wgkChoiceCompatible.apply {
            wgkChoiceTitle.setText(R.string.wgk_connection_mode_compatible_value)
            wgkChoiceDesc.setText(R.string.wgk_connection_mode_compatible_desc)
            wgkChoiceRoot.setOnClickListener { setConnectionMode(ConnectionMode.Mode.COMPATIBLE) }
        }
        binding.wgkChoiceDns.apply {
            wgkChoiceTitle.setText(R.string.wgk_connection_mode_dns_value)
            wgkChoiceDesc.setText(R.string.wgk_connection_mode_dns_desc)
            wgkChoiceRoot.setOnClickListener { setConnectionMode(ConnectionMode.Mode.DNS) }
        }
        renderConnectionMode()
    }

    /**
     * Whether the mode is offered follows the config (ConnectionMode.isOffered),
     * which may not be loaded yet when this screen comes up — after the process
     * was killed behind it — and may be replaced by a config refresh finishing
     * while it is open. The tunnel reports the change from the IO thread, so the
     * views are touched from the collector, not from the callback.
     */
    private fun observeConnectionModeOffer() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                val tunnel = Application.getTunnelManager().primaryTunnel()
                if (tunnel == null) {
                    renderConnectionMode()
                    return@repeatOnLifecycle
                }
                callbackFlow {
                    val callback = object : Observable.OnPropertyChangedCallback() {
                        override fun onPropertyChanged(sender: Observable?, propertyId: Int) {
                            if (propertyId == BR.turnSettings) trySend(Unit)
                        }
                    }
                    tunnel.addOnPropertyChangedCallback(callback)
                    // The first render comes after the callback is in, so a change
                    // landing in between is not lost.
                    trySend(Unit)
                    awaitClose { tunnel.removeOnPropertyChangedCallback(callback) }
                }.collect { renderConnectionMode() }
            }
        }
    }

    private fun setConnectionMode(mode: ConnectionMode.Mode) {
        if (ConnectionMode.mode(this) == mode) return
        ConnectionMode.setMode(this, mode)
        renderConnectionMode()
    }

    private fun renderConnectionMode() {
        // A mode the config cannot use is not offered (ConnectionMode.isOffered),
        // and with only the standard one left there is no choice to show (SRTP).
        val compatible = ConnectionMode.isOffered(ConnectionMode.Mode.COMPATIBLE)
        val dns = ConnectionMode.isOffered(ConnectionMode.Mode.DNS)
        binding.wgkConnectionSection.isVisible = compatible || dns
        binding.wgkChoiceCompatible.root.isVisible = compatible
        binding.wgkChoiceDns.root.isVisible = dns
        binding.wgkChoiceDnsDivider?.isVisible = dns
        renderTvSections()
        if (!compatible && !dns) return
        // What the next connect uses: a mode chosen for another config shows as
        // the standard one it falls back to.
        val mode = ConnectionMode.inEffect(this)
        binding.wgkChoiceStandard.select(mode == ConnectionMode.Mode.STANDARD, R.color.wgk_primary)
        // The other modes are the non-default ones, and they say so in warning
        // colour everywhere they show: here, and on the gear in the main toolbar.
        binding.wgkChoiceCompatible.select(mode == ConnectionMode.Mode.COMPATIBLE, R.color.wgk_warning)
        binding.wgkChoiceDns.select(mode == ConnectionMode.Mode.DNS, R.color.wgk_warning)
    }

    // ── Relay transport ────────────────────────────────────────────────────────

    /**
     * Three choices, not a switch: the operator is recognised on its own, so there
     * has to be a way to overrule it in either direction — TCP for a SIM the rule
     * does not know or a router carrying one, UDP for an RTK SIM where the network
     * is not whitelisted. See [RelayTransport].
     */
    private fun bindRelayTransport() {
        binding.wgkTransportAuto.apply {
            wgkChoiceTitle.setText(R.string.wgk_relay_transport_auto_value)
            wgkChoiceDesc.setText(R.string.wgk_relay_transport_auto_desc)
            wgkChoiceRoot.setOnClickListener { setRelayTransport(RelayTransport.Mode.AUTO) }
        }
        binding.wgkTransportUdp.apply {
            wgkChoiceTitle.setText(R.string.wgk_relay_transport_udp_value)
            wgkChoiceDesc.setText(R.string.wgk_relay_transport_udp_desc)
            wgkChoiceRoot.setOnClickListener { setRelayTransport(RelayTransport.Mode.UDP) }
        }
        binding.wgkTransportTcp.apply {
            wgkChoiceTitle.setText(R.string.wgk_relay_transport_tcp_value)
            wgkChoiceDesc.setText(R.string.wgk_relay_transport_tcp_desc)
            wgkChoiceRoot.setOnClickListener { setRelayTransport(RelayTransport.Mode.TCP) }
        }
        binding.wgkTransportAuto.compact()
        binding.wgkTransportUdp.compact()
        binding.wgkTransportTcp.compact()
        renderRelayTransport()
    }

    private fun setRelayTransport(mode: RelayTransport.Mode) {
        if (RelayTransport.mode(this) == mode) return
        RelayTransport.setMode(this, mode)
        renderRelayTransport()
        // Takes effect on the next dial, without a reconnect: see onRelayTransportChanged.
        Application.getTurnProxyManager().onRelayTransportChanged()
    }

    private fun renderRelayTransport() {
        renderTvSections()
        val mode = RelayTransport.mode(this)
        binding.wgkTransportAuto.select(mode == RelayTransport.Mode.AUTO, R.color.wgk_primary)
        binding.wgkTransportUdp.select(mode == RelayTransport.Mode.UDP, R.color.wgk_primary)
        // The slower transport, in the same warning colour as the fallback mode.
        binding.wgkTransportTcp.select(mode == RelayTransport.Mode.TCP, R.color.wgk_warning)
    }

    private fun ViewWgkSettingsChoiceRowBinding.select(selected: Boolean, @ColorRes accent: Int) {
        wgkChoiceRoot.isSelected = selected
        wgkChoiceRadio.isChecked = selected
        wgkChoiceRadio.buttonTintList = ColorStateList(
            arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()),
            intArrayOf(
                ContextCompat.getColor(this@AppSettingsActivity, accent),
                ContextCompat.getColor(this@AppSettingsActivity, R.color.wgk_outline)
            )
        )
    }

    /**
     * The slimmer row of the cards that are set once and left alone — relay
     * transport and theme — under the full-height rows of sharing and the
     * connection mode, which are what this screen is opened for.
     *
     * Only the height goes: the radio keeps its 48dp width, so its circle stays
     * on the same vertical line as the radios and switches of the other cards.
     * Both minimums are cleared because a radio is a TextView, which keeps a
     * minimum height of its own next to the View one, and the style sets both.
     */
    private fun ViewWgkSettingsChoiceRowBinding.compact() {
        val pad = resources.getDimensionPixelSize(R.dimen.wgk_settings_choice_compact_pad)
        wgkChoiceRoot.minimumHeight = resources.getDimensionPixelSize(R.dimen.wgk_settings_choice_compact_min)
        wgkChoiceRoot.updatePadding(top = pad, bottom = pad)
        wgkChoiceRadio.minHeight = 0
        wgkChoiceRadio.minimumHeight = 0
    }

    /**
     * Keepalives half as often with the screen off ([BatteryEconomy]). The row
     * is in the phone layout only. Takes effect at once, without a reconnect:
     * see TurnProxyManager.onEconomyChanged.
     */
    private fun bindBatteryEconomy() {
        binding.wgkBatteryEconomyRow?.apply {
            wgkSwitchIcon.setImageResource(R.drawable.ic_battery)
            wgkSwitchLabel.setText(R.string.wgk_battery_economy_label)
            wgkSwitchValue.setText(R.string.wgk_battery_economy_desc)
            wgkSwitch.isChecked = BatteryEconomy.isEnabled(this@AppSettingsActivity)
            wgkSwitchRoot.setOnClickListener {
                val enabled = !BatteryEconomy.isEnabled(this@AppSettingsActivity)
                BatteryEconomy.setEnabled(this@AppSettingsActivity, enabled)
                wgkSwitch.isChecked = enabled
                Application.getTurnProxyManager().onEconomyChanged()
            }
        }
    }

    /**
     * The VK account credentials come from while VK keeps anonymous joins to
     * calls closed ([VkAccount]): signs in on VK's page, or out after asking.
     * On a TV the row has a section and a pane of its own.
     */
    /**
     * Where access to VK calls comes from ([CredentialSource]): a VK Teams guest,
     * the default, with our server behind it; or the user's own VK account
     * alone; or our server alone. Asked here only. Applies at the next
     * connection. The VK account row below shows with the account only.
     */
    private fun bindCredentialSource() {
        binding.wgkVkSourceTeams.apply {
            wgkChoiceTitle.setText(R.string.wgk_vk_source_teams_value)
            wgkChoiceDesc.setText(R.string.wgk_vk_source_teams_desc)
            wgkChoiceRoot.setOnClickListener { setCredentialSource(CredentialSource.Source.TEAMS) }
        }
        binding.wgkVkSourceAccount.apply {
            wgkChoiceTitle.setText(R.string.wgk_vk_source_account_value)
            wgkChoiceDesc.setText(R.string.wgk_vk_source_account_desc)
            wgkChoiceRoot.setOnClickListener { setCredentialSource(CredentialSource.Source.ACCOUNT) }
        }
        binding.wgkVkSourceServer.apply {
            wgkChoiceTitle.setText(R.string.wgk_vk_source_server_value)
            wgkChoiceDesc.setText(R.string.wgk_vk_source_server_desc)
            wgkChoiceRoot.setOnClickListener { setCredentialSource(CredentialSource.Source.SERVER) }
        }
        renderCredentialSource()
    }

    private fun setCredentialSource(source: CredentialSource.Source) {
        if (CredentialSource.chosen(this) == source) return
        CredentialSource.choose(this, source)
        renderCredentialSource()
    }

    private fun renderCredentialSource() {
        // Before a choice VK Teams is what a start uses, and what shows.
        val source = CredentialSource.effective(this)
        binding.wgkVkSourceTeams.select(source == CredentialSource.Source.TEAMS, R.color.wgk_primary)
        binding.wgkVkSourceAccount.select(source == CredentialSource.Source.ACCOUNT, R.color.wgk_primary)
        binding.wgkVkSourceServer.select(source == CredentialSource.Source.SERVER, R.color.wgk_primary)
        // The sign-in counts with the account only: Teams falls back on our server.
        val account = source == CredentialSource.Source.ACCOUNT
        binding.wgkVkAccountCard?.isVisible = account
        binding.wgkVkAccountRow.root.isVisible = account
        renderTvSections()
    }

    private fun bindVkAccount() {
        val row = binding.wgkVkAccountRow
        val account = VkAccount.getInstance(this)
        row.wgkRowIcon.setImageResource(R.drawable.ic_key)
        row.wgkRowLabel.setText(R.string.wgk_vk_account_label)
        row.wgkRowValue.maxLines = 3
        row.wgkRowBtn.setOnClickListener {
            if (!account.signedIn.value) {
                startActivity(Intent(this, VkLoginActivity::class.java))
                return@setOnClickListener
            }
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.wgk_vk_account_signout_title)
                .setMessage(R.string.wgk_vk_account_signout_message)
                .setPositiveButton(R.string.wgk_vk_account_signout) { _, _ -> account.signOut() }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                account.signedIn.collect { signedIn ->
                    row.wgkRowValue.setText(
                        if (signedIn) R.string.wgk_vk_account_signed_in else R.string.wgk_vk_account_signed_out
                    )
                    renderTvSections()
                }
            }
        }
    }

    private fun bindAutoRefresh() {
        val auth = AuthStore.getInstance(this)
        binding.wgkAutoRefreshRow.apply {
            wgkSwitchIcon.setImageResource(R.drawable.ic_auto_renew)
            wgkSwitchLabel.setText(R.string.wgk_auto_refresh_label)
            wgkSwitchValue.setText(R.string.wgk_auto_refresh_desc)
            wgkSwitch.isChecked = auth.isAutoRefreshEnabled()
            wgkSwitchRoot.setOnClickListener {
                val enabled = !auth.isAutoRefreshEnabled()
                auth.setAutoRefreshEnabled(enabled)
                wgkSwitch.isChecked = enabled
                renderTvSections()
            }
        }
    }

    private fun bindSubscriptionReminder() {
        val row = binding.wgkSubReminderRow ?: return
        row.wgkSwitchIcon.setImageResource(R.drawable.ic_event)
        row.wgkSwitchLabel.setText(R.string.wgk_sub_reminder_label)
        row.wgkSwitchRoot.setOnClickListener {
            // With notifications off in the system the app's own switch changes
            // nothing the user would see, so the tap leads to the one that does.
            if (!SubscriptionReminder.canShow(this)) {
                try {
                    startActivity(SubscriptionReminder.systemSettingsIntent(this))
                } catch (e: ActivityNotFoundException) {
                    Log.w(TAG, "no notification settings screen", e)
                }
                return@setOnClickListener
            }
            val auth = AuthStore.getInstance(this)
            auth.setSubscriptionReminderEnabled(!auth.isSubscriptionReminderEnabled())
            SubscriptionReminder.sync(this)
            renderSubscriptionReminder()
        }
    }

    /** At every return to the screen: the system's switch may have been flipped meanwhile. */
    private fun renderSubscriptionReminder() {
        val row = binding.wgkSubReminderRow ?: return
        val auth = AuthStore.getInstance(this)
        // Without a date there is nothing to remind of.
        val known = auth.hasAuth() &&
            SubscriptionStatus.of(auth.getSubscriptionExpiresAt(), Instant.now()) !is SubscriptionStatus.Unknown
        row.root.isVisible = known
        binding.wgkSubReminderDivider?.isVisible = known
        val canShow = SubscriptionReminder.canShow(this)
        row.wgkSwitch.isChecked = canShow && auth.isSubscriptionReminderEnabled()
        row.wgkSwitchValue.setText(
            if (canShow) R.string.wgk_sub_reminder_desc else R.string.wgk_sub_reminder_blocked
        )
    }

    // ── Appearance ─────────────────────────────────────────────────────────────

    /**
     * The theme, moved here from an unlabelled icon in the connect screen's
     * toolbar: the phone's own, or light or dark picked by hand. The stored
     * default stays dark (see [ThemeMode]); following the system is opt-in.
     */
    private fun bindTheme() {
        binding.wgkThemeSystem.apply {
            wgkChoiceTitle.setText(R.string.wgk_theme_system_value)
            wgkChoiceDesc.setText(R.string.wgk_theme_system_desc)
            wgkChoiceRoot.setOnClickListener { setTheme(ThemeMode.SYSTEM) }
        }
        // Light and dark need no second line: the name is the whole of it.
        binding.wgkThemeLight.apply {
            wgkChoiceTitle.setText(R.string.wgk_theme_light_value)
            wgkChoiceDesc.isVisible = false
            wgkChoiceRoot.setOnClickListener { setTheme(ThemeMode.LIGHT) }
        }
        binding.wgkThemeDark.apply {
            wgkChoiceTitle.setText(R.string.wgk_theme_dark_value)
            wgkChoiceDesc.isVisible = false
            wgkChoiceRoot.setOnClickListener { setTheme(ThemeMode.DARK) }
        }
        binding.wgkThemeSystem.compact()
        binding.wgkThemeLight.compact()
        binding.wgkThemeDark.compact()
        renderTheme()
    }

    private fun setTheme(mode: ThemeMode) {
        val store = AuthStore.getInstance(this)
        if (store.getThemeMode() == mode) return
        store.setThemeMode(mode)
        // Rendered here and not left to the recreation: that only happens when
        // the colours actually change, and going from dark to "as on the phone"
        // on a phone that is itself dark changes none — the radio would stay
        // where it was.
        renderTheme()
        AppCompatDelegate.setDefaultNightMode(mode.nightMode)
    }

    private fun renderTheme() {
        // The TV is always dark (Application forces night mode there), whatever
        // is stored, so its one option shows as chosen.
        val mode = if (binding.wgkTvSectionTheme != null) ThemeMode.DARK else AuthStore.getInstance(this).getThemeMode()
        binding.wgkThemeSystem.select(mode == ThemeMode.SYSTEM, R.color.wgk_primary)
        binding.wgkThemeLight.select(mode == ThemeMode.LIGHT, R.color.wgk_primary)
        binding.wgkThemeDark.select(mode == ThemeMode.DARK, R.color.wgk_primary)
    }

    // ── Update check ───────────────────────────────────────────────────────────

    /** What the row says; [Available] also changes what a tap does. */
    private sealed interface UpdateCheck {
        data object Idle : UpdateCheck
        data object Running : UpdateCheck
        data object Latest : UpdateCheck
        data class Available(val release: GithubReleases.Release) : UpdateCheck
        data class Failed(val message: String) : UpdateCheck
    }

    private var updateCheck: UpdateCheck = UpdateCheck.Idle

    /**
     * The installed version, and a check for a newer one on GitHub made by hand.
     *
     * The server already announces updates with the config, but only when a config
     * is fetched and only what it has been told about; this asks the place the
     * releases are published, whenever the user wants to know. Installing is the
     * same [UpdateActivity] either way, with the same package, version and
     * signature checks — GitHub is where the file is fetched from, not why it is
     * trusted.
     *
     * Absent without a repository to ask, and in the Play build, which the store
     * updates and which may not update itself.
     */
    private fun bindUpdateCheck() {
        val repo = BuildConfig.RELEASES_REPO
        val offered = BuildConfig.BUILD_TYPE != "googleplay" && GithubReleases.isRepo(repo)
        binding.wgkUpdateSection.isVisible = offered
        if (!offered) return
        binding.wgkUpdateRow.apply {
            wgkRowIcon.setImageResource(R.drawable.ic_refresh)
            wgkRowLabel.text = getString(R.string.wgk_update_check_label, BuildConfig.VERSION_NAME)
            wgkRowChevron.isVisible = false
            wgkRowBtn.setOnClickListener {
                when (val state = updateCheck) {
                    UpdateCheck.Running -> Unit
                    is UpdateCheck.Available -> offerUpdate(state.release)
                    else -> checkForUpdate(repo)
                }
            }
        }
        renderUpdateCheck()
    }

    private fun checkForUpdate(repo: String) {
        updateCheck = UpdateCheck.Running
        renderUpdateCheck()
        lifecycleScope.launch {
            updateCheck = try {
                val release = withContext(Dispatchers.IO) { GithubReleases.latest(repo) }
                if (GithubReleases.isNewer(release.version, BuildConfig.VERSION_NAME)) UpdateCheck.Available(release)
                else UpdateCheck.Latest
            } catch (e: CancellationException) {
                throw e
            } catch (_: GithubReleases.NoReleaseException) {
                UpdateCheck.Failed(getString(R.string.wgk_update_check_no_release))
            } catch (e: Exception) {
                Log.w(TAG, "Update check failed", e)
                UpdateCheck.Failed(getString(R.string.wgk_update_check_failed, e.localizedMessage ?: e.javaClass.simpleName))
            }
            renderUpdateCheck()
            (updateCheck as? UpdateCheck.Available)?.let { offerUpdate(it.release) }
        }
    }

    /** The same question the config refresh asks when the server names a newer version. */
    private fun offerUpdate(release: GithubReleases.Release) {
        MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.wgk_update_available_title, release.version))
            .setMessage(R.string.wgk_update_available_message)
            .setPositiveButton(R.string.wgk_update_now) { _, _ -> UpdateActivity.open(this, release.downloadUrl) }
            .setNegativeButton(R.string.wgk_update_later, null)
            .show()
    }

    private fun renderUpdateCheck() {
        binding.wgkUpdateRow.wgkRowValue.apply {
            val state = updateCheck
            text = when (state) {
                UpdateCheck.Idle -> getString(R.string.wgk_update_check_idle)
                UpdateCheck.Running -> getString(R.string.wgk_update_check_running)
                UpdateCheck.Latest -> getString(R.string.wgk_update_check_latest)
                is UpdateCheck.Available -> getString(R.string.wgk_update_check_available, state.release.version)
                is UpdateCheck.Failed -> state.message
            }
            setTextColor(ContextCompat.getColor(this@AppSettingsActivity, when (state) {
                is UpdateCheck.Available -> R.color.wgk_primary
                is UpdateCheck.Failed -> R.color.wgk_warning
                else -> R.color.wgk_on_surface_variant
            }))
        }
    }

    // ── Expert mode ────────────────────────────────────────────────────────────

    /** The MTU and DNS dialogs, held so a recreation takes them down (see [showTextInputDialog]). */
    private var expertDialog: AlertDialog? = null

    private val expert: ExpertSettings get() = ExpertSettings.getInstance(this)

    /**
     * Overrides of the bot's configuration for the next connection: the tunnel
     * MTU, the resolvers inside the tunnel and the VK call links. Stored values
     * like the rest of this screen, so they are readable and editable with the
     * tunnel down; the switch is what makes any of them count, and the rows
     * only come out from under it once it is on. Nothing here touches a
     * running tunnel — the note under the card says so. See [ExpertSettings]
     * for why these are overrides and not edits of the config.
     */
    private fun bindExpert() {
        binding.wgkExpertSwitchRow.apply {
            wgkSwitchIcon.setImageResource(R.drawable.ic_settings)
            wgkSwitchLabel.setText(R.string.wgk_expert_switch_label)
            wgkSwitchValue.setText(R.string.wgk_expert_switch_desc)
            wgkSwitchValue.maxLines = 3
            wgkSwitchRoot.setOnClickListener {
                expert.setEnabled(!expert.isEnabled())
                renderExpert()
            }
        }
        binding.wgkExpertMtuRow.apply {
            wgkRowIcon.setImageResource(R.drawable.ic_straighten)
            wgkRowLabel.setText(R.string.wgk_expert_mtu_label)
            wgkRowBtn.setOnClickListener { chooseMtu() }
        }
        binding.wgkExpertDnsRow.apply {
            wgkRowIcon.setImageResource(R.drawable.ic_dns)
            wgkRowLabel.setText(R.string.wgk_expert_dns_label)
            wgkRowBtn.setOnClickListener { chooseDns() }
        }
        binding.wgkExpertLinksRow.apply {
            wgkRowIcon.setImageResource(R.drawable.ic_key)
            wgkRowLabel.setText(R.string.wgk_expert_links_label)
            wgkRowBtn.setOnClickListener {
                startActivity(Intent(this@AppSettingsActivity, VkLinksActivity::class.java))
            }
        }
        renderExpert()
    }

    private fun renderExpert() {
        renderTvSections()
        val enabled = expert.isEnabled()
        binding.wgkExpertSwitchRow.wgkSwitch.isChecked = enabled
        binding.wgkExpertRows.isVisible = enabled
        if (!enabled) return

        val tunnel = Application.getTunnelManager().primaryTunnelOrNull()
        val configured = VkLinks.split(tunnel?.turnSettings?.vkLink.orEmpty()).size
        val own = VkLinks.parse(expert.vkLinksText()).hashes.size
        binding.wgkExpertLinksRow.wgkRowValue.text =
            if (own > 0) getString(R.string.wgk_expert_links_own_value, own)
            else getString(R.string.wgk_expert_links_config_value, configured)

        val mtu = expert.mtu().takeIf { ExpertOverrides.isValidMtu(it) }
        val dns = ExpertOverrides.parseDns(expert.dns())?.takeIf { it.isNotEmpty() }
        // "From the configuration" names the config's value, which takes a
        // load: shown without it until then, and never wrong meanwhile.
        binding.wgkExpertMtuRow.wgkRowValue.text = mtu?.toString() ?: getString(R.string.wgk_expert_from_config)
        binding.wgkExpertDnsRow.wgkRowValue.text = dns?.let { ExpertOverrides.formatDns(it) } ?: getString(R.string.wgk_expert_from_config)
        if (tunnel == null || (mtu != null && dns != null)) return
        lifecycleScope.launch {
            val iface = try {
                tunnel.getConfigAsync().`interface`
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "config unavailable for the expert rows", e)
                return@launch
            }
            if (mtu == null) {
                binding.wgkExpertMtuRow.wgkRowValue.text = getString(
                    R.string.wgk_expert_from_config_value,
                    iface.mtu.orElse(TurnConfigProcessor.TURN_DEFAULT_MTU).toString(),
                )
            }
            if (dns == null && iface.dnsServers.isNotEmpty()) {
                binding.wgkExpertDnsRow.wgkRowValue.text = getString(
                    R.string.wgk_expert_from_config_value,
                    ExpertOverrides.formatDns(iface.dnsServers.toList()),
                )
            }
        }
    }

    /**
     * The config's, the two values that matter over TURN (see
     * [TurnConfigProcessor.TURN_DEFAULT_MTU] for what each costs on the wire),
     * or a number typed in.
     */
    private fun chooseMtu() {
        val options = arrayOf(
            getString(R.string.wgk_expert_from_config),
            getString(R.string.wgk_expert_mtu_1200),
            getString(R.string.wgk_expert_mtu_1280),
            getString(R.string.wgk_expert_custom),
        )
        val checked = when (expert.mtu()) {
            0 -> 0
            1200 -> 1
            1280 -> 2
            else -> 3
        }
        showExpertDialog(
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.wgk_expert_mtu_label)
                .setSingleChoiceItems(options, checked) { dialog, which ->
                    dialog.dismiss()
                    when (which) {
                        0 -> expert.setMtu(0)
                        1 -> expert.setMtu(1200)
                        2 -> expert.setMtu(1280)
                        else -> {
                            editMtu()
                            return@setSingleChoiceItems
                        }
                    }
                    renderExpert()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .create()
                .also { it.show() },
        )
    }

    private fun editMtu() {
        val current = expert.mtu().takeIf { ExpertOverrides.isValidMtu(it) }?.toString().orEmpty()
        showExpertDialog(
            showTextInputDialog(
                title = R.string.wgk_expert_mtu_label,
                hint = R.string.wgk_expert_mtu_hint,
                current = current,
                inputType = InputType.TYPE_CLASS_NUMBER,
                validate = { v -> v.toIntOrNull()?.let { ExpertOverrides.isValidMtu(it) } == true },
                invalid = R.string.wgk_expert_mtu_invalid,
            ) { value ->
                expert.setMtu(value.toInt())
                renderExpert()
            },
        )
    }

    /** The config's resolvers, a public one, or addresses typed in. */
    private fun chooseDns() {
        val current = ExpertOverrides.parseDns(expert.dns())?.let { ExpertOverrides.formatDns(it) }.orEmpty()
        val options = ArrayList<String>()
        options.add(getString(R.string.wgk_expert_from_config))
        DNS_PRESETS.forEach { (name, servers) -> options.add("$name · $servers") }
        options.add(getString(R.string.wgk_expert_custom))
        val checked = when {
            current.isEmpty() -> 0
            else -> DNS_PRESETS.indexOfFirst { it.second == current }.let { if (it < 0) options.size - 1 else it + 1 }
        }
        showExpertDialog(
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.wgk_expert_dns_label)
                .setSingleChoiceItems(options.toTypedArray(), checked) { dialog, which ->
                    dialog.dismiss()
                    when {
                        which == 0 -> expert.setDns("")
                        which <= DNS_PRESETS.size -> expert.setDns(DNS_PRESETS[which - 1].second)
                        else -> {
                            editDns()
                            return@setSingleChoiceItems
                        }
                    }
                    renderExpert()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .create()
                .also { it.show() },
        )
    }

    private fun editDns() {
        showExpertDialog(
            showTextInputDialog(
                title = R.string.wgk_expert_dns_label,
                hint = R.string.wgk_expert_dns_hint,
                current = expert.dns(),
                validate = { v -> ExpertOverrides.parseDns(v) != null },
                invalid = R.string.wgk_expert_dns_invalid,
            ) { value ->
                expert.setDns(ExpertOverrides.parseDns(value)?.let { ExpertOverrides.formatDns(it) }.orEmpty())
                renderExpert()
            },
        )
    }

    /** One expert dialog at a time, and none left behind by a recreation. */
    private fun showExpertDialog(prompt: AlertDialog) {
        expertDialog?.takeIf { it !== prompt }?.dismiss()
        expertDialog = prompt
        prompt.setOnDismissListener { if (expertDialog === prompt) expertDialog = null }
    }

    // ── Android TV: two panes ──────────────────────────────────────────────────

    /** A section of the TV list, its pane, and the option rows in the pane. */
    private class TvSection(val row: ViewWgkTvSectionRowBinding, val pane: View, val options: List<View>) {
        /** Shown in the list: the mode and the update sections can be hidden through their wrappers. */
        fun listed(): Boolean = row.root.isVisible && (row.root.parent as? View)?.isVisible != false
    }

    private var tvSections: List<TvSection> = emptyList()
    private var tvSelected: TvSection? = null

    /**
     * The panes of the TV layout (layout-television/app_settings_activity.xml):
     * the sections on the left, the options of the one in focus on the right.
     * Focus on a section shows its pane; right goes to its first option, left
     * from an option comes back; OK on a section does what right does.
     *
     * Only the panes are wired here. The option rows in them are the phone's,
     * under the phone's ids, bound by the code above, so nothing is stored or
     * decided twice. Does nothing on the phone layout, which has none of these
     * views.
     */
    private fun bindTvPanes() {
        val b = binding
        b.wgkTvSettingsBack?.setOnClickListener { finish() }
        tvSections = listOfNotNull(
            tvSection(b.wgkTvSectionMode, b.wgkTvPaneMode, R.string.wgk_connection_mode_title,
                b.wgkChoiceStandard.root, b.wgkChoiceCompatible.root, b.wgkChoiceDns.root),
            tvSection(b.wgkTvSectionTransport, b.wgkTvPaneTransport, R.string.wgk_relay_transport_title,
                b.wgkTransportAuto.root, b.wgkTransportUdp.root, b.wgkTransportTcp.root),
            tvSection(b.wgkTvSectionVkAccount, b.wgkTvPaneVkAccount, R.string.wgk_vk_access_title,
                b.wgkVkSourceTeams.root, b.wgkVkSourceAccount.root, b.wgkVkSourceServer.root, b.wgkVkAccountRow.root),
            tvSection(b.wgkTvSectionConfig, b.wgkTvPaneConfig, R.string.wgk_profile_name,
                b.wgkAutoRefreshRow.root, b.wgkTvConfigRefreshRow?.root),
            tvSection(b.wgkTvSectionTheme, b.wgkTvPaneTheme, R.string.wgk_settings_section_appearance,
                b.wgkThemeDark.root),
            tvSection(b.wgkTvSectionUpdate, b.wgkTvPaneUpdate, R.string.wgk_tv_section_update,
                b.wgkUpdateRow.root, b.wgkTvUpdateAllowRow?.root),
            tvSection(b.wgkTvSectionExpert, b.wgkTvPaneExpert, R.string.wgk_expert_section,
                b.wgkExpertSwitchRow.root, b.wgkExpertMtuRow.root, b.wgkExpertDnsRow.root, b.wgkExpertLinksRow.root),
        )
        if (tvSections.isEmpty()) return

        bindTvTheme()
        bindTvConfigRefresh()
        bindTvUpdateAllow()
        for (section in tvSections) {
            val root = section.row.root
            root.setOnFocusChangeListener { _, hasFocus -> if (hasFocus) selectTvSection(section) }
            root.setOnClickListener { tvFirstOption(section)?.requestFocus() }
            for (option in section.options) option.nextFocusLeftId = root.id
        }
        tvSections.firstOrNull { it.listed() }?.let(::selectTvSection)
        renderTvSections()
    }

    private fun tvSection(
        row: ViewWgkTvSectionRowBinding?,
        pane: View?,
        @StringRes title: Int,
        vararg options: View?,
    ): TvSection? {
        if (row == null || pane == null) return null
        row.wgkTvSectionTitle.setText(title)
        return TvSection(row, pane, options.filterNotNull())
    }

    /** The option right lands on: the first one that can take focus (the theme's cannot). */
    private fun tvFirstOption(section: TvSection): View? = section.options.firstOrNull {
        it.isFocusable && it.isVisible && (it.parent as? View)?.isVisible != false
    }

    private fun selectTvSection(section: TvSection) {
        tvSelected = section
        for (s in tvSections) {
            s.pane.isVisible = s === section
            // Lit while focus is out in its pane, so the user sees where they are.
            s.row.root.isActivated = s === section
        }
        section.row.root.nextFocusRightId = tvFirstOption(section)?.id ?: section.row.root.id
        binding.wgkSettingsScroll.scrollTo(0, 0)
    }

    /**
     * The value beside each section, read back from storage like everything
     * else here, and the selection kept on a section that is shown: the mode's
     * goes away for a config without a reserve mode, and its pane with it.
     * Called from each render of a setting; a no-op until the panes are bound.
     */
    private fun renderTvSections() {
        if (tvSections.isEmpty()) return
        val b = binding
        b.wgkTvSectionMode?.wgkTvSectionValue?.setText(when (ConnectionMode.inEffect(this)) {
            ConnectionMode.Mode.STANDARD -> R.string.wgk_connection_mode_standard_value
            ConnectionMode.Mode.COMPATIBLE -> R.string.wgk_connection_mode_compatible_value
            ConnectionMode.Mode.DNS -> R.string.wgk_connection_mode_dns_value
        })
        b.wgkTvSectionTransport?.wgkTvSectionValue?.setText(when (RelayTransport.mode(this)) {
            RelayTransport.Mode.AUTO -> R.string.wgk_relay_transport_auto_value
            RelayTransport.Mode.UDP -> R.string.wgk_relay_transport_udp_value
            // Not "TCP (Rostelecom)": the section row has room for a word.
            RelayTransport.Mode.TCP -> R.string.wgk_tv_value_tcp
        })
        b.wgkTvSectionVkAccount?.wgkTvSectionValue?.setText(when {
            CredentialSource.isServer(this) -> R.string.wgk_tv_vk_source_server
            CredentialSource.effective(this) == CredentialSource.Source.TEAMS -> R.string.wgk_tv_vk_source_teams
            VkAccount.getInstance(this).signedIn.value -> R.string.wgk_tv_vk_account_in
            else -> R.string.wgk_tv_vk_account_out
        })
        b.wgkTvSectionConfig?.wgkTvSectionValue?.setText(
            if (AuthStore.getInstance(this).isAutoRefreshEnabled()) R.string.wgk_tv_config_auto
            else R.string.wgk_tv_config_manual
        )
        b.wgkTvSectionTheme?.wgkTvSectionValue?.setText(R.string.wgk_theme_dark_value)
        b.wgkTvSectionUpdate?.wgkTvSectionValue?.text = getString(R.string.wgk_tv_version, BuildConfig.VERSION_NAME)
        b.wgkTvSectionExpert?.wgkTvSectionValue?.setText(
            if (expert.isEnabled()) R.string.wgk_tv_value_on else R.string.wgk_tv_value_off
        )

        val selected = tvSelected ?: return
        if (selected.listed()) return
        val next = tvSections.firstOrNull { it.listed() } ?: return
        val focusWasThere = selected.row.root.hasFocus() || selected.pane.hasFocus()
        selectTvSection(next)
        if (focusWasThere) next.row.root.requestFocus()
    }

    /** Dark, chosen and not choosable: there is nothing else on a TV. */
    private fun bindTvTheme() {
        binding.wgkThemeDark.apply {
            wgkChoiceDesc.setText(R.string.wgk_tv_theme_dark_desc)
            wgkChoiceDesc.isVisible = true
            wgkChoiceRoot.setOnClickListener(null)
            wgkChoiceRoot.isClickable = false
            wgkChoiceRoot.isFocusable = false
        }
    }

    /**
     * "Refresh now" belongs to the main screen: the refresh is its code, with
     * its progress in the configuration row and its snackbar at the end. So the
     * row asks for one there and goes back to watch it, rather than running a
     * second copy here.
     */
    private fun bindTvConfigRefresh() {
        binding.wgkTvConfigRefreshRow?.apply {
            wgkRowLabel.setText(R.string.wgk_tv_config_refresh_now)
            wgkRowValue.setText(R.string.wgk_tv_config_refresh_desc)
            wgkRowChevron.isVisible = false
            wgkRowBtn.setOnClickListener {
                TunnelListFragment.requestConfigRefresh()
                finish()
            }
        }
    }

    /**
     * The installer asks for "install unknown apps" before an update goes in,
     * and on a TV the way to that switch is deep in the system settings (the
     * pane's note spells it out). The row opens it directly. Before Android 8
     * there is no per-app switch to open, so no row.
     */
    private fun bindTvUpdateAllow() {
        val row = binding.wgkTvUpdateAllowRow ?: return
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            row.root.isVisible = false
            return
        }
        row.wgkRowLabel.setText(R.string.wgk_update_allow)
        row.wgkRowBtn.setOnClickListener { openUnknownSourcesSettings() }
        renderTvUpdateAllow()
    }

    private fun renderTvUpdateAllow() {
        val row = binding.wgkTvUpdateAllowRow ?: return
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        row.wgkRowValue.setText(
            if (packageManager.canRequestPackageInstalls()) R.string.wgk_tv_update_allowed
            else R.string.wgk_tv_update_allow_desc
        )
    }

    /** This app's page first; the general list where a TV's settings have no per-app page. */
    @RequiresApi(Build.VERSION_CODES.O)
    private fun openUnknownSourcesSettings() {
        val intents = listOf(
            Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName")),
            Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES),
        )
        for (intent in intents) {
            try {
                startActivity(intent)
                return
            } catch (_: ActivityNotFoundException) {
                // try the next one
            }
        }
        Toast.makeText(this, R.string.wgk_update_settings_unavailable, Toast.LENGTH_LONG).show()
    }

    // ── Internet sharing ───────────────────────────────────────────────────────

    /** Returns whether the section exists at all on this device. */
    private fun bindTether(): Boolean {
        // Sharing needs API 26 for startLocalOnlyHotspot; below that there is no
        // way to raise an access point at all, so the section is simply absent.
        // Absent on a TV too, as the main screen's sharing panel already is: a
        // box has no radio to raise an access point on. Absent with VLESS chosen
        // too, as on the main screen: sharing checks its upstream against the
        // WireGuard addresses, which Xray's TUN does not have. By what the main
        // screen shows (ProtocolChoice.shown): a WireGuard tunnel that is up keeps
        // its sharing here even when the default turned the next connect into VLESS.
        val supported = Application.getTetherManager().isSupported && !isTv() &&
            ProtocolChoice.shown(this, ProtocolChoice.vlessAvailable(this)) != VlessRules.Protocol.VLESS
        binding.wgkTetherSection.isVisible = supported
        if (!supported) return false

        binding.wgkTetherSwitchRow.apply {
            wgkSwitchIcon.setImageResource(R.drawable.ic_wifi_tethering)
            wgkSwitchLabel.setText(R.string.wgk_tether_switch_label)
            wgkSwitchValue.setTextAppearance(R.style.TextAppearance_WGKeyBot_InstrumentValue)
            wgkSwitchRoot.setOnClickListener {
                val enable = !wgkSwitch.isChecked
                openSheetWhenActive = enable
                tether.setEnabled(enable)
            }
        }
        bindTetherAutoOff()
        bindTetherRouting()
        binding.wgkTetherRoutingSettingsRow.apply {
            wgkRowIcon.setImageResource(R.drawable.ic_cloud)
            wgkRowLabel.setText(R.string.wgk_routing_settings_title)
            wgkRowBtn.setOnClickListener {
                startActivity(Intent(this@AppSettingsActivity, RoutingSettingsActivity::class.java))
            }
        }
        binding.wgkTetherDetailsRow.apply {
            wgkRowIcon.setImageResource(R.drawable.ic_action_scan_qr_code)
            wgkRowLabel.setText(R.string.wgk_tether_details_title)
            wgkRowBtn.setOnClickListener { openTetherSheet() }
        }
        renderTether(Application.getTetherManager().state.value)
        return true
    }

    /**
     * The idle auto-off switch.
     *
     * Bound once and never touched by renderTether: it is a stored preference, not
     * a property of whatever session happens to be running, so it stays readable
     * and switchable with sharing off — which is the only time most people will
     * be on this screen at all.
     */
    private fun bindTetherAutoOff() {
        binding.wgkTetherAutoOffRow.apply {
            wgkSwitchIcon.setImageResource(R.drawable.ic_timer)
            wgkSwitchLabel.setText(R.string.wgk_tether_auto_off_label)
            wgkSwitchValue.setText(R.string.wgk_tether_auto_off_desc)
            wgkSwitch.isChecked = TetherSettings.isAutoOffEnabled(this@AppSettingsActivity)
            wgkSwitchRoot.setOnClickListener {
                val enable = !wgkSwitch.isChecked
                TetherSettings.setAutoOffEnabled(this@AppSettingsActivity, enable)
                wgkSwitch.isChecked = enable
            }
        }
    }

    /**
     * The split-routing switch. A stored preference like auto-off, bound once.
     *
     * Switching it on is also the moment the rules are fetched: waiting for the
     * next sharing start meant the first start after the switch sat in
     * "Starting…" for the download's whole timeout and, past it, came up
     * without rules and said so — which read as broken. Fetched here, in the
     * background, the files are on disk long before anyone taps the sharing
     * switch. A live session picks the change up either way, through
     * [TetherManager.reloadRouting].
     */
    private fun bindTetherRouting() {
        binding.wgkTetherRoutingRow.apply {
            wgkSwitchIcon.setImageResource(R.drawable.ic_call_split)
            wgkSwitchLabel.setText(R.string.wgk_tether_routing_label)
            wgkSwitchValue.setText(R.string.wgk_tether_routing_desc)
            // The row's two-line cap is sized for a status word; this one carries
            // a sentence, which at a large font scale needs the third line.
            wgkSwitchValue.maxLines = 3
            wgkSwitch.isChecked = TetherSettings.isRoutingEnabled(this@AppSettingsActivity)
            wgkSwitchRoot.setOnClickListener {
                val enable = !wgkSwitch.isChecked
                TetherSettings.setRoutingEnabled(this@AppSettingsActivity, enable)
                wgkSwitch.isChecked = enable
                applyRoutingSwitch(enable)
            }
        }
    }

    /**
     * Fetches the rules (on) and applies the switch to a running session. The
     * work runs on the application scope so leaving the screen does not abandon
     * a half-finished download; this screen only waits on it to refresh the
     * summary row.
     */
    private fun applyRoutingSwitch(enable: Boolean) {
        val appContext = applicationContext
        if (enable) {
            binding.wgkTetherRoutingSettingsRow.wgkRowValue.setText(R.string.wgk_routing_fetching)
        }
        val work = applicationScope.launch {
            try {
                if (enable) TetherRouting.prepare(appContext)
                Application.getTetherManager().reloadRouting()
            } catch (e: Exception) {
                Log.w(TAG, "applying the routing switch failed", e)
            }
        }
        lifecycleScope.launch {
            work.join()
            renderRoutingSummary()
        }
    }

    override fun onResume() {
        super.onResume()
        renderSubscriptionReminder()
        // The routing screen may have fetched or discarded rules while this one
        // was behind it, so the summary is re-read on every return, not bound once.
        if (Application.getTetherManager().isSupported) renderRoutingSummary()
        // Likewise the links screen and the expert rows.
        renderExpert()
        // And the install permission, which the TV row sends the user off to grant.
        renderTvUpdateAllow()
    }

    override fun onDestroy() {
        expertDialog?.dismiss()
        expertDialog = null
        super.onDestroy()
    }

    private fun renderRoutingSummary() {
        lifecycleScope.launch {
            val info = TetherRouting.info(this@AppSettingsActivity)
            binding.wgkTetherRoutingSettingsRow.wgkRowValue.text = if (info == null) {
                getString(R.string.wgk_routing_none)
            } else {
                getString(R.string.wgk_routing_profile_value, info.name, formatRoutingDate(info.rulesUpdatedAt * 1000))
            }
        }
    }

    private fun observeTether() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                Application.getTetherManager().state.collect {
                    renderTether(it)
                    // Only from here, and not from renderTether(): the sheet is a
                    // fragment transaction, and this is the one caller the
                    // lifecycle guarantees is STARTED — renderTether also runs off
                    // the permission callback, which can land after onStop.
                    if (openSheetWhenActive && it is TetherState.Active) {
                        openSheetWhenActive = false
                        openTetherSheet()
                    }
                }
            }
        }
        // Sharing can only be raised over a live tunnel, and the tunnel can come
        // up or fall over while this screen sits open. Only the up/down edge
        // matters here — the tracker also emits on every traffic counter tick.
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                Application.getTunnelStateTracker().uiState
                    .map { it.state == TunnelState.Connected }
                    .distinctUntilChanged()
                    .collect { renderTether(Application.getTetherManager().state.value) }
            }
        }
    }

    /** No-ops when the sheet is already up: the row and the switch can race. */
    private fun openTetherSheet() {
        if (supportFragmentManager.findFragmentByTag(TAG_TETHER) != null) return
        TetherSheet().show(supportFragmentManager, TAG_TETHER)
    }

    private fun renderTether(state: TetherState) {
        if (!Application.getTetherManager().isSupported) return
        val tunnelUp = Application.getTunnelStateTracker().uiState.value.state == TunnelState.Connected
        val active = state is TetherState.Active

        val row = binding.wgkTetherSwitchRow
        row.wgkSwitch.isChecked = active || state is TetherState.Starting
        // An access point that is already up stays switchable whatever the tunnel
        // is doing — otherwise there would be no way to turn it off.
        val switchable = tunnelUp || active || state is TetherState.Starting
        row.wgkSwitchRoot.isEnabled = switchable
        row.wgkSwitch.isEnabled = switchable
        row.wgkSwitchRoot.alpha = if (switchable) 1f else DISABLED_ALPHA
        row.wgkSwitchValue.text = when (state) {
            is TetherState.Active -> getString(R.string.wgk_sharing_connections, state.connections)
            TetherState.Starting -> getString(R.string.wgk_sharing_starting)
            else -> getString(R.string.wgk_sharing_off)
        }

        // The credentials only exist while an access point is up.
        binding.wgkTetherDetailsDivider.isVisible = active
        binding.wgkTetherDetailsRow.root.isVisible = active
        binding.wgkTetherDetailsRow.wgkRowValue.text = (state as? TetherState.Active)?.ssid.orEmpty()

        val status = when {
            state is TetherState.Failed -> getString(state.reason.messageRes())
            !tunnelUp && !active -> getString(R.string.wgk_tether_needs_tunnel)
            else -> ""
        }
        binding.wgkTetherStatus.text = status
        binding.wgkTetherStatus.isVisible = status.isNotEmpty()
        binding.wgkTetherStatus.setTextColor(
            ContextCompat.getColor(
                this,
                if (state is TetherState.Failed && state.reason.isFailure) R.color.wgk_warning
                else R.color.wgk_on_surface_variant
            )
        )
    }

    companion object {
        /** Boolean extra: open the sharing sheet as soon as the screen is up. */
        const val EXTRA_OPEN_TETHER = "open_tether"

        private const val TAG = "WireGuard/AppSettings"

        /**
         * Public resolvers offered for the tunnel, name and addresses. Yandex is
         * there for the network behind a whitelist, where the foreign ones may
         * not answer; the rest are the usual suspects. All reached through the
         * tunnel, so none of them is a leak.
         */
        private val DNS_PRESETS = listOf(
            "Cloudflare" to "1.1.1.1, 1.0.0.1",
            "Google" to "8.8.8.8, 8.8.4.4",
            "Quad9" to "9.9.9.9, 149.112.112.112",
            "AdGuard" to "94.140.14.14, 94.140.15.15",
            "Yandex" to "77.88.8.8, 77.88.8.1",
        )
        private const val STATE_OPEN_WHEN_ACTIVE = "open_tether_when_active"
        private const val TAG_TETHER = "tether_sheet"
        private const val DISABLED_ALPHA = 0.6f
    }
}
