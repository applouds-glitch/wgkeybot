/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.fragment

import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.res.ColorStateList
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.animation.AccelerateDecelerateInterpolator
import android.view.animation.LinearInterpolator
import android.widget.Toast
import androidx.appcompat.widget.TooltipCompat
import androidx.core.content.ContextCompat
import androidx.core.graphics.ColorUtils
import androidx.core.view.isVisible
import androidx.dynamicanimation.animation.DynamicAnimation
import androidx.fragment.app.viewModels
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.snackbar.Snackbar
import com.wireguard.android.Application
import com.wireguard.android.BuildConfig
import com.wireguard.android.R
import com.wireguard.android.backend.Tunnel
import com.wireguard.android.databinding.TunnelListFragmentBinding
import com.wireguard.android.databinding.ViewWgkConnectButtonBinding
import com.wireguard.android.model.ObservableTunnel
import com.wireguard.android.model.TunnelManager
import com.wireguard.android.util.ApiClient
import com.wireguard.android.util.AuthStore
import com.wireguard.android.util.AutoRefreshPolicy
import com.wireguard.android.util.SilentServerRefresh
import com.wireguard.android.util.ErrorMessages
import com.wireguard.android.util.SplitTunnelPreset
import com.wireguard.android.util.QuantityFormatter
import com.wireguard.android.util.ScreenStateMonitor
import com.wireguard.android.viewmodel.ConfigProxy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.roundToInt
import androidx.activity.result.contract.ActivityResultContracts
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.turn.ConnectionMode
import com.wireguard.android.turn.CredentialSource
import com.wireguard.android.turn.DnsOffer
import com.wireguard.android.turn.RelaysUnanswered
import com.wireguard.android.turn.TurnConfigProcessor
import com.wireguard.android.turn.TurnProxyManager
import com.wireguard.android.turn.TurnStartFatal
import com.wireguard.android.turn.TurnVkUnreachable
import com.wireguard.android.turn.VkAccount
import com.wireguard.android.util.ConnectionImport
import com.wireguard.android.util.ConnectionImportErrors
import com.wireguard.android.util.ConnectionLink
import com.wireguard.android.updater.UpdateActivity
import com.wireguard.android.updater.UpdatePolicy
import com.wireguard.android.activity.AppSettingsActivity
import com.wireguard.android.activity.VkLoginActivity
import com.wireguard.android.util.SubscriptionStatus
import com.wireguard.android.util.formatConfigLoadedAt
import com.wireguard.android.util.formatSubscriptionDay
import com.wireguard.android.util.isTv
import com.wireguard.android.widget.TvTokenKeyboard
import java.time.Instant
import java.util.Locale

private const val PREFS_CONFIG_LOAD = "config_load_prefs"          // legacy (migration only)
private const val PREFS_CONFIG_LOAD_SECURE = "config_load_secure"  // encrypted
private const val KEY_CONFIG_LOADED_AT = "config_loaded_at"

class TunnelListFragment : BaseFragment() {

    private var binding: TunnelListFragmentBinding? = null
    private val vm: TunnelListViewModel by viewModels()
    private var pendingTunnel: ObservableTunnel? = null
    private var tvKeyboard: TvTokenKeyboard? = null
    /** «Уже есть токен?» was tapped: keep the field open across re-renders. */
    private var tokenSectionOpen = false
    private var refreshAnim: ObjectAnimator? = null
    private var buttonAnim: ValueAnimator? = null
    private var clearStageCompletionListener: (() -> Unit)? = null
    private var _prefs: SharedPreferences? = null

    private var currentSplitProxy: ConfigProxy? = null
    private var updateShownThisSession = false
    private var wizardLaunchedThisSession = false

    /**
     * The last state rendered into the current view tree, for the render diff.
     * [render] runs on every poll tick — every two seconds while the screen is on
     * — and all but the traffic figures change only when the state does, so the
     * chrome (icons, colours, stage bars) is rendered
     * off this comparison rather than unconditionally. Null whenever the views
     * have just been created and nothing is on them yet.
     */
    private var rendered: TunnelUiState? = null

    private var tetherPanel: MainTetherPanel? = null

    /** What the action slot is currently showing, same idea as [rendered]. */
    private var renderedSlotKey: TunnelState? = null

    private var logTapCount = 0
    private var logTapLastMs = 0L
    private val LOG_TAPS_REQUIRED = 8
    private val LOG_TAP_RESET_MS = 3_000L

    // ── VPN permission launcher ────────────────────────────────────────────────

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val tunnel = pendingTunnel ?: return@registerForActivityResult
            pendingTunnel = null
            if (result.resultCode == android.app.Activity.RESULT_OK) {
                // Before onResume runs its stale-state reset, which leaves a
                // connecting tunnel alone only while isConnecting is set.
                vm.notifyConnecting()
                lifecycleScope.launch {
                    try {
                        // Use the real resulting state: an atomic connect may end DOWN
                        // (handshake failed and was torn down, or cancelled concurrently).
                        val resultState = tunnel.setStateAsync(Tunnel.State.UP)
                        if (resultState == Tunnel.State.UP) vm.notifyTunnelUp() else vm.notifyTunnelDown()
                    } catch (e: Exception) {
                        if (e is CancellationException) {
                            settleCancelledConnect(tunnel)
                            throw e
                        }
                        vm.notifyTunnelDown()
                        onConnectFailed(e)
                    }
                }
            } else {
                vm.notifyTunnelDown()
            }
        }

    // ── Lifecycle ──────────────────────────────────────────────────────────────

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Application.getTetherManager().isSupported && !isTv()) {
            tetherPanel = MainTetherPanel(this)
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        super.onCreateView(inflater, container, savedInstanceState)

        binding = TunnelListFragmentBinding.inflate(inflater, container, false)
        binding?.apply {
            wgkConnectButtonView.wgkConnectBtn.setOnClickListener { toggleWgKeybot() }
            wgkFooterRow.wgkSplitBtn.setOnClickListener { openSplitTunnelDialog() }
            // TV only, so on a phone these views are absent and the fields null.
            // The configuration row takes the place of the profile card's two
            // round buttons; the settings row is the way into the settings, a TV
            // having no action bar and so no gear.
            wgkFooterRow.wgkConfigBtn?.setOnClickListener { showTvConfigDialog() }
            wgkFooterRow.wgkSettingsBtn?.setOnClickListener {
                startActivity(Intent(requireContext(), AppSettingsActivity::class.java))
            }
            wgkTvVersion?.text = getString(R.string.wgk_tv_version, BuildConfig.VERSION_NAME)
            wgkProfileCard.wgkRefreshBtn.setOnClickListener { refreshConfig() }
            // TV keeps its on-screen control; phones use AppSettingsActivity.
            wgkProfileCard.wgkAutoRefreshBtn?.setOnClickListener { toggleAutoRefresh() }
            wgkProfileCard.wgkProfileIcon.setOnClickListener { onLogIconTap() }
        }

        // Register once so stale pending results from previous dialogs don't re-fire.
        childFragmentManager.setFragmentResultListener(
            AppListDialogFragment.REQUEST_SELECTION, viewLifecycleOwner
        ) { _, bundle ->
            val proxy = currentSplitProxy ?: return@setFragmentResultListener
            currentSplitProxy = null
            val newSelections = bundle.getStringArray(AppListDialogFragment.KEY_SELECTED_APPS)
                ?: return@setFragmentResultListener
            val excluded = bundle.getBoolean(AppListDialogFragment.KEY_IS_EXCLUDED)
            saveSplitTunnelApps(proxy, newSelections.toList(), excluded)
        }

        // First-launch split-tunneling wizard result.
        childFragmentManager.setFragmentResultListener(
            SplitTunnelWizardFragment.REQUEST_WIZARD, viewLifecycleOwner
        ) { _, bundle ->
            when (bundle.getString(SplitTunnelWizardFragment.KEY_MODE)) {
                SplitTunnelWizardFragment.MODE_INCLUDE -> openSplitTunnelDialog(forceExcluded = false)
                SplitTunnelWizardFragment.MODE_EXCLUDE -> openSplitTunnelDialog(forceExcluded = true)
                SplitTunnelWizardFragment.MODE_LATER ->
                    showSnackbar(getString(R.string.wgk_split_wizard_later_hint))
            }
        }

        syncConfigLoadedAt()

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                vm.uiState.collect {
                    render(it)
                    // Deferred auto-refresh: the tunnel is now up, so the config
                    // server is reachable even if it's DPI-blocked off-VPN.
                    if (vm.pendingAutoRefresh && it.state == TunnelState.Connected) {
                        vm.pendingAutoRefresh = false
                        refreshConfig(manual = false)
                    }
                }
            }
        }

        return binding?.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        observeSessionClock()
        binding?.wgkTetherPanel?.let { tetherPanel?.bind(it, viewLifecycleOwner) }
    }

    override fun onResume() {
        super.onResume()
        refreshButtonState()
        // Asked for by the TV settings' "Refresh now", which closes itself to
        // let the refresh run here, where its progress and outcome are shown.
        if (refreshOnResume) {
            refreshOnResume = false
            refreshConfig()
        }
    }

    override fun onDestroyView() {
        clearStageCompletionListener?.invoke()
        clearStageCompletionListener = null
        refreshAnim?.cancel()
        refreshAnim = null
        // Cleared first, same as in renderConnectButton: the cancel runs the end
        // callback, which must see that it no longer owns the control.
        buttonAnim.also { buttonAnim = null }?.cancel()
        // The diff describes views that are about to go away; a stale entry would
        // leave the next view tree unrendered until the state happened to change.
        rendered = null
        renderedSlotKey = null
        tetherPanel?.unbind()
        binding = null
        _prefs = null
        super.onDestroyView()
    }

    override fun onSelectedTunnelChanged(oldTunnel: ObservableTunnel?, newTunnel: ObservableTunnel?) = Unit

    // ── VK sign-in ─────────────────────────────────────────────────────────────

    /** Back from VK's sign-in page: signed in, so the connect the user wanted goes ahead. */
    private val vkLoginLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == android.app.Activity.RESULT_OK && isAdded) toggleWgKeybot()
        }

    /**
     * A connect that failed. One whose server did not answer behind relays that
     * did first fetches the config ahead of its schedule ([SilentServerRefresh]):
     * the bot may have moved the user to another server. A new config is
     * connected with at once; the old one, or no answer, shows the failure then.
     */
    private fun onConnectFailed(e: Throwable) {
        if (SilentServerRefresh.isServerSilent(e) && refreshAfterSilentServer(e)) return
        showConnectError(e)
    }

    /** Starts that fetch, if it is due; false if it is not, and the failure is shown as it is. */
    private fun refreshAfterSilentServer(e: Throwable): Boolean {
        if (vm.refreshInProgress) return false
        val auth = AuthStore.getInstance(requireContext())
        val now = System.currentTimeMillis()
        val tried = vm.silentServerRefreshAt
        val due = SilentServerRefresh.due(
            enabled = auth.isAutoRefreshEnabled(),
            hasSession = auth.getAccessToken() != null,
            sinceLastFetchMs = now - auth.getLastRefreshTime(),
            sinceLastTryMs = if (tried == 0L) Long.MAX_VALUE else now - tried,
        )
        if (!due) return false
        vm.silentServerRefreshAt = now
        Log.i(TAG, "the server did not answer through the relays: fetching the config ahead of its schedule")
        showSnackbar(getString(R.string.wgk_server_silent_checking))
        refreshConfig(manual = false, afterSilentServer = e)
        return true
    }

    /**
     * The new config the bot gave after a connect its old server did not answer:
     * that connect again, on it — unless the user has started or stopped one
     * since, and the new config is the next connect's.
     */
    private suspend fun connectOnNewConfig() {
        val tunnel = Application.getTunnelManager().getTunnels()
            .firstOrNull { it.name == TunnelManager.PRIMARY_TUNNEL_NAME }
        val state = vm.uiState.value.state
        val idle = tunnel != null && tunnel.state == Tunnel.State.DOWN && !vm.isConnecting &&
            pendingTunnel == null && (state == TunnelState.Disconnected || state == TunnelState.Failed)
        if (!idle) {
            showConfigUpdatedSnackbar()
            return
        }
        Log.i(TAG, "a new config after a server that did not answer: connecting with it")
        showConfigUpdatedSnackbar(R.string.wgk_server_silent_new_config)
        toggleWgKeybot()
    }

    /**
     * A connect that failed: VK refusing the call without an account (anonymous
     * joins closed since 2026-12-02, or the saved sign-in no longer taken) is a
     * question to the user — sign in now? — and everything else a snackbar.
     */
    private fun showConnectError(e: Throwable) {
        // The relays answered neither over UDP nor over TCP on this network, or VK
        // does not answer on it at all: the DNS mode is the way left (DnsOffer).
        dnsOfferReason(e)?.let {
            showDnsOffer(it)
            return
        }
        // Our server gave no access (CredentialSource = server, or VK Teams with
        // the server behind it): the way out is the user's own VK account,
        // offered here as the server is offered below.
        val serverFailure = generateSequence(e) { it.cause }.filterIsInstance<TurnStartFatal>().firstOrNull {
            it.code == TurnProxyManager.START_SERVER_CREDS_UNAUTHORIZED ||
                it.code == TurnProxyManager.START_SERVER_CREDS_UNAVAILABLE ||
                it.code == TurnProxyManager.START_SERVER_UNREACHABLE
        }
        if (serverFailure != null) {
            MaterialAlertDialogBuilder(requireContext())
                .setTitle(R.string.wgk_vk_access_title)
                .setMessage(serverFailure.message)
                .setPositiveButton(R.string.wgk_vk_access_use_account) { _, _ ->
                    CredentialSource.choose(requireContext(), CredentialSource.Source.ACCOUNT)
                    if (VkAccount.getInstance(requireContext()).signedIn.value) toggleWgKeybot()
                    else vkLoginLauncher.launch(Intent(requireContext(), VkLoginActivity::class.java))
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
            return
        }
        val authNeeded = VkLoginActivity.authFailure(e)
        if (authNeeded == null) {
            showSnackbar(ErrorMessages[e])
            return
        }
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.wgk_vk_auth_needed_title)
            .setMessage(
                when {
                    authNeeded.accountBanned -> R.string.wgk_vk_auth_banned_message
                    authNeeded.accountRejected -> R.string.wgk_vk_auth_rejected_message
                    else -> R.string.wgk_vk_auth_needed_message
                }
            )
            .setPositiveButton(R.string.wgk_vk_auth_needed_signin) { _, _ ->
                vkLoginLauncher.launch(Intent(requireContext(), VkLoginActivity::class.java))
            }
            // The other way in (CredentialSource): no VK account, our server's
            // access; the connect is tried again on it.
            .setNeutralButton(R.string.wgk_vk_auth_use_server) { _, _ ->
                CredentialSource.choose(requireContext(), CredentialSource.Source.SERVER)
                toggleWgKeybot()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun dnsOfferReason(e: Throwable): DnsOffer.Reason? {
        val chain = generateSequence(e) { it.cause }.toList()
        val reason = when {
            chain.any { it is TurnVkUnreachable } -> DnsOffer.Reason.VK_UNREACHABLE
            chain.any { it is RelaysUnanswered } -> DnsOffer.Reason.RELAYS_UNANSWERED
            else -> return null
        }
        val context = requireContext()
        val offer = DnsOffer.shouldOffer(
            reason,
            DnsOffer.failures(context),
            Application.getTurnProxyManager().physicalNetworkHandle,
            System.currentTimeMillis(),
            dnsOffered = ConnectionMode.isOffered(ConnectionMode.Mode.DNS),
            modeInEffect = ConnectionMode.inEffect(context),
        )
        return reason.takeIf { offer }
    }

    /** The DNS mode, offered with what it costs; taken, it connects at once. */
    private fun showDnsOffer(reason: DnsOffer.Reason) {
        val why = getString(
            if (reason == DnsOffer.Reason.VK_UNREACHABLE) R.string.wgk_dns_offer_vk else R.string.wgk_dns_offer_relays
        )
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.wgk_dns_offer_title)
            .setMessage(why + "\n\n" + getString(R.string.wgk_dns_offer_body))
            .setPositiveButton(R.string.wgk_dns_offer_switch) { _, _ ->
                ConnectionMode.setMode(requireContext(), ConnectionMode.Mode.DNS)
                // The gear shows a mode other than the standard one in its colour.
                activity?.invalidateOptionsMenu()
                toggleWgKeybot()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    // ── Toggle tunnel ──────────────────────────────────────────────────────────

    private fun toggleWgKeybot() {
        lifecycleScope.launch {
            // Set only for a connect: a disconnect has shown Disconnected before it
            // asked for anything, and a cancellation leaves that as it is.
            var connecting: ObservableTunnel? = null
            try {
                val tunnel = Application.getTunnelManager().getTunnels()
                    .firstOrNull { it.name == TunnelManager.PRIMARY_TUNNEL_NAME }
                if (tunnel == null) {
                    showSnackbar(getString(R.string.wgk_config_not_found))
                    return@launch
                }

                // A single tap should reliably disconnect when the UI shows any non-idle
                // state — Connecting/Handshake/Reconnecting all mean "user wants to
                // stop", even if isConnecting was already cleared by notifyTunnelUp.
                //
                // Failed is deliberately not in that set. It covers two situations: the
                // handshake watchdog gave up on a tunnel that is still UP — caught by
                // the tunnel.state check below — and a terminal TURN failure that
                // already took the tunnel down and left its reason on screen. In the
                // second one the button says "tap to retry", and treating the tap as a
                // stop would spend it on a tunnel that is already down.
                val uiBusy = vm.uiState.value.state != TunnelState.Disconnected &&
                        vm.uiState.value.state != TunnelState.Failed
                val newState = if (tunnel.state == Tunnel.State.UP || vm.isConnecting || uiBusy)
                    Tunnel.State.DOWN else Tunnel.State.UP

                if (newState == Tunnel.State.UP && Application.getBackend() is GoBackend) {
                    // A consent dialog is already on its way: a second tap that lands
                    // before it covers the screen must not launch another one.
                    if (pendingTunnel != null) return@launch
                    val intent = GoBackend.VpnService.prepare(requireContext())
                    if (intent != null) {
                        // Connecting is signalled only once the user agrees (see
                        // vpnPermissionLauncher). Signalling it here lit "Bringing up
                        // wg interface" and the tunnel stage behind the system dialog,
                        // before anything had been allowed, let alone started.
                        pendingTunnel = tunnel
                        vm.cancelledByUser = false
                        try {
                            vpnPermissionLauncher.launch(intent)
                        } catch (e: Exception) {
                            pendingTunnel = null
                            throw e
                        }
                        return@launch
                    }
                }

                if (newState == Tunnel.State.UP) {
                    vm.cancelledByUser = false
                    vm.notifyConnecting()
                    connecting = tunnel
                } else {
                    // Reset UI to Disconnected before the (possibly slow) backend teardown
                    // so the user sees the tap landed immediately and doesn't tap again.
                    vm.cancelledByUser = true
                    vm.notifyTunnelDown()
                    // Stop TURN through the manager, not just the native proxy. When
                    // cancelling a still-connecting tunnel, setStateAsync(DOWN) below
                    // early-returns (tunnel.state is already DOWN) and never reaches
                    // stopForTunnel — so userInitiatedStop would stay false and a
                    // start still in flight would bring the proxy up after the stop.
                    withContext(Dispatchers.IO) {
                        Application.getTurnProxyManager().stopForTunnel(TunnelManager.PRIMARY_TUNNEL_NAME)
                    }
                }

                // Judge by the real resulting state, not the requested one: an atomic
                // connect can end DOWN if the WireGuard handshake never completes.
                val resultState = tunnel.setStateAsync(newState)
                if (resultState == Tunnel.State.UP) vm.notifyTunnelUp() else vm.notifyTunnelDown()
            } catch (e: Exception) {
                if (e is CancellationException) {
                    settleCancelledConnect(connecting)
                    throw e
                }
                vm.notifyTunnelDown()
                if (!vm.cancelledByUser) onConnectFailed(e)
            } finally {
                if (pendingTunnel == null) {
                    vm.cancelledByUser = false
                }
            }
        }
    }

    /**
     * A connect cut short because the screen went away (a theme switch recreates
     * the activity, Back destroys it on Android 11 and older) is not a failed
     * connect, and there is nobody to show an error to. TunnelManager settles the
     * tunnel before the cancellation gets here: down if TURN was still starting,
     * up and under the watchdog if only the wait for the first handshake was cut.
     * So the tunnel's own state decides. Reporting a failure instead stopped the
     * tracker's polling and showed Disconnected for a tunnel that was up.
     */
    private fun settleCancelledConnect(tunnel: ObservableTunnel?) {
        if (tunnel?.state == Tunnel.State.UP) vm.notifyTunnelUp() else vm.notifyTunnelDown()
    }

    // ── refreshButtonState ─────────────────────────────────────────────────────

    fun refreshState() = refreshButtonState()

    private fun refreshButtonState() {
        lifecycleScope.launch {
            val b = binding ?: return@launch
            val auth = AuthStore.getInstance(requireContext())

            // Auth gate — must check before tunnel lookup
            when {
                !auth.hasAuth() -> {
                    showNoAuthContainer(b, expired = false)
                    return@launch
                }
                auth.isSubscriptionExpired() -> {
                    showNoAuthContainer(b, expired = true)
                    return@launch
                }
            }

            val tunnel = Application.getTunnelManager().getTunnels()
                .firstOrNull { it.name == TunnelManager.PRIMARY_TUNNEL_NAME }

            if (tunnel == null) {
                // Has valid auth but config missing locally — auto-fetch
                refreshConfig()
                return@launch
            }

            tvKeyboard?.detach()
            b.wgkNoConfigContainer.isVisible = false
            b.wgkProfileCard.root.isVisible = true
            b.wgkConnectButtonView.root.isVisible = true
            // On a phone the hint lives inside the action slot and its visibility is
            // the slot's business; on TV there is no slot and the hint is the band.
            (b.wgkActionSlot ?: b.wgkHeadline).isVisible = true
            renderedSlotKey = null
            renderActionSlot(b, vm.uiState.value)
            b.wgkStatusZone.root.isVisible = true
            b.wgkQuickControls?.isVisible = true
            b.wgkTetherPanel?.root?.isVisible = tetherPanel != null
            b.wgkSharingDivider?.isVisible = tetherPanel != null
            b.wgkFooterRow.root.isVisible = true
            b.wgkTvControl?.isVisible = true
            renderTvHeader(b, authed = true)

            if (isTv()) {
                // Give the D-pad an explicit landing spot when the control UI
                // first appears; don't steal focus if the user already moved it.
                val connectBtn = b.wgkConnectButtonView.wgkConnectBtn
                connectBtn.post {
                    val bb = binding ?: return@post
                    if (bb.mainContainer.findFocus() == null) connectBtn.requestFocus()
                }
            }

            renderAutoRefreshControl(b)
            checkAutoRefresh(auth)

            if (tunnel.state == Tunnel.State.UP && !vm.isConnecting) {
                vm.ensurePollingActive()
            } else if (tunnel.state != Tunnel.State.UP && !vm.isConnecting &&
                vm.uiState.value.state != TunnelState.Disconnected &&
                vm.uiState.value.failure == null) {
                // Tunnel was stopped externally (widget, QS tile) while we were
                // not visible — reset the UI so we don't show a stale Failed /
                // Connecting state.
                //
                // A reported failure is exempt: it is a down tunnel by design, and
                // this runs on every onResume — the reason would be wiped before
                // the user who came to find out what happened could read it.
                vm.notifyTunnelDown()
            }

            // Split tunneling row value. The label is fixed; only the value moves,
            // so the row keeps a stable left edge whatever the app count is.
            val config = tunnel.getConfigAsync()
            val appsActive = config.`interface`.includedApplications.isNotEmpty() ||
                    config.`interface`.excludedApplications.isNotEmpty()
            b.wgkFooterRow.wgkSplitValue.text = when {
                config.`interface`.includedApplications.isNotEmpty() ->
                    getString(R.string.wgk_split_only_count, config.`interface`.includedApplications.size)
                config.`interface`.excludedApplications.isNotEmpty() ->
                    getString(R.string.wgk_split_excluded_count, config.`interface`.excludedApplications.size)
                else -> getString(R.string.wgk_split_off_value)
            }
            val splitColor = ContextCompat.getColor(
                requireContext(),
                if (appsActive) R.color.wgk_on_surface else R.color.wgk_on_surface_variant
            )
            b.wgkFooterRow.wgkSplitValue.setTextColor(splitColor)
            b.wgkFooterRow.wgkSplitIcon.imageTintList = ColorStateList.valueOf(splitColor)

            maybeShowSplitWizard(auth, appsActive)
        }
    }

    /**
     * Show the one-time split-tunneling wizard on first launch with an active subscription and a
     * loaded config. Marks itself shown the moment it appears so it survives a process restart and
     * never nags users who already have split tunneling configured.
     */
    private fun maybeShowSplitWizard(auth: AuthStore, appsActive: Boolean) {
        if (wizardLaunchedThisSession || auth.isSplitWizardShown()) return
        // Can't commit a fragment transaction once state is saved — retry on the next refresh.
        if (childFragmentManager.isStateSaved) return
        if (appsActive) { auth.setSplitWizardShown(); return }
        if (childFragmentManager.findFragmentByTag(TAG_SPLIT_WIZARD) != null) return
        wizardLaunchedThisSession = true
        auth.setSplitWizardShown()
        SplitTunnelWizardFragment().show(childFragmentManager, TAG_SPLIT_WIZARD)
    }

    private fun isTv(): Boolean = requireContext().isTv()

    private fun showNoAuthContainer(b: TunnelListFragmentBinding, expired: Boolean) {
        vm.notifyTunnelDown()
        b.wgkNoConfigContainer.isVisible = true
        b.wgkProfileCard.root.isVisible = false
        b.wgkConnectButtonView.root.isVisible = false
        (b.wgkActionSlot ?: b.wgkHeadline).isVisible = false
        b.wgkStatusZone.root.isVisible = false
        b.wgkQuickControls?.isVisible = false
        b.wgkTetherPanel?.root?.isVisible = false
        b.wgkFooterRow.root.isVisible = false
        b.wgkTvControl?.isVisible = false
        renderTvHeader(b, authed = false)

        // The TV asks for the key in its own words: it is typed, never pasted or
        // opened from a link, and the card under them says where it comes from.
        // An expired subscription reads the same on both.
        val tvKeyCard = b.wgkTvKeyCard
        b.wgkNoKeyTitle.text = getString(when {
            expired -> R.string.wgk_expired_title
            tvKeyCard != null -> R.string.wgk_tv_no_key_title
            else -> R.string.wgk_no_key_title
        })
        b.wgkNoKeySubtitle.text = getString(when {
            expired -> R.string.wgk_expired_subtitle
            tvKeyCard != null -> R.string.wgk_tv_no_key_subtitle
            else -> R.string.wgk_no_key_subtitle
        })
        tvKeyCard?.isVisible = !expired
        b.wgkTvKeyFootnote?.isVisible = !expired
        b.wgkBotLinkBtn.setOnClickListener {
            // `start=android`: the bot opens the Android screen of the only device
            // (or the device list) instead of the home screen.
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://t.me/wg_key_bot?start=android")))
        }

        if (isTv()) {
            // TV: hide mobile input, show D-pad keyboard
            b.wgkHaveTokenToggle?.isVisible = false
            b.wgkTokenSection?.isVisible = false
            b.wgkTokenInputWrapper.isVisible = false
            b.wgkConnectWithTokenBtn.isVisible = false
            if (tvKeyboard == null) {
                tvKeyboard = TvTokenKeyboard(requireContext()) { token ->
                    initConnection(token)
                }
            }
            tvKeyboard?.setVisible(true)
            // Mount into the dedicated TV keyboard column; fall back to the
            // container itself on layouts without it (defensive — TV layout has it).
            val keyboardHost = (b.wgkTvKeyboardHost ?: b.wgkNoConfigContainer) as? ViewGroup
            if (keyboardHost != null) tvKeyboard?.attachTo(keyboardHost)
        } else {
            // The bot is the route; the token field is folded until asked for, so
            // a fresh install is not invited to paste the download link into it.
            b.wgkTokenInputWrapper.isVisible = true
            b.wgkConnectWithTokenBtn.isVisible = true
            b.wgkTokenSection?.isVisible = tokenSectionOpen
            b.wgkHaveTokenToggle?.isVisible = !tokenSectionOpen
            if (tokenSectionOpen) quietBotLinkButton(b)
            b.wgkHaveTokenToggle?.setOnClickListener {
                tokenSectionOpen = true
                b.wgkHaveTokenToggle?.isVisible = false
                b.wgkTokenSection?.isVisible = true
                quietBotLinkButton(b)
                b.wgkTokenInput.requestFocus()
            }
            tvKeyboard?.detach()
            b.wgkPasteBtn.setOnClickListener {
                pasteConnectionFromClipboard(b)
            }
            b.wgkConnectWithTokenBtn.setOnClickListener {
                val raw = b.wgkTokenInput.text?.toString().orEmpty()
                if (raw.isBlank()) {
                    showSnackbar(getString(R.string.wgk_token_error_empty))
                    return@setOnClickListener
                }
                initConnection(raw)
            }
        }

        if (expired) {
            b.wgkCheckSubscriptionBtn.isVisible = true
            b.wgkCheckSubscriptionBtn.setOnClickListener { refreshConfig() }
        } else {
            b.wgkCheckSubscriptionBtn.isVisible = false
        }
    }

    /** Forward physical keyboard events to the TV keyboard when it is visible. */
    fun dispatchKeyEvent(event: android.view.KeyEvent): Boolean =
        tvKeyboard?.takeIf { it.rootView.isVisible }?.handleKey(event) == true

    private fun initConnection(token: String) {
        val b = binding ?: return
        b.wgkConnectWithTokenBtn.isEnabled = false
        lifecycleScope.launch {
            try {
                val prepared = withContext(Dispatchers.IO) { ConnectionImport.prepare(token) }
                applyConnection(prepared)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                showSnackbar(ConnectionImportErrors.message(requireContext(), e))
            } finally {
                b.wgkConnectWithTokenBtn.isEnabled = true
            }
        }
    }

    // ── Render ─────────────────────────────────────────────────────────────────

    /**
     * Renders [ui] onto the view tree, skipping whatever the tree already shows.
     *
     * The state flow ticks every couple of seconds for as long as the tunnel is up,
     * and everything on this screen except the traffic figures is a function of the
     * state alone. A full pass re-set six colours, an icon, three progress bars and
     * three tinted dots to the values they already had — inside a container with
     * animateLayoutChanges, so each of those ticks could also start a layout
     * transition. Only the traffic readout is genuinely per-tick work.
     */
    private fun render(ui: TunnelUiState) {
        val b = binding ?: return
        val prev = rendered
        rendered = ui

        if (prev == null || prev.configLoadedAt != ui.configLoadedAt) renderProfile(b, ui)

        // The status card names the silent network, which can change under the
        // same state (Codex review, 19.10).
        if (prev == null || prev.state != ui.state || prev.failure != ui.failure ||
            prev.silentNetwork != ui.silentNetwork) {
            // Nothing to cross-fade from on the first pass: the view tree has just
            // arrived wearing the layout's resting values.
            renderConnectButton(b, ui, from = prev?.state)
            renderStatusChrome(b, ui, from = prev?.state)
            renderActionSlot(b, ui)
            // The tunnel's state moves whenever the network under it does
            // (waiting for a network, back again), so this is where the TV's
            // network pill catches a change without a callback of its own.
            renderTvNetworkPill(b)
        }
        renderSessionMetrics(b, ui, prev)
    }

    private fun renderProfile(b: TunnelListFragmentBinding, ui: TunnelUiState) {
        renderTvConfigRow(b)
        val loaded = formatLoadedAt(ui.configLoadedAt)
        b.wgkProfileCard.wgkProfileLoaded.text = if (isTv()) loaded else formatLoadedAt(ui.configLoadedAt, compact = true)
        if (!isTv()) {
            val metadata = getString(R.string.wgk_config_metadata, loaded, BuildConfig.VERSION_NAME)
            TooltipCompat.setTooltipText(b.wgkProfileCard.wgkProfileName, metadata)
            b.wgkProfileCard.wgkProfileName.contentDescription = "${getString(R.string.wgk_profile_name)}, $metadata"
        }
    }

    /**
     * Paints the connect control for [ui], cross-fading every part of it at once
     * when [animate].
     *
     * The colours are driven by hand instead of being left to the three selectors in
     * res/color, because a ColorStateList switches in a single frame by
     * construction and cannot be animated at all. The selectors stay the source of
     * truth for *which* colour belongs to each state — they are read here through
     * getColorForState — while the fill, the outline, the icon and the busy arc are
     * blended by one animator so the control moves as one object. Anything visual
     * added to this control later has to join the animator too, or it will snap
     * while the rest fades.
     *
     * The halo is not part of this: the three rings are static, as in v1.6.0, and
     * take their alphas from the Widget.WGKeyBot.ConnectRing styles in the layout.
     *
     * [from] is the state the control is showing now, null on the first pass when
     * there is nothing to cross-fade from.
     */
    private fun renderConnectButton(
        b: TunnelListFragmentBinding,
        ui: TunnelUiState,
        from: TunnelState?,
    ) {
        val cb = b.wgkConnectButtonView
        val btn = cb.wgkConnectBtn
        val arc = cb.wgkBusyArc

        btn.contentDescription = getString(when (ui.state) {
            TunnelState.Disconnected -> R.string.wgk_connect_cd_connect
            TunnelState.Connected    -> R.string.wgk_connect_cd_disconnect
            TunnelState.Failed       -> R.string.wgk_connect_cd_retry
            TunnelState.Connecting,
            TunnelState.Handshake,
            TunnelState.Reconnecting,
            TunnelState.WaitingForNetwork,
            TunnelState.NetworkSilent -> R.string.wgk_connect_cd_cancel
        })

        val busy = ui.state == TunnelState.Connecting ||
                ui.state == TunnelState.Handshake ||
                ui.state == TunnelState.Reconnecting ||
                ui.state == TunnelState.WaitingForNetwork ||
                ui.state == TunnelState.NetworkSilent

        // Kept in step with the state even though the fill no longer reads them:
        // they are what the view reports to accessibility, and they keep the
        // selectors meaningful for anyone who looks at res/color first.
        btn.isActivated = busy
        btn.isSelected = ui.state == TunnelState.Connected

        val stateSet = buttonStateSet(ui.state)
        val targetBg = selectorColor(R.color.wgk_connect_btn_background_tint, stateSet)
        val targetIcon = selectorColor(R.color.wgk_connect_btn_icon_tint, stateSet)
        val targetStroke = selectorColor(R.color.wgk_connect_btn_stroke, stateSet)
        val targetArc = if (busy) 1f else 0f

        // Cleared before the cancel, so the old animator's end callback can tell
        // that it was superseded and must not run its own teardown.
        val running = buttonAnim
        buttonAnim = null
        running?.cancel()

        // The arc has to be on screen for the whole fade in both directions; only
        // once it has faded out is it taken away. Its own show()/hide() are not
        // used because they set visibility outright, which is precisely the kind of
        // one-frame jump this method exists to avoid.
        val arcWasVisible = arc.isVisible
        if (busy) {
            // Starting from zero only when it is genuinely arriving. An arc caught
            // mid-fade-out already carries the alpha to resume from, and resetting
            // it here would make it blink before fading back in.
            if (!arcWasVisible) arc.alpha = 0f
            arc.isVisible = true
        }

        val fromBg = btn.backgroundTintList?.defaultColor
        val fromIcon = btn.iconTint?.defaultColor
        val fromStroke = btn.strokeColor?.defaultColor
        if (from == null || fromBg == null || fromIcon == null || fromStroke == null) {
            applyConnectButtonLook(cb, targetBg, targetIcon, targetStroke, targetArc)
            arc.isVisible = busy
            return
        }

        val fromArc = arc.alpha

        val anim = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = BUTTON_FADE_MS
            interpolator = AccelerateDecelerateInterpolator()
            addUpdateListener { a ->
                val f = a.animatedFraction
                applyConnectButtonLook(
                    cb,
                    ColorUtils.blendARGB(fromBg, targetBg, f),
                    ColorUtils.blendARGB(fromIcon, targetIcon, f),
                    ColorUtils.blendARGB(fromStroke, targetStroke, f),
                    lerp(fromArc, targetArc, f),
                )
            }
            addListener(object : AnimatorListenerAdapter() {
                override fun onAnimationEnd(animation: Animator) {
                    if (buttonAnim !== animation) return
                    buttonAnim = null
                    if (!busy) arc.isVisible = false
                }
            })
        }
        buttonAnim = anim
        anim.start()
    }

    private fun applyConnectButtonLook(
        cb: ViewWgkConnectButtonBinding,
        bg: Int,
        icon: Int,
        stroke: Int,
        arcAlpha: Float,
    ) {
        cb.wgkConnectBtn.backgroundTintList = ColorStateList.valueOf(bg)
        cb.wgkConnectBtn.iconTint = ColorStateList.valueOf(icon)
        cb.wgkConnectBtn.strokeColor = ColorStateList.valueOf(stroke)
        cb.wgkBusyArc.alpha = arcAlpha
    }

    /** The view state the res/color selectors key on, for the given tunnel state. */
    private fun buttonStateSet(state: TunnelState): IntArray = when (state) {
        TunnelState.Connected -> intArrayOf(android.R.attr.state_selected)
        TunnelState.Connecting,
        TunnelState.Handshake,
        TunnelState.Reconnecting,
        TunnelState.WaitingForNetwork,
        TunnelState.NetworkSilent -> intArrayOf(android.R.attr.state_activated)
        TunnelState.Disconnected,
        TunnelState.Failed -> IntArray(0)
    }

    private fun selectorColor(selectorRes: Int, stateSet: IntArray): Int {
        val csl = ContextCompat.getColorStateList(requireContext(), selectorRes)
            ?: return android.graphics.Color.TRANSPARENT
        return csl.getColorForState(stateSet, csl.defaultColor)
    }

    /** Original state captions; the button exposes its available action to accessibility. */
    private fun renderActionSlot(b: TunnelListFragmentBinding, ui: TunnelUiState) {
        if (renderedSlotKey == ui.state) return
        renderedSlotKey = ui.state
        b.wgkHeadline.isVisible = true
        renderHeadline(b, ui)
    }

    private fun renderHeadline(b: TunnelListFragmentBinding, ui: TunnelUiState) {
        val state = ui.state
        b.wgkHeadline.setText(when (state) {
            TunnelState.Disconnected -> R.string.wgk_headline_disconnected
            TunnelState.Connecting   -> R.string.wgk_headline_connecting
            TunnelState.Handshake    -> R.string.wgk_headline_handshake
            TunnelState.Connected    -> R.string.wgk_headline_connected
            TunnelState.Reconnecting -> R.string.wgk_headline_reconnecting
            TunnelState.WaitingForNetwork -> R.string.wgk_headline_waiting_network
            // One line under the button, autosized no smaller than 11sp: the
            // network's name does not fit on a narrow phone at a large font
            // (Codex review, 19.10). The status card names it.
            TunnelState.NetworkSilent -> R.string.wgk_headline_silent_other
            TunnelState.Failed       -> R.string.wgk_headline_failed
        })
        b.wgkHeadline.setTextColor(ContextCompat.getColor(requireContext(), when (state) {
            TunnelState.Connected    -> R.color.wgk_success
            TunnelState.Reconnecting,
            TunnelState.WaitingForNetwork,
            TunnelState.NetworkSilent -> R.color.wgk_warning
            TunnelState.Failed       -> R.color.wgk_error
            else                     -> R.color.wgk_on_surface_variant
        }))
    }

    /** For the status card: "Relays not answering on mobile data", "… on Wi-Fi" — or without the network. */
    private fun silentNetworkRes(network: SilentNetwork): Int = when (network) {
        SilentNetwork.Mobile -> R.string.wgk_headline_silent_mobile
        SilentNetwork.WiFi -> R.string.wgk_headline_silent_wifi
        SilentNetwork.Other -> R.string.wgk_headline_silent_other
    }

    /**
     * The subtitle for a failure. A terminal failure knows why it happened — the
     * call is gone, the captcha gate stayed shut — and that sentence is the whole
     * difference between "try again" and "stop trying and refresh the config". Only
     * the watchdog's own verdict falls back to the generic network line.
     */
    private fun statusSubRes(ui: TunnelUiState): Int = when (ui.state) {
        TunnelState.Disconnected -> R.string.wgk_status_sub_disconnected
        TunnelState.Connecting   -> R.string.wgk_status_sub_connecting
        TunnelState.Handshake    -> R.string.wgk_status_sub_handshake
        TunnelState.Connected    -> R.string.wgk_status_sub_connected
        TunnelState.Reconnecting -> R.string.wgk_status_sub_reconnecting
        TunnelState.WaitingForNetwork -> R.string.wgk_status_sub_waiting_network
        TunnelState.NetworkSilent -> R.string.wgk_status_sub_silent
        TunnelState.Failed       -> when (ui.failure) {
            TunnelFailure.CallUnavailable  -> R.string.wgk_status_sub_failed_call_gone
            TunnelFailure.CallRequiresAuth -> R.string.wgk_status_sub_failed_call_auth
            TunnelFailure.CaptchaUnsolved  -> R.string.wgk_status_sub_failed_captcha
            TunnelFailure.ServerRefused    -> R.string.wgk_status_sub_failed_server_refused
            TunnelFailure.Credentials      -> R.string.wgk_status_sub_failed_creds
            null                           -> R.string.wgk_status_sub_failed
        }
    }

    /** Everything in the status card that follows from the state, not from the tick. */
    private fun renderStatusChrome(b: TunnelListFragmentBinding, ui: TunnelUiState, from: TunnelState?) {
        val sz = b.wgkStatusZone
        val isConnected = ui.state == TunnelState.Connected
        clearStageCompletionListener?.invoke()
        clearStageCompletionListener = null

        // Let the last fill finish like v1.6.0 before replacing the strip with
        // session counters. Opening an already connected screen needs no replay.
        val completionDrawable = sz.wgkStageRoutingIndicator.progressDrawable
        val finishStages = isConnected && completionDrawable != null &&
            from in listOf(TunnelState.Connecting, TunnelState.Handshake, TunnelState.Reconnecting,
                TunnelState.WaitingForNetwork, TunnelState.NetworkSilent) &&
            sz.wgkStageContainer.isShown && Settings.Global.getFloat(
                requireContext().contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f,
            ) > 0f

        sz.wgkStatusHeadline.setText(when (ui.state) {
            TunnelState.Disconnected -> R.string.wgk_status_disconnected
            TunnelState.Connecting   -> R.string.wgk_status_connecting
            TunnelState.Handshake    -> R.string.wgk_status_handshake
            TunnelState.Connected    -> R.string.wgk_status_connected
            TunnelState.Reconnecting -> R.string.wgk_status_reconnecting
            TunnelState.WaitingForNetwork -> R.string.wgk_status_waiting_network
            TunnelState.NetworkSilent -> silentNetworkRes(ui.silentNetwork)
            TunnelState.Failed       -> R.string.wgk_status_failed
        })
        val headlineColor = when (ui.state) {
            TunnelState.Connected -> R.color.wgk_success
            TunnelState.Reconnecting, TunnelState.WaitingForNetwork, TunnelState.NetworkSilent -> R.color.wgk_warning
            TunnelState.Failed -> R.color.wgk_error
            else -> R.color.wgk_on_surface
        }
        sz.wgkStatusHeadline.setTextColor(ContextCompat.getColor(requireContext(), headlineColor))
        val tvSession = b.wgkTvSession
        sz.wgkStatusSub.setText(if (tvSession != null) tvHintRes(ui) else statusSubRes(ui))
        if (tvSession != null) {
            // TV: the stage bars stay under the ring for good, green once
            // connected, and the figures have a card of their own on the right,
            // which says nothing until there is a session to count.
            sz.wgkStageContainer.visibility = View.VISIBLE
            sz.wgkMetricsContainer.visibility = View.GONE
            if (!isConnected) {
                val empty = getString(R.string.wgk_status_metric_empty)
                tvSession.wgkUptimeValue.text = empty
                tvSession.wgkReceivedValue.text = empty
                tvSession.wgkSentValue.text = empty
            }
        } else {
            sz.wgkStageContainer.visibility = if (!isConnected || finishStages) View.VISIBLE else View.INVISIBLE
            sz.wgkMetricsContainer.visibility = if (isConnected && !finishStages) View.VISIBLE else View.INVISIBLE
        }
        if (tvSession == null && finishStages && completionDrawable != null) {
            lateinit var listener: DynamicAnimation.OnAnimationEndListener
            listener = DynamicAnimation.OnAnimationEndListener { _, _, _, _ ->
                completionDrawable.removeSpringAnimationEndListener(listener)
                clearStageCompletionListener = null
                if (binding === b && rendered?.state == TunnelState.Connected) {
                    sz.wgkStageContainer.visibility = View.INVISIBLE
                    sz.wgkMetricsContainer.visibility = View.VISIBLE
                }
            }
            completionDrawable.addSpringAnimationEndListener(listener)
            clearStageCompletionListener = { completionDrawable.removeSpringAnimationEndListener(listener) }
        }
        // v1.6.0 used a partial fill for the active phase and a full one when
        // complete. These are phase markers, not measured percentages. Recovery
        // returns to key exchange until the transport is back (a stream is up
        // again, or a stale handshake has been renewed).
        val activeStage = when (ui.state) {
            TunnelState.Connecting -> 0
            TunnelState.Handshake, TunnelState.Reconnecting -> 1
            // Without a network nothing is in progress: the tunnel stage stays
            // done and the rest wait — see `active` below. The same while the
            // network is silent: what is waited for is the network.
            TunnelState.WaitingForNetwork, TunnelState.NetworkSilent -> 1
            TunnelState.Connected -> 3
            TunnelState.Disconnected, TunnelState.Failed -> -1
        }
        val indicators = listOf(sz.wgkStageTunnelIndicator, sz.wgkStageHandshakeIndicator, sz.wgkStageRoutingIndicator)
        val dots = listOf(sz.wgkDotTunnel, sz.wgkDotHandshake, sz.wgkDotRouting)
        val labels = listOf(sz.wgkLblTunnel, sz.wgkLblHandshake, sz.wgkLblRouting)
        for (i in indicators.indices) {
            val complete = activeStage > i
            val active = activeStage == i && ui.state != TunnelState.WaitingForNetwork &&
                ui.state != TunnelState.NetworkSilent
            val failed = ui.state == TunnelState.Failed && i == 0
            val color = ContextCompat.getColor(requireContext(), when {
                failed -> R.color.wgk_error
                complete -> R.color.wgk_success
                active && ui.state == TunnelState.Reconnecting -> R.color.wgk_warning
                active -> R.color.wgk_primary
                else -> R.color.wgk_outline
            })
            indicators[i].apply {
                setIndicatorColor(color)
                setProgressCompat(when {
                    complete -> 100
                    active -> 60
                    else -> 0
                }, true)
            }
            dots[i].backgroundTintList = ColorStateList.valueOf(color)
            labels[i].setTextColor(color)
            val phase = when {
                failed -> R.string.wgk_status_failed
                complete -> R.string.wgk_phase_ready
                active -> R.string.wgk_phase_active
                else -> R.string.wgk_phase_waiting
            }
            labels[i].contentDescription = getString(R.string.wgk_phase_description, labels[i].text, getString(phase))
        }
    }

    /**
     * One lightweight text tick on the visible screen; no backend call, timer
     * service, or shared-state emission. Lifecycle cancellation covers background,
     * settings and destroyed views; screen interactivity also covers screen-off.
     */
    private fun observeSessionClock() {
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                combine(
                    vm.uiState.map {
                        if (it.state == TunnelState.Connected) it.sessionStartedAtElapsedMs else 0L
                    }.distinctUntilChanged(),
                    ScreenStateMonitor.screenOn,
                ) { startedAt, screenOn -> if (screenOn) startedAt else 0L }
                    .distinctUntilChanged()
                    .collectLatest { startedAt ->
                        if (startedAt == 0L) return@collectLatest
                        while (isActive) {
                            val elapsedMs = (SystemClock.elapsedRealtime() - startedAt).coerceAtLeast(0L)
                            val uptime = formatUptime(elapsedMs / 1000)
                            binding?.wgkStatusZone?.wgkUptimeValue?.text = uptime
                            binding?.wgkTvSession?.wgkUptimeValue?.text = uptime
                            // Align to the next session second, avoiding accumulated
                            // drift and catching up immediately after background/sleep.
                            delay(1000L - elapsedMs % 1000L)
                        }
                    }
            }
        }
    }

    /** Traffic remains on the existing stats cadence, independent of the clock. */
    private fun renderSessionMetrics(
        b: TunnelListFragmentBinding,
        ui: TunnelUiState,
        prev: TunnelUiState?,
    ) {
        if (ui.state != TunnelState.Connected) return
        val sz = b.wgkStatusZone
        if (prev != null && prev.state == ui.state &&
            prev.rxBytes == ui.rxBytes && prev.txBytes == ui.txBytes) return

        val rx = QuantityFormatter.formatTechnicalBytes(ui.rxBytes)
        val tx = QuantityFormatter.formatTechnicalBytes(ui.txBytes)
        sz.wgkReceivedValue.text = rx
        sz.wgkSentValue.text = tx
        b.wgkTvSession?.let {
            it.wgkReceivedValue.text = rx
            it.wgkSentValue.text = tx
        }
    }

    // ── Refresh config ─────────────────────────────────────────────────────────

    /**
     * [newVersion]: the fetch a new version makes at its first launch
     * ([AutoRefreshPolicy]). Unasked and made off the tunnel too, so a failure
     * shows nothing and waits for the tunnel instead.
     *
     * [afterSilentServer]: the failed connect whose server did not answer, for
     * which this fetch runs ahead of its schedule ([SilentServerRefresh]). A new
     * config is connected with; otherwise that failure is what the user sees,
     * not the fetch's.
     */
    private fun refreshConfig(manual: Boolean = true, newVersion: Boolean = false, afterSilentServer: Throwable? = null) {
        if (vm.refreshInProgress) return
        val auth = AuthStore.getInstance(requireContext())
        if (!manual && !auth.isAutoRefreshEnabled()) return
        val accessToken = auth.getAccessToken() ?: run {
            showSnackbar(getString(R.string.wgk_no_access_token))
            return
        }
        vm.refreshInProgress = true
        startRefreshAnim()
        lifecycleScope.launch {
            try {
                val resp = withContext(Dispatchers.IO) { ApiClient.getConfig(accessToken) }
                auth.saveSubscriptionExpiresAt(resp.subscriptionExpiresAt)
                auth.saveRefreshed()

                // Manual refresh applies immediately (reconnects if up) and confirms
                // with a snackbar. Auto-refresh only persists the new config — it never
                // reconnects an active tunnel; the change takes effect on the next connect.
                val newHash = sha256(resp.config)
                if (newHash != auth.getLastConfigHash()) {
                    val config = com.wireguard.config.Config.parse(resp.config.byteInputStream())
                    applyConfig(config, reconnect = manual, showFeedback = manual)
                    auth.saveLastConfigHash(newHash)
                    if (afterSilentServer != null) connectOnNewConfig()
                } else {
                    // The config on the device was just checked against the server:
                    // the card shows when it was checked, not when it last changed.
                    recordConfigLoaded()
                    refreshButtonState()
                    if (manual) showConfigUpdatedSnackbar(R.string.wgk_config_up_to_date)
                    if (afterSilentServer != null) {
                        Log.i(TAG, "the config after a server that did not answer is the same")
                        showConnectError(afterSilentServer)
                    }
                }

                checkForUpdate(resp.latestVersion, resp.downloadUrl)
            } catch (e: ApiClient.UnauthorizedException) {
                AuthStore.getInstance(requireContext()).saveSubscriptionExpiresAt(
                    "1970-01-01T00:00:00Z"  // force expired
                )
                refreshButtonState()
            } catch (e: ApiClient.UpgradeRequiredException) {
                showUpgradeRequired(e.downloadUrl)
            } catch (e: Exception) {
                // lifecycleScope cancels this with the screen, and the answer comes
                // when the request ends — up to a minute later behind an API that
                // does not answer, the direct request and then the DNS tunnel — to
                // a fragment that is no longer attached. getString
                // throws there, out of a coroutine already cancelled, and nothing
                // catches that: the process died, and the VPN service with it.
                if (e is CancellationException) throw e
                if (afterSilentServer != null) {
                    // The kind only: a message may name the host.
                    Log.i(TAG, "config fetch after a server that did not answer failed: ${e.javaClass.simpleName}")
                    showConnectError(afterSilentServer)
                } else if (newVersion) {
                    // The kind only: a message may name the host.
                    Log.i(TAG, "config fetch for the new version failed: ${e.javaClass.simpleName}")
                    // Off the tunnel the API may be out of reach: through it once it
                    // is up. A failure through the tunnel itself waits for the next launch.
                    if (vm.uiState.value.state != TunnelState.Connected) vm.pendingAutoRefresh = true
                } else {
                    showSnackbar(getString(R.string.wgk_refresh_error_format, e.message ?: ""))
                }
            } finally {
                stopRefreshAnim()
                vm.refreshInProgress = false
            }
        }
    }

    private fun sha256(s: String): String =
        java.security.MessageDigest.getInstance("SHA-256")
            .digest(s.toByteArray())
            .joinToString("") { "%02x".format(it) }

    private fun checkAutoRefresh(auth: AuthStore) {
        val enabled = auth.isAutoRefreshEnabled()
        val due = AutoRefreshPolicy.due(
            enabled = enabled,
            fetchedByVersion = auth.getConfigFetchedByVersion(),
            currentVersion = BuildConfig.VERSION_CODE,
            newVersionTried = newVersionRefreshTried,
            sinceLastMs = System.currentTimeMillis() - auth.getLastRefreshTime(),
            connected = vm.uiState.value.state == TunnelState.Connected,
        )
        when (due) {
            AutoRefreshPolicy.Due.NO -> if (!enabled) vm.pendingAutoRefresh = false
            AutoRefreshPolicy.Due.NEW_VERSION -> {
                newVersionRefreshTried = true
                Log.i(TAG, "config not fetched by version ${BuildConfig.VERSION_CODE} yet: fetching it")
                refreshConfig(manual = false, newVersion = true)
            }
            AutoRefreshPolicy.Due.NOW -> refreshConfig(manual = false)
            // The deferred refresh: see the uiState collector.
            AutoRefreshPolicy.Due.WHEN_CONNECTED -> vm.pendingAutoRefresh = true
        }
    }

    private fun toggleAutoRefresh() {
        val auth = AuthStore.getInstance(requireContext())
        val enabled = !auth.isAutoRefreshEnabled()
        auth.setAutoRefreshEnabled(enabled)
        if (!enabled) vm.pendingAutoRefresh = false
        val b = binding ?: return
        renderAutoRefreshControl(b)
        showSnackbar(getString(
            if (enabled) R.string.wgk_auto_refresh_enabled else R.string.wgk_auto_refresh_disabled
        ))
    }

    private fun renderAutoRefreshControl(b: TunnelListFragmentBinding) {
        renderTvConfigRow(b)
        val enabled = AuthStore.getInstance(requireContext()).isAutoRefreshEnabled()
        val colorRes = if (enabled) R.color.wgk_primary else R.color.wgk_on_surface_variant
        b.wgkProfileCard.wgkAutoRefreshBtn?.apply {
            isSelected = enabled
            contentDescription = getString(
                if (enabled) R.string.wgk_auto_refresh_enabled_cd
                else R.string.wgk_auto_refresh_disabled_cd
            )
            iconTint = ColorStateList.valueOf(
                androidx.core.content.ContextCompat.getColor(requireContext(), colorRes)
            )
        }
    }

    /** Every entry point uses the same validated bootstrap and refresh state. */
    suspend fun applyConnection(prepared: ConnectionImport.Prepared) {
        val auth = AuthStore.getInstance(requireContext())
        val tunnel = ConnectionImport.apply(prepared, ::persistConfig) {
            ConnectionImport.saveSession(auth, it)
            vm.pendingAutoRefresh = false
        }
        finishConfigUpdate(tunnel, reconnect = true, showFeedback = true)
    }

    // Shared entry point used by both the refresh button and deeplink import.
    suspend fun applyConfig(
        config: com.wireguard.config.Config,
        reconnect: Boolean = true,
        showFeedback: Boolean = true,
    ) {
        val tunnel = persistConfig(config)
        finishConfigUpdate(tunnel, reconnect, showFeedback)
    }

    /** Persist without reconnecting or refreshing UI against an uncommitted session. */
    private suspend fun persistConfig(config: com.wireguard.config.Config): ObservableTunnel {
        val tunnelManager = Application.getTunnelManager()
        val existing = tunnelManager.getTunnels().firstOrNull { it.name == TunnelManager.PRIMARY_TUNNEL_NAME }
        return if (existing != null) {
            val turnSettings = TurnConfigProcessor.extractTurnSettings(config)
                ?: existing.turnSettings
            val configWithApps = withSplitTunnelApps(config, existing.getConfigAsync())
            tunnelManager.setTunnelConfig(existing, configWithApps, turnSettings, reconnect = false)
            existing
        } else {
            tunnelManager.create(TunnelManager.PRIMARY_TUNNEL_NAME, config)
        }
    }

    private suspend fun finishConfigUpdate(tunnel: ObservableTunnel, reconnect: Boolean, showFeedback: Boolean) {
        recordConfigLoaded()
        refreshButtonState()
        // A new config may bring or take away a mode (ConnectionMode.isOffered),
        // which the phone's gear shows in its colour.
        activity?.invalidateOptionsMenu()
        if (reconnect && tunnel.state == Tunnel.State.UP) {
            vm.notifyConnecting()
            val manager = Application.getTunnelManager()
            try {
                manager.setTunnelState(tunnel, Tunnel.State.DOWN)
                manager.setTunnelState(tunnel, Tunnel.State.UP)
            } finally {
                // Whatever the reconnect came to — up, a failed handshake, a screen
                // that went away — isConnecting must not outlive it: the flag lives
                // in the view model, and while it is set a tap on Connect is read as
                // a stop of a tunnel that is already down. Only the flag: the
                // tracker follows the tunnel through both state changes by itself,
                // and a failure reason it has put on the screen stays there.
                vm.isConnecting = false
            }
        }
        if (showFeedback) showConfigUpdatedSnackbar()
    }

    private fun withSplitTunnelApps(
        newConfig: com.wireguard.config.Config,
        existingConfig: com.wireguard.config.Config,
    ): com.wireguard.config.Config {
        val excluded = existingConfig.`interface`.excludedApplications
        val included = existingConfig.`interface`.includedApplications
        if (excluded.isEmpty() && included.isEmpty()) return newConfig

        val iface = newConfig.`interface`
        val ifaceBuilder = com.wireguard.config.Interface.Builder()
            .addAddresses(iface.addresses)
            .addDnsServers(iface.dnsServers)
            .addDnsSearchDomains(iface.dnsSearchDomains)
            .setKeyPair(iface.keyPair)
        iface.listenPort.ifPresent { ifaceBuilder.setListenPort(it) }
        iface.mtu.ifPresent { ifaceBuilder.setMtu(it) }
        if (excluded.isNotEmpty()) ifaceBuilder.excludeApplications(excluded)
        if (included.isNotEmpty()) ifaceBuilder.includeApplications(included)

        return com.wireguard.config.Config.Builder()
            .setInterface(ifaceBuilder.build())
            .addPeers(newConfig.peers)
            .build()
    }

    private fun startRefreshAnim() {
        val btn = binding?.wgkProfileCard?.wgkRefreshBtn ?: return
        refreshAnim?.cancel()
        refreshAnim = ObjectAnimator.ofFloat(btn, View.ROTATION, 0f, 360f).apply {
            duration = 1_000
            repeatCount = ObjectAnimator.INFINITE
            interpolator = LinearInterpolator()
            start()
        }
        binding?.let { renderTvConfigRow(it, refreshing = true) }
    }

    private fun stopRefreshAnim() {
        refreshAnim?.cancel()
        refreshAnim = null
        binding?.wgkProfileCard?.wgkRefreshBtn?.rotation = 0f
        binding?.let { renderTvConfigRow(it, refreshing = false) }
    }

    // ── Version check ──────────────────────────────────────────────────────────

    private fun checkForUpdate(latestVersion: String?, downloadUrl: String?) {
        if (updateShownThisSession || latestVersion == null) return
        if (UpdatePolicy.compareVersions(latestVersion, BuildConfig.VERSION_NAME) <= 0) return
        updateShownThisSession = true
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(getString(R.string.wgk_update_available_title, latestVersion))
            .setMessage(getString(R.string.wgk_update_available_message))
            .setPositiveButton(getString(R.string.wgk_update_now)) { _, _ ->
                UpdateActivity.open(requireContext(), downloadUrl)
            }
            .setNegativeButton(getString(R.string.wgk_update_later), null)
            .show()
    }

    private fun showUpgradeRequired(downloadUrl: String?) {
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(getString(R.string.wgk_upgrade_required_title))
            .setMessage(getString(R.string.wgk_upgrade_required_message))
            .setPositiveButton(getString(R.string.wgk_upgrade_required_action)) { _, _ ->
                UpdateActivity.open(requireContext(), downloadUrl)
            }
            .setCancelable(false)
            .show()
    }

    // ── Config timestamp ───────────────────────────────────────────────────────

    fun recordConfigLoaded() {
        val ts = System.currentTimeMillis()
        prefs().edit().putLong(KEY_CONFIG_LOADED_AT, ts).apply()
        val legacy = requireContext().getSharedPreferences(PREFS_CONFIG_LOAD, android.content.Context.MODE_PRIVATE)
        if (legacy !== prefs()) legacy.edit().putLong(KEY_CONFIG_LOADED_AT, ts).apply()
        vm.setConfigLoadedAt(ts)
    }

    private fun syncConfigLoadedAt() {
        lifecycleScope.launch {
            val ts = withContext(Dispatchers.IO) { prefs().getLong(KEY_CONFIG_LOADED_AT, 0L) }
            if (ts != 0L) vm.setConfigLoadedAt(ts)
        }
    }

    private fun prefs(): SharedPreferences {
        _prefs?.let { return it }
        val secure = try {
            val masterKey = MasterKey.Builder(requireContext())
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            EncryptedSharedPreferences.create(
                requireContext(),
                PREFS_CONFIG_LOAD_SECURE,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
        } catch (_: Exception) {
            requireContext().getSharedPreferences(PREFS_CONFIG_LOAD, android.content.Context.MODE_PRIVATE)
        }
        migratePrefsIfNeeded(secure)
        _prefs = secure
        return secure
    }

    // One-time migration: move timestamp from legacy plaintext prefs to encrypted prefs.
    private fun migratePrefsIfNeeded(secure: SharedPreferences) {
        val legacy = requireContext().getSharedPreferences(PREFS_CONFIG_LOAD, android.content.Context.MODE_PRIVATE)
        if (legacy === secure) return
        if (!legacy.contains(KEY_CONFIG_LOADED_AT)) return
        val ts = legacy.getLong(KEY_CONFIG_LOADED_AT, 0L)
        if (ts != 0L) secure.edit().putLong(KEY_CONFIG_LOADED_AT, ts).apply()
        legacy.edit().clear().apply()
    }

    private fun formatLoadedAt(ts: Long, compact: Boolean = false): String =
        requireContext().formatConfigLoadedAt(ts, compact)

    private fun formatUptime(seconds: Long): String {
        val hours = seconds / 3600
        val minutes = (seconds % 3600) / 60
        val remainingSeconds = seconds % 60
        return String.format(Locale.getDefault(), "%02d:%02d:%02d", hours, minutes, remainingSeconds)
    }

    // ── Split tunneling ────────────────────────────────────────────────────────

    private fun openSplitTunnelDialog(forceExcluded: Boolean? = null) {
        lifecycleScope.launch {
            try {
                val tunnel = Application.getTunnelManager().getTunnels()
                    .firstOrNull { it.name == TunnelManager.PRIMARY_TUNNEL_NAME }
                if (tunnel == null) { showSnackbar(getString(R.string.wgk_config_not_found)); return@launch }
                val config = tunnel.getConfigAsync()
                val proxy = ConfigProxy(config, tunnel.turnSettings)

                var isExcluded = false
                var selectedApps = ArrayList(proxy.`interface`.includedApplications)
                if (selectedApps.isEmpty()) {
                    selectedApps = ArrayList(proxy.`interface`.excludedApplications)
                    if (selectedApps.isNotEmpty()) isExcluded = true
                }
                // Wizard entry: force the requested tab. "Include" starts from an empty
                // selection, "exclude" from the apps that are better off outside a VPN;
                // the picker ticks the ones that are installed.
                if (forceExcluded != null) {
                    isExcluded = forceExcluded
                    selectedApps = ArrayList(SplitTunnelPreset.forWizard(forceExcluded))
                }

                currentSplitProxy = proxy
                AppListDialogFragment.newInstance(selectedApps, isExcluded)
                    .show(childFragmentManager, null)
            } catch (e: Exception) { showSnackbar(ErrorMessages[e]) }
        }
    }

    private fun saveSplitTunnelApps(proxy: ConfigProxy, newSelections: List<String>, excluded: Boolean) {
        lifecycleScope.launch {
            // Set once the tunnel is being bounced for the new list.
            var bounced: ObservableTunnel? = null
            try {
                val tunnel = Application.getTunnelManager().getTunnels()
                    .firstOrNull { it.name == TunnelManager.PRIMARY_TUNNEL_NAME }
                if (tunnel == null) { showSnackbar(getString(R.string.wgk_config_not_found)); return@launch }

                if (excluded) {
                    proxy.`interface`.includedApplications.clear()
                    proxy.`interface`.excludedApplications.apply { clear(); addAll(newSelections) }
                } else {
                    proxy.`interface`.excludedApplications.clear()
                    proxy.`interface`.includedApplications.apply { clear(); addAll(newSelections) }
                }

                // setTunnelConfig will bring the tunnel down and back up if it was UP.
                // Reflect that in the UI so the polling job doesn't briefly flip to
                // Failed (stale pollingStartedMs + handshake=0 right after reconnect).
                val wasUp = tunnel.state == Tunnel.State.UP
                if (wasUp) {
                    vm.notifyConnecting()
                    bounced = tunnel
                }

                Application.getTunnelManager().setTunnelConfig(
                    tunnel, proxy.resolve(), tunnel.turnSettings
                )

                if (wasUp) vm.notifyTunnelUp()
                refreshButtonState()
            } catch (e: Exception) {
                if (e is CancellationException) {
                    settleCancelledConnect(bounced)
                    throw e
                }
                vm.notifyTunnelDown()
                showSnackbar(ErrorMessages[e])
            }
        }
    }

    // ── Dev log easter egg ─────────────────────────────────────────────────────

    private fun onLogIconTap() {
        val now = System.currentTimeMillis()
        if (now - logTapLastMs > LOG_TAP_RESET_MS) logTapCount = 0
        logTapLastMs = now
        logTapCount++

        val remaining = LOG_TAPS_REQUIRED - logTapCount
        when {
            remaining <= 0 -> {
                logTapCount = 0
                startActivity(android.content.Intent(requireContext(),
                    com.wireguard.android.activity.LogViewerActivity::class.java))
            }
            remaining <= 3 -> Toast.makeText(
                requireContext(),
                resources.getQuantityString(R.plurals.wgk_log_taps_remaining, remaining, remaining),
                Toast.LENGTH_SHORT
            ).show()
        }
    }

    // ── Helpers ────────────────────────────────────────────────────────────────

    private fun clipboardConnection(): String? {
        val cm = requireContext().getSystemService(android.content.ClipboardManager::class.java)
            ?: return null
        val text = cm.primaryClip?.getItemAt(0)?.coerceToText(requireContext())
            ?.toString() ?: return null
        return ConnectionLink.extractInput(text)
    }

    /**
     * Once the token field is open, Connect is the action the user picked, and two
     * filled buttons stacked one above the other competed for it. The bot button
     * steps down to the outlined look of wgk_check_subscription_btn and stays, as
     * the way back to the bot. A style can't be re-applied to a live view, so the
     * outlined look is set piece by piece. One way only: the section never closes,
     * and a fresh view starts filled from the layout.
     */
    private fun quietBotLinkButton(b: TunnelListFragmentBinding) {
        val ctx = requireContext()
        val primary = ContextCompat.getColor(ctx, R.color.wgk_primary)
        b.wgkBotLinkBtn.apply {
            backgroundTintList = ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.wgk_surface_container_low))
            strokeColor = ColorStateList.valueOf(ContextCompat.getColor(ctx, R.color.wgk_outline))
            strokeWidth = resources.displayMetrics.density.roundToInt().coerceAtLeast(1)
            setTextColor(primary)
            iconTint = ColorStateList.valueOf(primary)
            // The filled ripple is drawn for an on-primary label and vanishes on
            // the quiet surface.
            rippleColor = ColorStateList.valueOf(ColorUtils.setAlphaComponent(primary, 0x29))
        }
    }

    private fun pasteConnectionFromClipboard(b: TunnelListFragmentBinding) {
        val token = clipboardConnection()
        if (token != null) {
            b.wgkTokenInput.setText(token)
            b.wgkTokenInput.setSelection(token.length)
            showSnackbar(getString(R.string.wgk_pasted_from_clipboard))
        } else {
            showSnackbar(getString(R.string.wgk_clipboard_no_token))
        }
    }

    private fun showSnackbar(message: CharSequence) {
        val b = binding
        if (b != null) {
            val snackbar = Snackbar.make(b.mainContainer, message, Snackbar.LENGTH_LONG)
            snackbar.setBackgroundTint(ContextCompat.getColor(requireContext(), R.color.wgk_surface_container_high))
            snackbar.setTextColor(ContextCompat.getColor(requireContext(), R.color.wgk_on_surface))
            // Two lines by default cut an error off before the way out it names.
            snackbar.setTextMaxLines(5)
            snackbar.show()
        } else {
            Toast.makeText(activity ?: Application.get(), message, Toast.LENGTH_SHORT).show()
        }
    }

    private fun showConfigUpdatedSnackbar(msgRes: Int = R.string.wgk_config_updated) {
        val b = binding ?: return
        val snackbar = Snackbar.make(b.mainContainer, getString(msgRes), Snackbar.LENGTH_SHORT)
        snackbar.setBackgroundTint(ContextCompat.getColor(requireContext(), R.color.wgk_surface_container_high))
        snackbar.setTextColor(ContextCompat.getColor(requireContext(), R.color.wgk_on_surface))
        val tv = snackbar.view.findViewById<android.widget.TextView>(
            com.google.android.material.R.id.snackbar_text
        )
        val icon = ContextCompat.getDrawable(requireContext(), R.drawable.ic_check)?.mutate()
        icon?.setTint(ContextCompat.getColor(requireContext(), R.color.wgk_success))
        tv?.setCompoundDrawablesRelativeWithIntrinsicBounds(icon, null, null, null)
        tv?.compoundDrawablePadding = resources.getDimensionPixelSize(R.dimen.wgk_snackbar_icon_padding)
        snackbar.show()
    }

    // TV only: the phone screen moved this row to the settings screen, so on a
    // phone every view here is absent and the binding fields are null.
    // ── Android TV ─────────────────────────────────────────────────────────────

    /**
     * The TV's configuration row opens this: the two round buttons of the
     * profile card, which the TV layout no longer shows, as two actions a remote
     * can pick. Both go through the code the buttons used.
     */
    private fun showTvConfigDialog() {
        val auth = AuthStore.getInstance(requireContext())
        val items = arrayOf(
            getString(R.string.wgk_tv_config_refresh_now),
            getString(
                if (auth.isAutoRefreshEnabled()) R.string.wgk_tv_config_auto_turn_off
                else R.string.wgk_tv_config_auto_turn_on
            ),
        )
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.wgk_profile_name)
            .setItems(items) { _, which ->
                when (which) {
                    0 -> refreshConfig()
                    else -> toggleAutoRefresh()
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /**
     * "Loaded at 19:10 · auto-refresh", or "Refreshing…" while a refresh runs:
     * the configuration row says what the profile card and its spinning refresh
     * button used to. [refreshing] is passed by the refresh animation, which
     * stops before the in-progress flag is cleared.
     */
    private fun renderTvConfigRow(b: TunnelListFragmentBinding, refreshing: Boolean = vm.refreshInProgress) {
        val value = b.wgkFooterRow.wgkConfigValue ?: return
        if (refreshing) {
            value.setText(R.string.wgk_tv_config_refreshing)
            return
        }
        val ts = vm.uiState.value.configLoadedAt
        val loaded = formatLoadedAt(ts)
        val auto = AuthStore.getInstance(requireContext()).isAutoRefreshEnabled()
        value.text = if (auto && ts != 0L) getString(R.string.wgk_tv_config_value_auto, loaded) else loaded
    }

    /** The hint line under the TV's state: what OK does at rest, the detail otherwise. */
    private fun tvHintRes(ui: TunnelUiState): Int = when (ui.state) {
        TunnelState.Disconnected -> R.string.wgk_tv_hint_connect
        TunnelState.Connected -> R.string.wgk_tv_hint_disconnect
        else -> statusSubRes(ui)
    }

    /** The header pills: shown once there is a key, so not on the first-run screen. */
    private fun renderTvHeader(b: TunnelListFragmentBinding, authed: Boolean) {
        b.wgkTvNetPill?.isVisible = authed
        if (authed) renderTvNetworkPill(b)
        val subPill = b.wgkTvSubPill ?: return
        // Only a date still ahead: an expired key never gets here (the expired
        // screen renders this header unauthed), and the epoch a rejected key
        // leaves behind is not a date to show.
        val status = if (authed) {
            SubscriptionStatus.of(AuthStore.getInstance(requireContext()).getSubscriptionExpiresAt(), Instant.now())
        } else {
            SubscriptionStatus.Unknown
        }
        subPill.isVisible = status is SubscriptionStatus.Active
        if (status is SubscriptionStatus.Active) {
            b.wgkTvSubLabel?.text = getString(R.string.wgk_subscription_until, requireContext().formatSubscriptionDay(status.until))
        }
    }

    /**
     * The network pill: what the TV is on, and the Wi-Fi's name when Android
     * gives it out (it does only with the location permission granted, which
     * this app does not ask for on a TV, so "Wi-Fi" alone is the usual case).
     *
     * While the tunnel is up the default network is the VPN, so the physical one
     * is looked for among all of them, a wire before a radio, as Android itself
     * prefers when both are up.
     */
    private fun renderTvNetworkPill(b: TunnelListFragmentBinding) {
        val label = b.wgkTvNetLabel ?: return
        val context = context ?: return
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        @Suppress("DEPRECATION") // allNetworks: the default network is the tunnel itself.
        val physical = cm.allNetworks.mapNotNull { cm.getNetworkCapabilities(it) }
            .filter {
                it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            }
        val (icon, text) = when {
            physical.any { it.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) } ->
                R.drawable.ic_tv_ethernet to getString(R.string.wgk_tv_net_ethernet)
            physical.any { it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) } ->
                R.drawable.ic_tv_wifi to wifiLabel(context)
            physical.any { it.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) } ->
                R.drawable.ic_status_antenna to getString(R.string.wgk_tv_net_mobile)
            else -> R.drawable.ic_tv_wifi to getString(R.string.wgk_tv_net_none)
        }
        b.wgkTvNetIcon?.setImageResource(icon)
        label.text = text
    }

    private fun wifiLabel(context: Context): String {
        val wifi = getString(R.string.wgk_tv_net_wifi)
        val wm = context.applicationContext.getSystemService(WifiManager::class.java) ?: return wifi
        @Suppress("DEPRECATION") // connectionInfo: the replacement needs a network callback for one name.
        val ssid = wm.connectionInfo?.ssid?.removeSurrounding("\"").orEmpty()
        return if (ssid.isBlank() || ssid == WifiManager.UNKNOWN_SSID) wifi
        else getString(R.string.wgk_tv_net_named, wifi, ssid)
    }

    companion object {
        private const val TAG = "WireGuard/TunnelListFragment"

        /**
         * Set by the TV settings screen's "Refresh now", cleared by the next
         * onResume, which runs the refresh. Process memory only: a refresh asked
         * for by a screen that did not survive the process is not owed.
         */
        @Volatile
        private var refreshOnResume = false

        fun requestConfigRefresh() {
            refreshOnResume = true
        }

        /**
         * This version's first fetch of the config was tried in this process
         * ([AutoRefreshPolicy]): once per launch, not at every return to the screen.
         */
        @Volatile
        private var newVersionRefreshTried = false

        private const val TAG_SPLIT_WIZARD = "split_wizard"

        /** Cross-fade of the whole connect control on a state change. Long enough
         *  to read as a transition, short enough that the tap that caused it still
         *  feels answered immediately. */
        private const val BUTTON_FADE_MS = 180L
    }
}

private fun lerp(a: Float, b: Float, f: Float) = a + (b - a) * f
