/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.model

import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import androidx.databinding.Observable
import androidx.databinding.ObservableList
import com.wireguard.android.Application
import com.wireguard.android.backend.TurnBackend
import com.wireguard.android.BR
import com.wireguard.android.backend.Tunnel
import com.wireguard.android.fragment.TunnelFailure
import com.wireguard.android.fragment.TunnelState
import com.wireguard.android.fragment.TunnelStatePolicy
import com.wireguard.android.fragment.SilentNetwork
import com.wireguard.android.fragment.TunnelUiState
import com.wireguard.android.turn.PhysicalNetworkChoice
import com.wireguard.android.util.ScreenStateMonitor
import com.wireguard.android.util.applicationScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull


/**
 * Single source of truth for the user-facing tunnel state (Connecting / Handshake /
 * Connected / Reconnecting / WaitingForNetwork / NetworkSilent / Failed). Lives in the Application scope so both the
 * fragment ViewModel and the home-screen widget can subscribe to the same state.
 *
 * The tracker watches the named tunnel; whenever [Tunnel.State.UP] it runs a stats
 * poll loop and derives the UI state from the last handshake timestamp. A one-shot
 * haptic fires on the transition into [TunnelState.Connected] so the widget feels
 * the same as the app on a successful connect.
 */
class TunnelStateTracker(private val context: Context) {

    private val _uiState = MutableStateFlow(TunnelUiState())
    val uiState: StateFlow<TunnelUiState> = _uiState.asStateFlow()

    private var trackedTunnel: ObservableTunnel? = null
    private var pollingJob: Job? = null
    private var firstHandshakeMs = 0L
    private var firstHandshakeElapsedMs = 0L
    private var pollingStartedMs = 0L
    private var lastEmittedState: TunnelState = TunnelState.Disconnected

    /**
     * A terminal failure that outlives the tunnel it killed. The teardown that
     * follows [signalFatalFailure] flips the tunnel to DOWN, and every idle path
     * here would otherwise emit a plain Disconnected over the reason a moment
     * after showing it — leaving the user with a screen that says nothing
     * happened. It is cleared by the next user-initiated connect or disconnect.
     */
    @Volatile private var pendingFailure: TunnelFailure? = null

    /** Cuts the wait between two polls short ([pollNow]). */
    private val wake = Channel<Unit>(Channel.CONFLATED)

    private val tunnelStateCallback = object : Observable.OnPropertyChangedCallback() {
        override fun onPropertyChanged(sender: Observable, propertyId: Int) {
            if (sender != trackedTunnel) {
                sender.removeOnPropertyChangedCallback(this)
                return
            }
            if (propertyId != 0 && propertyId != BR.state) return
            syncWithTunnel()
        }
    }

    private val listCallback = object : ObservableList.OnListChangedCallback<ObservableList<ObservableTunnel>>() {
        override fun onChanged(sender: ObservableList<ObservableTunnel>) = retrack(sender)
        override fun onItemRangeChanged(sender: ObservableList<ObservableTunnel>, p: Int, c: Int) = retrack(sender)
        override fun onItemRangeInserted(sender: ObservableList<ObservableTunnel>, p: Int, c: Int) = retrack(sender)
        override fun onItemRangeMoved(sender: ObservableList<ObservableTunnel>, f: Int, t: Int, c: Int) = retrack(sender)
        override fun onItemRangeRemoved(sender: ObservableList<ObservableTunnel>, p: Int, c: Int) = retrack(sender)
    }

    fun attach() {
        applicationScope.launch {
            val tunnels = Application.getTunnelManager().getTunnels()
            tunnels.addOnListChangedCallback(listCallback)
            retrack(tunnels)
        }
    }

    /** Immediately reflect a user-initiated connect tap before tunnel.state has changed. */
    fun signalUserConnect() {
        pendingFailure = null
        if (_uiState.value.state != TunnelState.Connecting) {
            emit(_uiState.value.copy(state = TunnelState.Connecting, failure = null))
        }
    }

    /** Immediately reflect a user-initiated disconnect, stopping polling and resetting counters. */
    fun signalUserDisconnect() {
        pendingFailure = null
        stopPolling()
        emit(idleState())
    }

    /**
     * Records a session that no retry can save, as reported by the native TURN
     * layer (every worker gave up) or by the proxy's own restart loop. Shows the
     * reason at once and makes it stick through the teardown that follows.
     */
    fun signalFatalFailure(failure: TunnelFailure) {
        pendingFailure = failure
        emit(_uiState.value.copy(state = TunnelState.Failed, failure = failure))
    }

    /**
     * The state to fall back to whenever the tunnel is not up: Disconnected, or
     * the terminal failure that took it down if one was reported.
     */
    private fun idleState(): TunnelUiState {
        val failure = pendingFailure
        return TunnelUiState(
            state = if (failure != null) TunnelState.Failed else TunnelState.Disconnected,
            failure = failure,
            configLoadedAt = _uiState.value.configLoadedAt,
        )
    }

    /**
     * Polls now instead of at the next tick: something the state is derived
     * from changed outside the stats — a VLESS connect's probe passed
     * ([TunnelManager.xrayProven]), and the screen must not wait up to
     * [POLL_INTERVAL_MS] to say Connected. Nothing when not polling.
     */
    fun pollNow() {
        wake.trySend(Unit)
    }

    fun setConfigLoadedAt(ts: Long) {
        emit(_uiState.value.copy(configLoadedAt = ts))
    }

    fun currentConfigLoadedAt(): Long = _uiState.value.configLoadedAt

    private fun retrack(tunnels: ObservableList<ObservableTunnel>) {
        val newTunnel = tunnels.firstOrNull { it.name == TunnelManager.PRIMARY_TUNNEL_NAME }
        if (newTunnel != trackedTunnel) {
            trackedTunnel?.removeOnPropertyChangedCallback(tunnelStateCallback)
            trackedTunnel = newTunnel
            trackedTunnel?.addOnPropertyChangedCallback(tunnelStateCallback)
        }
        syncWithTunnel()
    }

    private fun syncWithTunnel() {
        val tunnel = trackedTunnel
        if (tunnel == null || tunnel.state != Tunnel.State.UP) {
            // Tunnel was deleted, never imported, or just turned DOWN.
            if (pollingJob?.isActive == true || _uiState.value != idleState()) {
                stopPolling()
                emit(idleState())
            }
            return
        }
        if (pollingJob?.isActive == true) return
        startPolling(tunnel)
    }

    private fun startPolling(tunnel: ObservableTunnel) {
        stopPolling()
        // A tunnel that is up again starts a fresh session, whoever asked for it
        // (the button clears this itself, the widget and the tile do not).
        pendingFailure = null
        firstHandshakeMs = 0L
        pollingStartedMs = System.currentTimeMillis()
        // A wake left from an earlier session is not this one's.
        wake.tryReceive()

        pollingJob = applicationScope.launch(Dispatchers.IO) {
            while (isActive) {
                // Screen off → no UI surface is looking (the widget included, and a
                // state change while parked is re-rendered by the first poll after
                // wake). Park instead of a JNI stats call every 3 s all night. This
                // is display-only: the tunnel, keepalives and the handshake watchdog
                // are untouched. Resumes (and polls immediately) when the screen
                // turns on; a tunnel-down while parked cancels this job as usual.
                ScreenStateMonitor.screenOn.first { it }
                if (tunnel.state != Tunnel.State.UP) {
                    emit(idleState())
                    break
                }
                try {
                    val stats = tunnel.getStatisticsAsync()
                    val lastHandshakeMs = stats.peers()
                        .mapNotNull { stats.peer(it)?.latestHandshakeEpochMillis }
                        .maxOrNull() ?: 0L
                    val rx = stats.totalRx()
                    val tx = stats.totalTx()
                    val now = System.currentTimeMillis()
                    val turn = Application.getTurnProxyManager()
                    val manager = Application.getTunnelManager()
                    val xray = manager.xraySession
                    // Both only for the tunnel the proxy is running for; -1 otherwise,
                    // and from the proxy itself when it is not running. Never for the
                    // VLESS (Xray) session, which has no proxy: its state is the
                    // synthetic handshake (GoBackend, XrayStatistics) and the probe.
                    val ours = turn.activeTunnel == tunnel.name && !xray
                    val witness = when {
                        !xray -> TunnelStatePolicy.Witness.HANDSHAKE
                        manager.xrayProven -> TunnelStatePolicy.Witness.PROBE_PASSED
                        else -> TunnelStatePolicy.Witness.PROBE_PENDING
                    }
                    val newState = TunnelStatePolicy.derive(
                        nowMs = now,
                        pollingStartedMs = pollingStartedMs,
                        lastHandshakeMs = lastHandshakeMs,
                        firstHandshakeSeenMs = firstHandshakeMs,
                        hasNetwork = turn.hasPhysicalNetwork,
                        readyStreams = if (ours) turn.readyStreams() else -1,
                        silentSeconds = if (ours) TurnBackend.wgTurnPathSilentSeconds() else -1,
                        witness = witness,
                    )
                    // Which network is quiet, asked only when one is.
                    val silentNetwork = if (newState != TunnelState.NetworkSilent) SilentNetwork.Other
                    else when (turn.physicalNetworkTransport) {
                        PhysicalNetworkChoice.Transport.CELLULAR -> SilentNetwork.Mobile
                        PhysicalNetworkChoice.Transport.WIFI -> SilentNetwork.WiFi
                        PhysicalNetworkChoice.Transport.OTHER -> SilentNetwork.Other
                    }
                    // A VLESS session's synthetic handshake is no session yet: its
                    // clock starts when the probe passed, not when Xray started.
                    if (lastHandshakeMs != 0L && firstHandshakeMs == 0L &&
                        witness != TunnelStatePolicy.Witness.PROBE_PENDING) {
                        firstHandshakeMs = now
                        firstHandshakeElapsedMs = SystemClock.elapsedRealtime()
                    }
                    // Publish the origin, not a ticking counter: elapsed time alone
                    // must not wake every state subscriber or require a stats poll.
                    emit(_uiState.value.copy(
                        state = newState,
                        sessionStartedAtElapsedMs = firstHandshakeElapsedMs,
                        rxBytes = rx,
                        txBytes = tx,
                        failure = null,
                        silentNetwork = silentNetwork,
                    ))
                } catch (_: Exception) {
                    // Backend transient error — keep polling.
                }
                withTimeoutOrNull(POLL_INTERVAL_MS) { wake.receive() }
            }
        }
    }

    private fun stopPolling() {
        pollingJob?.cancel(); pollingJob = null
        firstHandshakeMs = 0L
        firstHandshakeElapsedMs = 0L
        pollingStartedMs = 0L
    }

    private fun emit(next: TunnelUiState) {
        val prev = lastEmittedState
        _uiState.value = next
        lastEmittedState = next.state
        // The haptic marks a connect, not every recovery: with the transport's own
        // state on the screen, a Wi-Fi blip now passes through Reconnecting and
        // back, and the phone must not buzz for each.
        if (next.state == TunnelState.Connected &&
            (prev == TunnelState.Connecting || prev == TunnelState.Handshake)) {
            vibrateOnce()
        }
    }

    private fun vibrateOnce() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val vm = context.getSystemService(VibratorManager::class.java)
                vm?.defaultVibrator?.vibrate(VibrationEffect.createOneShot(80, VibrationEffect.DEFAULT_AMPLITUDE))
            } else {
                @Suppress("DEPRECATION")
                val vibrator = context.getSystemService(Vibrator::class.java)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    vibrator?.vibrate(VibrationEffect.createOneShot(80, VibrationEffect.DEFAULT_AMPLITUDE))
                } else {
                    @Suppress("DEPRECATION")
                    vibrator?.vibrate(80)
                }
            }
        } catch (_: Throwable) {
            // No vibrator / permission denied — silently ignore.
        }
    }

    companion object {
        /**
         * Screen on only (the loop parks while it is off). 3 s as the Happ client
         * polls Xray's stats (2026-12-13, the user; it was 2 s): a counter on the
         * screen needs no more, and a change of state that cannot wait asks for a
         * poll at once ([pollNow]).
         */
        private const val POLL_INTERVAL_MS = 3_000L
    }
}
