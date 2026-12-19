/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.model

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.util.Log
import android.widget.Toast
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.databinding.BaseObservable
import androidx.databinding.Bindable
import com.wireguard.android.Application.Companion.get
import com.wireguard.android.Application.Companion.getBackend
import com.wireguard.android.Application.Companion.getTunnelManager
import com.wireguard.android.Application.Companion.getTetherManager
import com.wireguard.android.Application.Companion.getTunnelStateTracker
import com.wireguard.android.Application.Companion.getTurnProxyManager
import com.wireguard.android.BR
import com.wireguard.android.R
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Statistics
import com.wireguard.android.backend.Tunnel
import com.wireguard.android.backend.TurnBackend
import com.wireguard.android.backend.XrayLaunch
import com.wireguard.android.configStore.ConfigStore
import com.wireguard.android.databinding.ObservableSortedKeyedArrayList
import com.wireguard.android.fragment.TunnelFailure
import com.wireguard.android.turn.DnsModeFailed
import com.wireguard.android.turn.DnsOffer
import com.wireguard.android.turn.ExpertOverrides
import com.wireguard.android.turn.ExpertSettings
import com.wireguard.android.turn.RelaysUnanswered
import com.wireguard.android.turn.TurnConfigProcessor
import com.wireguard.android.turn.TurnProxyManager
import com.wireguard.android.turn.TurnSettings
import com.wireguard.android.turn.TurnSettingsStore
import com.wireguard.android.turn.VkAccount
import com.wireguard.android.util.ErrorMessages
import com.wireguard.android.util.ScreenStateMonitor
import com.wireguard.android.util.UserKnobs
import com.wireguard.android.util.applicationScope
import com.wireguard.android.xray.DirectCheck
import com.wireguard.android.xray.ProtocolChoice
import com.wireguard.android.xray.XrayConnect
import com.wireguard.android.xray.XrayFailure
import com.wireguard.android.xray.XrayRouting
import com.wireguard.android.xray.XrayStatus
import com.wireguard.config.Config
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ConcurrentHashMap

/**
 * Maintains and mediates changes to the set of available WireGuard tunnels,
 */
class TunnelManager(
    private val configStore: ConfigStore,
    private val turnSettingsStore: TurnSettingsStore,
) : BaseObservable() {
    private val tunnels = CompletableDeferred<ObservableSortedKeyedArrayList<String, ObservableTunnel>>()
    private val context: Context = get()

    private fun getExpertSettings() = ExpertSettings.getInstance(context)
    private val tunnelMap: ObservableSortedKeyedArrayList<String, ObservableTunnel> = ObservableSortedKeyedArrayList(TunnelComparator)
    private var haveLoaded = false

    // Per-tunnel background watchdog jobs. A watchdog tears the tunnel down if it
    // stays UP without a working WireGuard handshake (mid-session DPI/network death).
    private val handshakeWatchdogs = ConcurrentHashMap<String, Job>()

    // Serializes the whole connect/disconnect path. tunnel.state is only updated at
    // the very end, so a request arriving during the ~25s handshake window used to
    // see a stale DOWN and run a second full connect — restarting TURN under the
    // first attempt's feet (widget/tile TOGGLE, AlwaysOn restoreState).
    private val stateMutex = Mutex()

    /** Name of the tunnel whose connect is currently in flight, or null. */
    @Volatile private var connectInFlight: String? = null

    /** A connect, or a VLESS server switch, is under way ([connectInFlight]). */
    val connectBusy: Boolean get() = connectInFlight != null

    /**
     * How many user-requested connects are outstanding — queued on [stateMutex] as well
     * as in flight. An automatic restore is not counted: it never paints Connecting, so
     * the user is looking at a disconnected tunnel and their tap means "connect".
     */
    private var userConnects = 0

    /**
     * Bumped by every stop request. A connect that queued before the bump is stale by the
     * time it reaches the lock and drops itself instead of running. Global rather than
     * per-tunnel, like [connectInFlight] and [abortConnect] beside it — this client ships
     * a single tunnel.
     */
    private var stopGeneration = 0

    // The system started the service as the always-on VPN before the tunnel list
    // was loaded (restoreState); on the main thread, like haveLoaded.
    private var alwaysOnPending = false

    // Restores under way, on the main thread too. The last one to finish stops the
    // service if nothing came up (stopIdleVpnService): one that declines while
    // another is still bringing the tunnel up — the boot broadcast's and the
    // always-on start's, side by side — must not stop the service under it.
    private var restoresInFlight = 0

    /** Set when a queued request wants the in-flight connect to stop waiting. */
    @Volatile private var abortConnect = false

    /**
     * The tunnel is a VLESS one, run by Xray-core ([XrayConnect]; chosen on the
     * main screen, xray.ProtocolChoice): from the start of such a connect until
     * the tunnel is down again or the connect failed. Everything TURN — the
     * proxy, its stop, the watchdog's rebuilds, DnsOffer — stays out of such a
     * session: there is no proxy to start, stop or rebuild, and a failure of
     * Xray says nothing about VK's relays.
     */
    @Volatile var xraySession: Boolean = false
        private set

    /**
     * The VLESS session's path is proven: the connect's probe got through, or a
     * restore (which has no probe) came up with Xray running. What the state
     * tracker shows Connected on instead of WireGuard's timed handshake stage
     * (TunnelStatePolicy.Witness). False whenever [xraySession] is.
     */
    @Volatile var xrayProven: Boolean = false
        private set

    /** Marks the VLESS session proven and has the screen say so at once. */
    private fun markXrayProven() {
        xrayProven = true
        getTunnelStateTracker().pollNow()
    }

    /**
     * What a VLESS connect that is up does after the proof: books its copy of
     * the subscription ([proven]: as good, else as it was, XrayConnect) and,
     * when it ran on the saved copy, fetches the fresh one in the background
     * — through the tunnel; never restarts it.
     */
    private suspend fun afterXrayUp(plan: XrayConnect.Plan, prepared: XrayConnect.Prepared, proven: Boolean) {
        withContext(Dispatchers.IO) {
            if (proven) XrayConnect.noteProven(context, prepared) else XrayConnect.noteUndecided(context, prepared)
        }
        if (prepared.refreshAfterConnect)
            applicationScope.launch(Dispatchers.IO) { XrayConnect.refreshAfterConnect(context, plan) }
    }

    /** What [switchXrayServer] came to. */
    sealed interface ServerSwitch {
        /** The new server runs and the probe got through it. */
        data object Switched : ServerSwitch

        /** The new server did not start or did not answer; the previous one runs again. [message]: for the screen. */
        data class KeptPrevious(val message: String) : ServerSwitch

        /** Neither runs: the tunnel was brought down. [message]: for the screen. */
        data class Down(val message: String) : ServerSwitch

        /** A disconnect came in during the switch and goes on. */
        data object Aborted : ServerSwitch

        /** No settled VLESS session to switch (it ended, or another transition got in first); nothing changed. */
        data object NotNow : ServerSwitch
    }

    /**
     * Runs the VLESS server [name] in the session that is up, without taking
     * the VPN down (2026-12-13, the user: "vless можно сменить сервер без
     * отключения, это же дешево"; GoBackend.switchXray restarts Xray on the
     * same TUN). Serialised with connects and stops on [stateMutex]; while it
     * runs it counts as a connect in flight, so a disconnect cuts its probe
     * short, and the screen says "Handshake…" until the new server answered
     * through the tunnel ([xrayProven] false), as after a connect.
     *
     * The choice is stored first: [XrayConnect.prepareSwitch] reads it like a
     * connect does. If the new server is refused or does not answer within the
     * connect's probe time, the previous one runs again and the choice goes
     * back: the user keeps a working tunnel rather than a broken one. Only if
     * the previous one does not start again either does the tunnel go down —
     * with the choice back as well. A disconnect during the switch leaves the
     * new choice: the user made it, and nothing showed it wrong.
     */
    suspend fun switchXrayServer(name: String): ServerSwitch = withContext(Dispatchers.Main.immediate) {
        val tunnel = primaryTunnelOrNull() ?: return@withContext ServerSwitch.NotNow
        val generation = stopGeneration
        stateMutex.withLock {
            if (stopGeneration != generation || !xraySession || !xrayProven || tunnel.state != Tunnel.State.UP)
                return@withLock ServerSwitch.NotNow
            val backend = getBackend() as? GoBackend ?: return@withLock ServerSwitch.NotNow
            val previousLaunch = backend.xrayLaunch ?: return@withLock ServerSwitch.NotNow
            connectInFlight = tunnel.name
            abortConnect = false
            try {
                switchXrayServerLocked(tunnel, backend, name, previousLaunch)
            } finally {
                connectInFlight = null
                if (pendingInstalledPackages.isNotEmpty()) scheduleSplitTunnelReapply()
            }
        }
    }

    private suspend fun switchXrayServerLocked(
        tunnel: ObservableTunnel,
        backend: GoBackend,
        name: String,
        previousLaunch: XrayLaunch,
    ): ServerSwitch {
        val plan = withContext(Dispatchers.IO) { XrayConnect.plan(context) } ?: return ServerSwitch.NotNow
        val previousName = ProtocolChoice.server(context)
        val keepPrevious = { ProtocolChoice.restoreServer(context, previousName) }
        ProtocolChoice.chooseServer(context, name)
        xrayProven = false
        getTunnelStateTracker().pollNow()
        Log.i(TAG, "VLESS: switching to \"$name\" in the running session of ${tunnel.name}")
        val built = try {
            withContext(Dispatchers.IO) { XrayConnect.prepareSwitch(context, plan) { abortConnect } }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // Nothing was stopped: the previous server still runs.
            if (e !is XrayFailure) Log.w(TAG, "VLESS: preparing the switch failed: ${e.javaClass.simpleName}")
            keepPrevious()
            markXrayProven()
            return ServerSwitch.KeptPrevious(
                (e as? XrayFailure)?.message ?: context.getString(R.string.wgk_vless_failed_unusable),
            )
        }
        if (abortConnect) {
            markXrayProven()
            return ServerSwitch.Aborted
        }
        val switched = try {
            withContext(Dispatchers.IO) { backend.switchXray(built.launch) }
        } catch (e: Exception) {
            Log.w(TAG, "VLESS: the switch failed: ${e.javaClass.simpleName}")
            GoBackend.XraySwitch.NOTHING_RUNS
        }
        when (switched) {
            GoBackend.XraySwitch.SWITCHED -> Unit
            GoBackend.XraySwitch.KEPT_PREVIOUS -> {
                keepPrevious()
                markXrayProven()
                return ServerSwitch.KeptPrevious(context.getString(R.string.wgk_vless_switch_refused, name))
            }
            GoBackend.XraySwitch.NOTHING_RUNS -> {
                // The next connect, from the tile or the widget too, must not go
                // to the server that just took the tunnel down.
                keepPrevious()
                return downAfterSwitch(tunnel)
            }
            GoBackend.XraySwitch.NOT_UP -> {
                keepPrevious()
                return ServerSwitch.NotNow
            }
        }
        // As at a connect: a merged profile Xray refused is skipped from now on.
        val routingKey = built.routingKey
        if (built.launch.isFallbackTaken && routingKey != null)
            withContext(Dispatchers.IO) { XrayRouting.noteRefused(context, routingKey) }
        val probe = withContext(Dispatchers.IO) {
            XrayConnect.probe(plan.knobs.probeUrl, { abortConnect }) { getBackend().getState(tunnel) == Tunnel.State.UP }
        }
        return when (probe) {
            is XrayConnect.Probe.Ok -> {
                Log.i(TAG, "VLESS: \"$name\" answered HTTP ${probe.code} through the tunnel after ${probe.afterMs} ms")
                markXrayProven()
                ServerSwitch.Switched
            }
            XrayConnect.Probe.Aborted -> ServerSwitch.Aborted
            // The tunnel went down under the probe (the VPN revoked, the service
            // destroyed): the session is over, and nothing else ends it — the
            // teardown that follows finds the tunnel down already and returns
            // early. Left set, xraySession kept the protocol switch and the
            // server row locked with no VPN up, until the next connect.
            XrayConnect.Probe.Down -> {
                keepPrevious()
                downAfterSwitch(tunnel)
            }
            is XrayConnect.Probe.Failed -> {
                Log.w(TAG, "VLESS: nothing through \"$name\" within ${XrayConnect.PROBE_TIMEOUT_MS} ms " +
                    "(${probe.lastProblem}) — back to the previous server")
                val back = try {
                    withContext(Dispatchers.IO) { backend.switchXray(previousLaunch) }
                } catch (e: Exception) {
                    Log.w(TAG, "VLESS: the way back failed: ${e.javaClass.simpleName}")
                    GoBackend.XraySwitch.NOTHING_RUNS
                }
                if (back == GoBackend.XraySwitch.SWITCHED) {
                    keepPrevious()
                    markXrayProven()
                    ServerSwitch.KeptPrevious(context.getString(
                        R.string.wgk_vless_switch_no_answer, name, (XrayConnect.PROBE_TIMEOUT_MS / 1000).toInt(),
                    ))
                } else {
                    keepPrevious()
                    downAfterSwitch(tunnel)
                }
            }
        }
    }

    /** A switch left nothing running: the tunnel goes down as after a failed connect. */
    private suspend fun downAfterSwitch(tunnel: ObservableTunnel): ServerSwitch {
        Log.w(TAG, "VLESS: no server runs after the switch — bringing ${tunnel.name} down")
        UserKnobs.setRunningTunnels(runningTunnelNamesExcluding(tunnel.name))
        val state = try {
            withContext(Dispatchers.IO) { getBackend().setState(tunnel, Tunnel.State.DOWN, null) }
        } catch (e: Exception) {
            Log.w(TAG, "VLESS: teardown after the switch failed: ${e.javaClass.simpleName}")
            withContext(Dispatchers.IO) { getBackend().getState(tunnel) }
        }
        withContext(NonCancellable) {
            if (state != Tunnel.State.UP) {
                (getBackend() as? GoBackend)?.setXrayLaunch(null)
                xraySession = false
                xrayProven = false
                cancelHandshakeWatchdog(tunnel.name)
            }
            tunnel.onStateChanged(state)
            saveState()
        }
        return ServerSwitch.Down(context.getString(R.string.wgk_vless_switch_down))
    }

    private fun addToList(name: String, config: Config?, state: Tunnel.State): ObservableTunnel {
        val tunnel = ObservableTunnel(this, name, config, state)
        var turnSettings = turnSettingsStore.load(name)
        if (turnSettings == null && config != null) {
            turnSettings = TurnConfigProcessor.extractTurnSettings(config)
            if (turnSettings != null) {
                turnSettingsStore.save(name, turnSettings)
            }
        }
        tunnel.onTurnSettingsChanged(turnSettings)
        tunnelMap.add(tunnel)
        return tunnel
    }

    suspend fun getTunnels(): ObservableSortedKeyedArrayList<String, ObservableTunnel> = tunnels.await()

    /**
     * The tunnel this client acts on from everywhere but the main screen: the tile, the
     * widget, the state tracker and internet sharing. It is the one shipped under
     * [PRIMARY_TUNNEL_NAME]; the last one that reached UP is the fallback for a config
     * imported under some other name. Suspends until the list is loaded.
     */
    suspend fun primaryTunnel(): ObservableTunnel? {
        getTunnels()
        return primaryTunnelOrNull()
    }

    /**
     * [primaryTunnel] for callers that cannot suspend — the QS tile renders its label from
     * the main thread. Null until [onTunnelsLoaded] has filled the map.
     */
    fun primaryTunnelOrNull(): ObservableTunnel? = tunnelMap[PRIMARY_TUNNEL_NAME] ?: lastUsedTunnel

    /**
     * Whether our WireGuard tunnel is up or being raised: the backend runs one —
     * from the moment the VPN interface is established, through the handshake
     * wait and the watchdog's rebuilds, while [ObservableTunnel.state] only turns
     * UP at the end of the connect — or a connect is in flight. The API client
     * never starts the DNS tunnel then (DnsTunnelFallback, 2026-12-03). Read
     * without [stateMutex], from any thread: a transition running at that moment
     * may be seen from either side.
     */
    suspend fun tunnelUpOrRising(): Boolean =
        connectInFlight != null || withContext(Dispatchers.IO) { getBackend().runningTunnelNames }.isNotEmpty()

    suspend fun create(
        name: String,
        config: Config?,
        turnSettings: TurnSettings? = null,
    ): ObservableTunnel = withContext(Dispatchers.Main.immediate) {
        if (Tunnel.isNameInvalid(name))
            throw IllegalArgumentException(context.getString(R.string.tunnel_error_invalid_name))
        if (tunnelMap.containsKey(name))
            throw IllegalArgumentException(context.getString(R.string.tunnel_error_already_exists, name))
        
        val configWithTurn = TurnConfigProcessor.injectTurnSettings(config!!, turnSettings)
        val savedConfig = withContext(Dispatchers.IO) { configStore.create(name, configWithTurn) }
        withContext(Dispatchers.IO) { turnSettingsStore.save(name, turnSettings) }
        addToList(name, savedConfig, Tunnel.State.DOWN)
    }

    suspend fun delete(tunnel: ObservableTunnel) = withContext(Dispatchers.Main.immediate) {
        val originalState = tunnel.state
        val wasLastUsed = tunnel == lastUsedTunnel
        // Make sure nothing touches the tunnel.
        if (wasLastUsed)
            lastUsedTunnel = null
        tunnelMap.remove(tunnel)
        try {
            if (originalState == Tunnel.State.UP)
                withContext(Dispatchers.IO) { getBackend().setState(tunnel, Tunnel.State.DOWN, null) }
            try {
                withContext(Dispatchers.IO) {
                    configStore.delete(tunnel.name)
                    turnSettingsStore.delete(tunnel.name)
                }
            } catch (e: Throwable) {
                if (originalState == Tunnel.State.UP)
                    withContext(Dispatchers.IO) { getBackend().setState(tunnel, Tunnel.State.UP, tunnel.config) }
                throw e
            }
        } catch (e: Throwable) {
            // Failure, put the tunnel back.
            tunnelMap.add(tunnel)
            if (wasLastUsed)
                lastUsedTunnel = tunnel
            throw e
        }
    }

    @get:Bindable
    var lastUsedTunnel: ObservableTunnel? = null
        private set(value) {
            if (value == field) return
            field = value
            notifyPropertyChanged(BR.lastUsedTunnel)
            applicationScope.launch { UserKnobs.setLastUsedTunnel(value?.name) }
        }

    suspend fun getTunnelConfig(tunnel: ObservableTunnel): Config = withContext(Dispatchers.Main.immediate) {
        val config = withContext(Dispatchers.IO) { configStore.load(tunnel.name) }
        val extractedTurn = TurnConfigProcessor.extractTurnSettings(config)
        if (extractedTurn != null) {
            withContext(Dispatchers.IO) {
                turnSettingsStore.save(tunnel.name, extractedTurn)
            }
            tunnel.onTurnSettingsChanged(extractedTurn)
        }
        tunnel.onConfigChanged(config)!!
    }

    fun onCreate() {
        applicationScope.launch {
            try {
                onTunnelsLoaded(
                    withContext(Dispatchers.IO) { configStore.enumerate() },
                    withContext(Dispatchers.IO) { getBackend().runningTunnelNames },
                )
            } catch (e: Throwable) {
                Log.e(TAG, Log.getStackTraceString(e))
            }
        }
        registerPackageInstallReceiver()
        // Every unlock of the device lets the native TURN streams check on their
        // relays (see TurnProxyManager.onUserPresent).
        applicationScope.launch {
            ScreenStateMonitor.userPresent.collect { getTurnProxyManager().onUserPresent() }
        }
        // The screen going off or on widens or narrows their keepalive grid
        // (see TurnProxyManager.onEconomyChanged).
        applicationScope.launch {
            ScreenStateMonitor.screenOn.collect { getTurnProxyManager().onEconomyChanged() }
        }
    }

    // ── Split tunneling vs. newly installed apps ───────────────────────────────
    //
    // The per-app rules are baked into the VPN interface by VpnService.Builder at
    // establish() time and cannot be changed on a live interface. An app installed
    // afterwards is therefore absent from those rules, which breaks "only these apps"
    // mode: everything outside the include list is disallowed by enumerating the
    // installed packages (see GoBackend), so a package that did not exist at connect
    // time is not disallowed and its traffic silently goes through the tunnel.
    // The only fix is to re-establish the interface, which is what this does.

    /** Packages installed since the last re-apply, drained by [reapplySplitTunnel]. */
    private val pendingInstalledPackages = mutableSetOf<String>()

    /** Debounce for [pendingInstalledPackages]; a device restore installs apps in bulk. */
    private var splitTunnelReapplyJob: Job? = null

    private fun registerPackageInstallReceiver() {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent) {
                // An update keeps both the package name and the UID, so the rules of a
                // running tunnel still apply — only genuinely new packages matter here.
                if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
                val packageName = intent.data?.schemeSpecificPart ?: return
                if (packageName == context.packageName) return
                onPackageInstalled(packageName)
            }
        }
        val filter = IntentFilter(Intent.ACTION_PACKAGE_ADDED).apply { addDataScheme("package") }
        ContextCompat.registerReceiver(
            context.applicationContext, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    private fun onPackageInstalled(packageName: String) {
        pendingInstalledPackages.add(packageName)
        scheduleSplitTunnelReapply()
    }

    private fun scheduleSplitTunnelReapply() {
        splitTunnelReapplyJob?.cancel()
        splitTunnelReapplyJob = applicationScope.launch {
            delay(PACKAGE_INSTALL_DEBOUNCE_MS)
            try {
                reapplySplitTunnel()
            } catch (e: Throwable) {
                Log.e(TAG, Log.getStackTraceString(e))
            }
        }
    }

    private suspend fun reapplySplitTunnel() = withContext(Dispatchers.Main.immediate) {
        // Keep the packages queued while a connect is in flight. Its VpnService
        // rules may already have been built, and the connect completion path below
        // schedules this work again once it is safe to bounce the interface.
        if (connectInFlight != null) return@withContext
        val installed = pendingInstalledPackages.toSet()
        pendingInstalledPackages.clear()
        if (installed.isEmpty()) return@withContext
        for (tunnel in tunnelMap.filter { it.state == Tunnel.State.UP }) {
            val iface = getTunnelConfig(tunnel).`interface`
            // Include mode: any new package is missing from the disallow list. Exclude
            // mode: only a reinstall of an excluded app matters — same package name, but
            // a new UID that the live interface's rules were never built against.
            val stale = iface.includedApplications.isNotEmpty() ||
                    installed.any { iface.excludedApplications.contains(it) }
            if (!stale) continue
            Log.i(TAG, "Re-applying split tunneling on ${tunnel.name} after install of $installed")
            setTunnelState(tunnel, Tunnel.State.DOWN)
            setTunnelState(tunnel, Tunnel.State.UP)
        }
    }

    private fun onTunnelsLoaded(present: Iterable<String>, running: Collection<String>) {
        for (name in present)
            addToList(name, null, if (running.contains(name)) Tunnel.State.UP else Tunnel.State.DOWN)
        applicationScope.launch {
            val lastUsedName = UserKnobs.lastUsedTunnel.first()
            if (lastUsedName != null)
                lastUsedTunnel = tunnelMap[lastUsedName]
            haveLoaded = true
            // Publish the list before restoring, not after. Upstream completes it last,
            // which is harmless there because restoreState() is a couple of ioctls; here
            // it is a full connect — TURN allocation, a trip to VK for credentials, maybe
            // the whole captcha ladder, then the 25s handshake wait. Everything that
            // resolves a tunnel goes through getTunnels(), so completing last froze the
            // QS tile, the widget and the state tracker for the entire restore: on a cold
            // start the tile's tap parked on getTunnels() and the tile looked dead.
            // The states already in the map come from the backend's own
            // runningTunnelNames, so they are accurate as of now; restoreState() repairs
            // tunnels the backend lost, it is not what makes the list valid.
            tunnels.complete(tunnelMap)
            val systemAlwaysOn = alwaysOnPending
            alwaysOnPending = false
            restoreState(true, systemAlwaysOn)
        }
    }

    private fun refreshTunnelStates() {
        applicationScope.launch {
            try {
                val running = withContext(Dispatchers.IO) { getBackend().runningTunnelNames }
                for (tunnel in tunnelMap)
                    tunnel.onStateChanged(if (running.contains(tunnel.name)) Tunnel.State.UP else Tunnel.State.DOWN)
            } catch (e: Throwable) {
                Log.e(TAG, Log.getStackTraceString(e))
            }
        }
    }

    /**
     * Brings back the tunnels that were up when the process last ran.
     *
     * [systemAlwaysOn]: the system started the service because this app is the
     * always-on VPN (GoBackend: the start intent carries VpnService.SERVICE_INTERFACE). That is the user's choice of this app made in Settings, and
     * it stands even when the running set is empty — after a revoke cleared it
     * (onVpnRevoked), or a disconnect — so the primary tunnel comes up; under
     * lockdown nothing else would give the phone a network.
     */
    suspend fun restoreState(force: Boolean, systemAlwaysOn: Boolean = false) {
        if (!haveLoaded) {
            // A cold always-on start reaches here before the list is loaded; the
            // restore onTunnelsLoaded runs then must still know who started it.
            if (systemAlwaysOn) alwaysOnPending = true
            return
        }
        restoresInFlight++
        try {
            restoreSaved(force, systemAlwaysOn)
        } finally {
            withContext(NonCancellable) {
                if (--restoresInFlight == 0) stopIdleVpnService()
            }
        }
    }

    private suspend fun restoreSaved(force: Boolean, systemAlwaysOn: Boolean) {
        if (!force && !UserKnobs.restoreOnBoot.first())
            return
        val saved = UserKnobs.runningTunnels.first()
        val previouslyRunning =
            if (saved.isEmpty() && systemAlwaysOn) setOfNotNull(primaryTunnelOrNull()?.name) else saved
        if (previouslyRunning.isEmpty()) return
        // Another VPN is the phone's network: the user gave the VPN to another app
        // while this process was gone. A restore would take it back without asking —
        // for an app the user has once consented to, VpnService.prepare() (which the
        // backend calls) silently hands it the VPN, so that is no way to check. And
        // the connect it starts runs TURN before that point: field log 2026-10-12,
        // an hour after another VPN took over, the next process start brought the
        // tunnel up by itself and every socket failed protect() for 78s. The always-on
        // start is the system's own, with no other VPN to displace.
        // Our own tunnel already up (a boot restore after the process-start one) is
        // a VPN too, and would read as someone else's: a restore is a no-op then.
        val oursUp = withContext(Dispatchers.IO) { getBackend().runningTunnelNames }.isNotEmpty()
        if (!systemAlwaysOn && !oursUp && anotherVpnIsActive()) {
            Log.w(TAG, "Not restoring ${previouslyRunning.joinToString()}: another VPN is active")
            UserKnobs.setRunningTunnels(emptySet())
            return
        }
        withContext(Dispatchers.IO) {
            try {
                tunnelMap.filter { previouslyRunning.contains(it.name) }.map { async(Dispatchers.IO + SupervisorJob()) { setTunnelState(it, Tunnel.State.UP, restore = true) } }
                    .awaitAll()
            } catch (e: Throwable) {
                Log.e(TAG, Log.getStackTraceString(e))
            }
        }
    }

    /**
     * Whether the network this app is on is a VPN. Called with no tunnel of ours up,
     * so it is someone else's. Read-only, unlike VpnService.prepare(). Blind to a
     * VPN that leaves this app out of its routes — Android gives the app its
     * physical network then — and in that case the restore goes ahead as before.
     */
    private fun anotherVpnIsActive(): Boolean = try {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val active = cm?.activeNetwork
        active != null && cm.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    } catch (e: Exception) {
        Log.w(TAG, "Could not tell whether another VPN is active: $e")
        false
    }

    /**
     * Stops the VPN service that a restore left running with no tunnel. The
     * system starts it before any restore decides — a sticky restart after the
     * process died, the always-on start — and GoBackend.VpnService.onCreate goes
     * foreground and takes a wakelock, both let go only in onDestroy. So a restore
     * that brought nothing up (another VPN active, nothing saved, no config) left
     * the "VPN service running" notification up and the CPU awake until the app
     * was killed. Since the restore declines a tunnel against another VPN (field
     * log 2026-10-12), a sticky restart under one ended this way (audit 2026-10-16).
     *
     * Under [stateMutex] and only with no connect in flight or asked for, no
     * restore under way and nothing running: a connect starts the service itself
     * and must keep it. A service that is not running makes this a no-op.
     */
    private suspend fun stopIdleVpnService() = withContext(Dispatchers.Main.immediate) {
        if (getBackend() !is GoBackend) return@withContext
        stateMutex.withLock {
            val running = withContext(Dispatchers.IO) { getBackend().runningTunnelNames }
            // Checked after the backend query and with nothing suspending from here
            // to stopService: a tap on the tile or the widget while the query ran
            // has queued a connect by now (codex review).
            if (running.isNotEmpty() || connectInFlight != null || userConnects > 0 || restoresInFlight > 0)
                return@withLock
            if (!get().stopService(Intent(get(), GoBackend.VpnService::class.java)))
                return@withLock
            Log.i(TAG, "Nothing came up — stopped the idle VPN service")
            // The lock is held until onDestroy has run. Before it, GoBackend still
            // hands the retiring service to the next connect (setStateInternal), and
            // its onDestroy then tears that connect's tunnel down.
            val gone = withTimeoutOrNull(SERVICE_STOP_WAIT_MS) {
                while (GoBackend.isServiceRunning()) delay(20)
                true
            } ?: false
            if (!gone)
                Log.w(TAG, "The idle VPN service is still not destroyed after ${SERVICE_STOP_WAIT_MS}ms")
        }
    }

    /**
     * Android took the VPN away (GoBackend.VpnService.onRevoke): another VPN app
     * was turned on, the user disconnected us in system settings, or always-on was
     * switched off. Either way the tunnel must stay down until the user brings it
     * back. The service's teardown marks the tunnel DOWN, but the running set on
     * disk said UP, and the next process start restored it — field logs
     * 2026-09-27/30 and 2026-10-12, where it came up against another VPN.
     *
     * Through setTunnelState, like a user's disconnect: that drops connects and
     * restores queued on [stateMutex] before it, aborts one in flight, and takes
     * down a tunnel a racing restore marked UP after the service was gone. The set
     * is cleared in the same hold of the lock (thenUnderLock): released in between,
     * a connect the user started after the revoke could get in, save its UP, and
     * have it wiped (codex, reproduced with coroutines).
     */
    suspend fun onVpnRevoked() = withContext(Dispatchers.Main.immediate) {
        Log.i(TAG, "VPN revoked by Android — the tunnel will not be restored by itself")
        val clear: suspend () -> Unit = { UserKnobs.setRunningTunnels(emptySet()) }
        val tunnel = primaryTunnelOrNull()
        if (tunnel == null) {
            stateMutex.withLock { clear() }
            return@withContext
        }
        try {
            setTunnelState(tunnel, Tunnel.State.DOWN, thenUnderLock = clear)
        } catch (e: Throwable) {
            Log.w(TAG, "Teardown after the VPN was revoked failed: $e")
        }
    }

    suspend fun saveState() {
        UserKnobs.setRunningTunnels(tunnelMap.filter { it.state == Tunnel.State.UP }.map { it.name }.toSet())
    }

    /** Names of currently-UP tunnels minus [excludedName] — used to persist a "going DOWN" state pre-emptively. */
    private fun runningTunnelNamesExcluding(excludedName: String): Set<String> =
        tunnelMap.filter { it.state == Tunnel.State.UP && it.name != excludedName }
            .map { it.name }.toSet()

    suspend fun setTunnelConfig(
        tunnel: ObservableTunnel,
        config: Config,
        turnSettings: TurnSettings? = null,
        reconnect: Boolean = true,
    ): Config = withContext(Dispatchers.Main.immediate) {
        // When reconnect is false, persist the new config (disk + in-memory) but leave
        // a running tunnel untouched — it applies on the next connect via getConfigAsync.
        val bounce = reconnect && tunnel.state == Tunnel.State.UP
        if (bounce) {
            setTunnelState(tunnel, Tunnel.State.DOWN)
        }

        val configWithTurn = TurnConfigProcessor.injectTurnSettings(config, turnSettings)
        val result = tunnel.onConfigChanged(
            withContext(Dispatchers.IO) {
                configStore.save(tunnel.name, configWithTurn)
                configWithTurn
            },
        )!!
            .also {
                withContext(Dispatchers.IO) {
                    turnSettingsStore.save(tunnel.name, turnSettings)
                    tunnel.onTurnSettingsChanged(turnSettingsStore.load(tunnel.name))
                }
            }
        
        if (bounce) {
            setTunnelState(tunnel, Tunnel.State.UP)
        }

        result
    }

    suspend fun setTunnelName(tunnel: ObservableTunnel, name: String): String = withContext(Dispatchers.Main.immediate) {
        if (Tunnel.isNameInvalid(name))
            throw IllegalArgumentException(context.getString(R.string.tunnel_error_invalid_name))
        if (tunnelMap.containsKey(name)) {
            throw IllegalArgumentException(context.getString(R.string.tunnel_error_already_exists, name))
        }
        val originalState = tunnel.state
        val wasLastUsed = tunnel == lastUsedTunnel
        // Make sure nothing touches the tunnel.
        if (wasLastUsed)
            lastUsedTunnel = null
        tunnelMap.remove(tunnel)
        var throwable: Throwable? = null
        var newName: String? = null
        try {
            if (originalState == Tunnel.State.UP)
                withContext(Dispatchers.IO) { getBackend().setState(tunnel, Tunnel.State.DOWN, null) }
            withContext(Dispatchers.IO) {
                configStore.rename(tunnel.name, name)
                turnSettingsStore.rename(tunnel.name, name)
            }
            newName = tunnel.onNameChanged(name)
            if (originalState == Tunnel.State.UP)
                withContext(Dispatchers.IO) { getBackend().setState(tunnel, Tunnel.State.UP, tunnel.config) }
        } catch (e: Throwable) {
            throwable = e
            // On failure, we don't know what state the tunnel might be in. Fix that.
            getTunnelState(tunnel)
        }
        // Add the tunnel back to the manager, under whatever name it thinks it has.
        tunnelMap.add(tunnel)
        if (wasLastUsed)
            lastUsedTunnel = tunnel
        if (throwable != null)
            throw throwable
        newName!!
    }

    /**
     * What a TOGGLE on [tunnel] resolves to right now.
     *
     * Not the model state: during a connect tunnel.state is still DOWN, so a widget/tile
     * toggle meant as "cancel" would be read as "connect" and start a second attempt. And
     * [userConnects] rather than [connectInFlight], because the request being cancelled
     * may still be queued on [stateMutex] behind an automatic restore, with nothing in
     * flight yet that carries the user's intent.
     *
     * A restore on its own is deliberately not cancellable this way: it never calls
     * signalUserConnect, so the UI reads Disconnected, and on a cold start it runs at the
     * very moment of the tap that revived the process — reading that first tap as "cancel"
     * would kill the connect the user just asked for. So the first tap adopts the restore
     * (queues its own UP behind it, which comes out of setTunnelStateSerialized on the
     * first line if the restore got there), and every tap after that cancels like any
     * other.
     *
     * Public because the tile and the widget paint Connecting/Disconnected before this
     * (slow) work starts, and guessing from tunnel.state alone leaves them claiming
     * "Connecting" on a tap that is actually a cancel.
     */
    fun resolveToggle(tunnel: ObservableTunnel): Tunnel.State = when {
        tunnel.state == Tunnel.State.UP -> Tunnel.State.DOWN
        userConnects > 0 -> Tunnel.State.DOWN
        else -> Tunnel.State.UP
    }

    suspend fun setTunnelState(
        tunnel: ObservableTunnel,
        state: Tunnel.State,
        restore: Boolean = false,
        // Runs under stateMutex right after the transition, whatever its outcome:
        // for a step that must not let another transition in between (onVpnRevoked).
        thenUnderLock: (suspend () -> Unit)? = null,
    ): Tunnel.State = withContext(Dispatchers.Main.immediate) {
        val requested = if (state != Tunnel.State.TOGGLE) state else resolveToggle(tunnel)

        val userConnect = requested == Tunnel.State.UP && !restore
        if (userConnect) userConnects++
        // Snapshot before queueing. Aborting what is in flight is not enough on its own:
        // a connect already queued behind it would take the lock next and start a fresh
        // 25s attempt, so the stop has to invalidate the queue too.
        val generation = stopGeneration

        if (requested == Tunnel.State.DOWN) {
            stopGeneration++
            // Don't make the user wait out a 25s handshake to cancel: tell the in-flight
            // connect to give up and inhibit the TURN auto-restart before queueing.
            if (connectInFlight == tunnel.name) {
                Log.d(TAG, "Disconnect requested during connect — aborting ${tunnel.name}")
                abortConnect = true
                if (!xraySession) getTurnProxyManager().beginUserStop()
            }
        }

        try {
            stateMutex.withLock {
                if (requested == Tunnel.State.UP && stopGeneration != generation) {
                    Log.d(TAG, "Connect for ${tunnel.name} superseded by a stop, dropping it")
                    return@withLock tunnel.state
                }
                if (requested == Tunnel.State.UP) {
                    connectInFlight = tunnel.name
                    abortConnect = false
                }
                try {
                    setTunnelStateSerialized(tunnel, requested, restore)
                } finally {
                    if (requested == Tunnel.State.UP) {
                        connectInFlight = null
                        if (pendingInstalledPackages.isNotEmpty()) {
                            scheduleSplitTunnelReapply()
                        }
                    }
                    if (thenUnderLock != null) withContext(NonCancellable) { thenUnderLock() }
                }
            }
        } finally {
            if (userConnect) userConnects--
        }
    }

    private suspend fun setTunnelStateSerialized(
        tunnel: ObservableTunnel,
        state: Tunnel.State,
        restore: Boolean,
    ): Tunnel.State = withContext(Dispatchers.Main.immediate) {
        if (state == tunnel.state) return@withContext state

        // If we are already UP and someone (like AlwaysOnCallback) requests UP again,
        // double check with backend if it is really running.
        if (state == Tunnel.State.UP && tunnel.state == Tunnel.State.UP) {
            val runningNames = withContext(Dispatchers.IO) { getBackend().runningTunnelNames }
            if (runningNames.contains(tunnel.name)) {
                Log.d(TAG, "Skip redundant UP call for ${tunnel.name}, already running")
                return@withContext state
            }
        }

        // Hoisted above the try so the post-failure cleanup block can read them.
        val turn = tunnel.turnSettings
        // VLESS chosen on the main screen, or nothing chosen (the default), with
        // a subscription to take it from (xray.VlessRules), makes this connect
        // run Xray-core instead of WireGuard.
        // Null otherwise, and the connect goes on exactly as before VLESS. Read
        // here, so the tile, the widget, the notification and a restore connect
        // the way the screen shows too.
        val xray = if (state == Tunnel.State.UP)
            withContext(Dispatchers.IO) { XrayConnect.plan(context) } else null
        // An Xray session is "TURN not enabled" on every branch below, the stop
        // included: no proxy, no rewritten config, no DnsOffer bookings.
        val xrayRun = if (state == Tunnel.State.UP) xray != null else xraySession
        val turnEnabled = !xrayRun && turn != null && turn.enabled
        // TOGGLE is resolved by the caller, so state is UP or DOWN here.
        val shouldStartTurn = state == Tunnel.State.UP

        var newState = tunnel.state
        var throwable: Throwable? = null
        try {
            var configToUse = tunnel.getConfigAsync()
            // Set when a stop came in while the subscription was being fetched:
            // the tunnel is then not brought up at all.
            var xrayAbortedEarly = false
            // This connect's launch, to see whether Xray refused its routing profile.
            var xrayPrepared: XrayConnect.Prepared? = null

            if (shouldStartTurn && xray == null && xraySession) {
                // Whatever an earlier Xray connect armed is not this session's. Both
                // are set and cleared together, so with no session nothing is armed.
                Log.i(TAG, "VLESS is off for this connect of ${tunnel.name}")
                (getBackend() as? GoBackend)?.setXrayLaunch(null)
                xraySession = false
                xrayProven = false
            }
            if (shouldStartTurn && xray != null) {
                xrayProven = false
                xraySession = true
                Log.i(TAG, "VLESS: this connect of ${tunnel.name} runs Xray-core, not WireGuard " +
                    "(subscription: ${xray.sourceName}; mtu=${xray.knobs.mtu}, dns=${xray.knobs.dns}, " +
                    "ipv6=${xray.knobs.ipv6}, xrayidx=${xray.knobs.index ?: "none"}, log=${xray.knobs.logLevel})")
                val backend = getBackend() as? GoBackend ?: run {
                    Log.e(TAG, "VLESS: the backend is not GoBackend")
                    throw XrayFailure(context.getString(R.string.wgk_vless_failed_unusable))
                }
                // The subscription and, with a routing profile, its geo files:
                // a wait for missing ones ends early on a queued stop.
                val prepared = withContext(Dispatchers.IO) { XrayConnect.prepareLaunch(context, xray) { abortConnect } }
                if (abortConnect) {
                    Log.d(TAG, "Connect aborted while the Xray subscription was read — not bringing ${tunnel.name} up")
                    xrayAbortedEarly = true
                    withContext(Dispatchers.IO) { XrayConnect.noteUndecided(context, prepared) }
                } else {
                    // Armed until the tunnel is down again: GoBackend's every UP
                    // in between is an Xray one (see setXrayLaunch).
                    backend.setXrayLaunch(prepared.launch)
                    xrayPrepared = prepared
                }
            }

            // Stop TURN when tunnel goes DOWN
            val shouldStopTurn = state == Tunnel.State.DOWN

            if (shouldStopTurn) {
                // ADDED step, not a reordering: everything below keeps the exact
                // sequence documented for this method. Sharing simply has to be
                // torn down before WireGuard, because its upstream sockets are
                // deliberately unprotected — after the tunnel is gone a tethered
                // client's next request would egress straight out of the carrier
                // with the user's real IP. TetherManager also watches the tunnel
                // state flow, but that only fires once WireGuard is already down,
                // which is exactly the window this closes; the collector remains
                // the backstop for teardowns that do not come through here.
                // Bounded wait: TetherManager.start() now times its access point
                // out, so this cannot park the teardown indefinitely.
                getTetherManager().stopAndAwait()

                // Pre-emptively persist "tunnel going DOWN" before backend teardown.
                // getBackend().setState(DOWN) calls stopSelf() asynchronously — if Android
                // restarts the VPN service (AlwaysOn) before saveState() runs at the end,
                // restoreState() would read stale runningTunnels and auto-reconnect.
                // Writing {} here (after DataStore edit() commits) eliminates that race window.
                UserKnobs.setRunningTunnels(runningTunnelNamesExcluding(tunnel.name))
                // Inhibit TURN auto-restart before backend teardown. Bringing
                // WireGuard down re-evaluates the physical network, which can
                // otherwise trip PhysicalNetworkMonitor into restarting the
                // proxy in the window before stopForTunnel runs — leaving it
                // endlessly reconnecting after the user pressed disconnect.
                if (turnEnabled) getTurnProxyManager().beginUserStop()
            }

            if (turnEnabled && shouldStartTurn) {
                // Expert mode's MTU and resolvers, while it is on: applied to the
                // config this tunnel comes up with and never to the stored one,
                // which the bot reissues (see ExpertSettings). Built ahead of
                // this read in Application.onCreate.
                val overrides = getExpertSettings().overrides() ?: ExpertOverrides.NONE
                if (!overrides.isEmpty) {
                    Log.i(TAG, "Expert mode: mtu=${overrides.mtu ?: "from config"}, dns=${overrides.dns?.let { ExpertOverrides.formatDns(it) } ?: "from config"}")
                }
                val skipped = overrides.dnsNotCarriedBy(configToUse.`interface`.addresses)
                if (skipped.isNotEmpty()) {
                    Log.w(TAG, "Expert mode: resolvers ${ExpertOverrides.formatDns(skipped)} skipped — the tunnel has no address of their family")
                }
                configToUse = TurnConfigProcessor.modifyConfigForActiveTurn(configToUse, turn, overrides)

                // Start VpnService early so TURN sockets can be protected before WireGuard starts
                if (getBackend() is GoBackend) {
                    get().startService(Intent(get(), GoBackend.VpnService::class.java))
                }

                // Start TURN proxy BEFORE WireGuard so the first WG handshake has a working proxy
                Log.d(TAG, "Starting TURN proxy before WireGuard...")
                val turnStarted = withContext(Dispatchers.IO) {
                    getTurnProxyManager().onTunnelEstablished(tunnel.name, turn)
                }
                if (!turnStarted) {
                    // TURN failed — stop VpnService so VPN icon doesn't stay active with no traffic.
                    if (getBackend() is GoBackend) {
                        get().stopService(Intent(get(), GoBackend.VpnService::class.java))
                    }
                    throw Exception(context.getString(R.string.turn_start_failed))
                }
            }

            // WireGuard stops first, then TURN — mirror image of connect order
            if (!xrayAbortedEarly)
                newState = withContext(Dispatchers.IO) { getBackend().setState(tunnel, state, configToUse) }

            // Xray refused the config with the panel's routing profile and runs
            // the server without it (XrayLaunch.start): later connects skip the
            // profile until the panel changes it, rather than be refused again.
            // Only once the fallback is up — refused as well, the server's own
            // config is at fault, not the profile.
            xrayPrepared?.let { p ->
                if (newState == Tunnel.State.UP && p.launch.isFallbackTaken && p.routingKey != null)
                    withContext(Dispatchers.IO) { XrayRouting.noteRefused(context, p.routingKey) }
            }

            // A VLESS session has no WireGuard handshake to wait for. What stands
            // in for it: a request from this process through the tunnel (TUN → Xray
            // → server). Same rules as the wait below — skipped on restore, a queued
            // stop ends it quietly, a failure takes the tunnel down and says why.
            if (newState == Tunnel.State.UP && shouldStartTurn && !restore && xray != null) {
                // NonCancellable: the screen going away (a theme switch, Back on
                // Android 11 and older) cancels this coroutine, and withContext
                // then throws the probe's answer away although the request ran
                // to its end. Nothing else proves a VLESS session — WireGuard has
                // the watchdog's handshake, Xray's is synthetic — so a server
                // that answered stayed at "Handshake…" for good. A stop still
                // ends the probe (abortConnect).
                val probe = withContext(NonCancellable + Dispatchers.IO) {
                    XrayConnect.probe(xray.knobs.probeUrl, { abortConnect }) { getBackend().getState(tunnel) == Tunnel.State.UP }
                }
                if (probe is XrayConnect.Probe.Ok) {
                    Log.i(TAG, "VLESS: the probe got HTTP ${probe.code} through the tunnel after ${probe.afterMs} ms")
                    // The proof a handshake gives in the other mode: Connected now.
                    markXrayProven()
                    xrayPrepared?.let { afterXrayUp(xray, it, proven = true) }
                } else {
                    val stillUp = withContext(Dispatchers.IO) { getBackend().getState(tunnel) } == Tunnel.State.UP
                    // A stop, ours or another's, proves nothing about the copy. A
                    // failed probe leaves it booked as not proven (XrayConnect).
                    if (abortConnect || !stillUp)
                        xrayPrepared?.let { p -> withContext(Dispatchers.IO) { XrayConnect.noteUndecided(context, p) } }
                    if (stillUp && abortConnect) {
                        Log.d(TAG, "Connect aborted — bringing ${tunnel.name} down for the queued request")
                        UserKnobs.setRunningTunnels(runningTunnelNamesExcluding(tunnel.name))
                        newState = withContext(Dispatchers.IO) { getBackend().setState(tunnel, Tunnel.State.DOWN, null) }
                    } else if (stillUp) {
                        // Read before the teardown below stops the instance.
                        val status = withContext(Dispatchers.IO) { XrayStatus.parse(TurnBackend.wgXrayStatus()) }
                        val problem = (probe as? XrayConnect.Probe.Failed)?.lastProblem ?: probe.toString()
                        Log.w(TAG, "VLESS: nothing through the tunnel within ${XrayConnect.PROBE_TIMEOUT_MS} ms " +
                            "($problem; Xray running=${status?.running}, up=${status?.upBytes}, down=${status?.downBytes}, " +
                            "last error: ${status?.lastError.orEmpty()}) — aborting ${tunnel.name}")
                        UserKnobs.setRunningTunnels(runningTunnelNamesExcluding(tunnel.name))
                        newState = withContext(Dispatchers.IO) { getBackend().setState(tunnel, Tunnel.State.DOWN, null) }
                        // Outside the tunnel now: is it the server, or a network that
                        // lets only whitelisted sites through (DirectCheck, as iOS)?
                        val direct = if (abortConnect) null else withContext(Dispatchers.IO) {
                            DirectCheck.run(getTurnProxyManager().physicalNetwork)
                        }
                        direct?.let {
                            Log.i(TAG, "VLESS: direct check: google ${it.google}, domestic ${it.domestic}, " +
                                "verdict ${it.verdict}, ${it.ms} ms")
                        }
                        throw XrayFailure(
                            if (direct?.verdict == DirectCheck.Verdict.SERVER)
                                context.getString(R.string.wgk_vless_failed_server_silent)
                            else
                                context.getString(
                                    R.string.wgk_vless_failed_no_traffic, (XrayConnect.PROBE_TIMEOUT_MS / 1000).toInt(),
                                ),
                            direct?.verdict,
                        )
                    } else {
                        newState = Tunnel.State.DOWN
                    }
                }
            }
            // A restore skips the probe: Xray running is all there is to go on,
            // so the screen says Connected now, and the copy stays as booked.
            if (newState == Tunnel.State.UP && shouldStartTurn && restore && xray != null) {
                markXrayProven()
                xrayPrepared?.let { afterXrayUp(xray, it, proven = false) }
            }

            // Atomic connect: the backend reports UP the moment the TUN interface is
            // created, before any WireGuard handshake. If DPI blocks the TURN path the
            // handshake never completes, leaving a "connected" VPN with a dead route.
            // Wait for the first real handshake; if none arrives, tear everything down
            // so the attempt fails cleanly instead of staying UP forever.
            // Skipped for restore (auto-reconnect): there the tunnel comes up
            // optimistically and the handshake watchdog handles a dead connection —
            // tearing down here would clear runningTunnels and disable auto-reconnect.
            if (newState == Tunnel.State.UP && shouldStartTurn && !restore && xray == null) {
                // The DNS mode raises a tunnel session before the first handshake
                // can even leave: seconds through the built-in resolvers, up to 82 s
                // through a lone slow one (2026-12-03).
                val dnsMode = turnEnabled && getTurnProxyManager().dnsModeActive
                val handshakeOk = withContext(Dispatchers.IO) {
                    awaitFirstHandshake(tunnel, if (dnsMode) HANDSHAKE_TIMEOUT_DNS_MS else HANDSHAKE_TIMEOUT_MS)
                }
                if (handshakeOk && turnEnabled && !dnsMode) {
                    // This transport got through here: its failure, if any, is history (DnsOffer).
                    DnsOffer.noteSuccess(context, getTurnProxyManager().relayOverTcp(turn!!))
                }
                // The VLESS subscription with no saved copy: fetched now, through
                // this tunnel, where the panel may answer when the network does not
                // (XrayConnect.fetchIfMissing, as iOS).
                if (handshakeOk) XrayConnect.fetchIfMissingInBackground(context, "WireGuard connected")
                if (!handshakeOk) {
                    val stillUp = withContext(Dispatchers.IO) { getBackend().getState(tunnel) } == Tunnel.State.UP
                    if (stillUp && abortConnect) {
                        // A disconnect is queued behind this connect. Tear the
                        // half-connected tunnel down quietly and let it run — the user
                        // asked for this, so it must not surface as a connect error.
                        Log.d(TAG, "Connect aborted — bringing ${tunnel.name} down for the queued request")
                        UserKnobs.setRunningTunnels(runningTunnelNamesExcluding(tunnel.name))
                        newState = withContext(Dispatchers.IO) { getBackend().setState(tunnel, Tunnel.State.DOWN, null) }
                        if (turnEnabled)
                            withContext(Dispatchers.IO) { getTurnProxyManager().stopForTunnel(tunnel.name) }
                    } else if (stillUp) {
                        Log.w(TAG, "No WireGuard handshake within ${if (dnsMode) HANDSHAKE_TIMEOUT_DNS_MS else HANDSHAKE_TIMEOUT_MS}ms — aborting ${tunnel.name}")
                        // Read before the teardown below takes it away.
                        val failure = connectFailure(dnsMode, turn)
                        // Persist DOWN before teardown so an AlwaysOn restart can't read
                        // stale runningTunnels and immediately reconnect into the same fail.
                        UserKnobs.setRunningTunnels(runningTunnelNamesExcluding(tunnel.name))
                        newState = withContext(Dispatchers.IO) { getBackend().setState(tunnel, Tunnel.State.DOWN, null) }
                        if (turnEnabled)
                            withContext(Dispatchers.IO) { getTurnProxyManager().stopForTunnel(tunnel.name) }
                        throw failure
                    } else {
                        // Tunnel was torn down concurrently (e.g. the user tapped cancel).
                        newState = Tunnel.State.DOWN
                    }
                }
            }

            if (turnEnabled && shouldStopTurn) {
                Log.d(TAG, "Stopping TURN proxy after WireGuard...")
                withContext(Dispatchers.IO) {
                    getTurnProxyManager().stopForTunnel(tunnel.name)
                }
            }

            if (newState == Tunnel.State.UP) {
                lastUsedTunnel = tunnel
            }
        } catch (e: Throwable) {
            throwable = e
        }
        // Cleanup + state persistence must complete even if the connect coroutine
        // was cancelled mid-wait (e.g. the fragment was destroyed during the 25s
        // handshake wait) — otherwise a half-started tunnel/TURN/VpnService leaks.
        withContext(NonCancellable) {
            // A connect attempt that did not reach UP must not leave a TURN proxy or
            // a foreground VpnService running in the background.
            if (throwable != null && shouldStartTurn && newState != Tunnel.State.UP) {
                try {
                    if (turnEnabled)
                        withContext(Dispatchers.IO) { getTurnProxyManager().stopForTunnel(tunnel.name) }
                    if (getBackend() is GoBackend)
                        get().stopService(Intent(get(), GoBackend.VpnService::class.java))
                } catch (cleanupError: Throwable) {
                    Log.w(TAG, "Post-failure cleanup error: ${Log.getStackTraceString(cleanupError)}")
                }
            }
            // Up but never proven, and this connect is over (cancelled after a
            // probe that failed, or an error past the start): nobody is left to
            // prove it or to take it down, so it goes down here rather than
            // stand at "Handshake…" on a server that may be dead.
            if (state == Tunnel.State.UP && xrayRun && !restore && throwable != null &&
                newState == Tunnel.State.UP && !xrayProven) {
                Log.w(TAG, "VLESS: the connect ended before the probe passed — bringing ${tunnel.name} down")
                try {
                    newState = withContext(Dispatchers.IO) { getBackend().setState(tunnel, Tunnel.State.DOWN, null) }
                } catch (cleanupError: Throwable) {
                    Log.w(TAG, "VLESS: teardown of the unproven session failed: ${cleanupError.javaClass.simpleName}")
                }
            }
            // The Xray session ends with the tunnel: down after a stop, or never up
            // after a connect that failed. Disarmed, so no later UP runs Xray by itself.
            if (xrayRun && newState != Tunnel.State.UP) {
                (getBackend() as? GoBackend)?.setXrayLaunch(null)
                xraySession = false
                xrayProven = false
            }
            tunnel.onStateChanged(newState)
            saveState()
            // Run a background watchdog while UP; stop it once the tunnel is DOWN.
            if (newState == Tunnel.State.UP)
                startHandshakeWatchdog(tunnel)
            else
                cancelHandshakeWatchdog(tunnel.name)
        }
        if (throwable != null)
            throw throwable
        newState
    }

    /**
     * What a connect that got no handshake through failed with: in the DNS mode,
     * whether the DNS tunnel itself never came up or the server did not answer
     * through it; through the relays, the failure booked against the transport
     * it tried, for the DNS mode's offer ([DnsOffer]).
     */
    private fun connectFailure(dnsMode: Boolean, turn: TurnSettings?): Exception {
        val manager = getTurnProxyManager()
        if (dnsMode) {
            val status = manager.dnsStatus()
            Log.w(TAG, "DNS mode: no handshake; transport ${status?.state ?: "gone"}, ${status?.sessions ?: 0} stream(s), last error: ${status?.lastError.orEmpty()}")
            return DnsModeFailed(context.getString(
                if ((status?.sessions ?: 0) == 0) R.string.wgk_dns_failed_no_session else R.string.wgk_dns_failed_no_handshake
            ))
        }
        val message = context.getString(R.string.turn_start_failed)
        if (turn == null || !turn.enabled) return Exception(message)
        val overTcp = manager.relayOverTcp(turn)
        DnsOffer.noteFailure(context, overTcp, manager.physicalNetworkHandle)
        return RelaysUnanswered(message, overTcp)
    }

    /**
     * Polls backend statistics until a peer reports a non-zero handshake timestamp,
     * or the timeout elapses. Returns false if no handshake is observed, or if the
     * tunnel is brought DOWN concurrently while waiting (caller re-checks real state).
     */
    private suspend fun awaitFirstHandshake(tunnel: ObservableTunnel, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            delay(HANDSHAKE_POLL_INTERVAL_MS)
            // A disconnect request is waiting behind this connect — stop waiting.
            if (abortConnect)
                return false
            // Tunnel torn down concurrently — stop waiting.
            if (getBackend().getState(tunnel) != Tunnel.State.UP)
                return false
            val stats = try {
                getBackend().getStatistics(tunnel)
            } catch (e: Throwable) {
                Log.w(TAG, "getStatistics during handshake wait failed: $e")
                continue
            }
            val latestHandshake = stats.peers()
                .mapNotNull { stats.peer(it)?.latestHandshakeEpochMillis }
                .maxOrNull() ?: 0L
            if (latestHandshake > 0L)
                return true
        }
        return false
    }

    /**
     * Starts a background watchdog for a tunnel that stays UP without a working
     * connection — no WireGuard handshake ever completes, or a previously healthy
     * one goes stale while traffic is still being sent. This catches mid-session
     * death (DPI/network) that the connect-time [awaitFirstHandshake] check cannot
     * see. It rebuilds the TURN transport twice before it gives up and takes the
     * tunnel down (see WatchdogCourse). App-scoped so it survives the UI being
     * closed.
     */
    private fun startHandshakeWatchdog(tunnel: ObservableTunnel) {
        handshakeWatchdogs.remove(tunnel.name)?.cancel()
        handshakeWatchdogs[tunnel.name] = applicationScope.launch(Dispatchers.IO) {
            val course = WatchdogCourse(System.currentTimeMillis())
            val conflict = PeerConflictAlert()
            var waitingForNetwork = false
            // Once per session, at the first handshake seen: a restore (always-on,
            // a reboot) has no connect to ask for the missing VLESS subscription.
            var subscriptionAsked = false
            // A notice about another device must not outlive the tunnel it was about.
            try { while (isActive) {
                awaitNextWatchdogPoll()
                if (getBackend().getState(tunnel) != Tunnel.State.UP)
                    return@launch
                val stats = try {
                    getBackend().getStatistics(tunnel)
                } catch (e: Throwable) {
                    continue
                }
                val now = System.currentTimeMillis()
                val latestHandshake = stats.peers()
                    .mapNotNull { stats.peer(it)?.latestHandshakeEpochMillis }
                    .maxOrNull() ?: 0L
                val tx = stats.totalTx()
                if (!subscriptionAsked && !xraySession && latestHandshake > 0L) {
                    subscriptionAsked = true
                    XrayConnect.fetchIfMissingInBackground(context, "WireGuard session")
                }
                // No physical network is waiting, not a dead route — see
                // HandshakeWatchdog.isDeadPoll. Logged on the transitions only, so an
                // outage shows up as one line in and one line out.
                val hasNetwork = getTurnProxyManager().hasPhysicalNetwork
                if (!hasNetwork != waitingForNetwork) {
                    waitingForNetwork = !hasNetwork
                    Log.i(TAG, if (waitingForNetwork)
                        "Handshake watchdog: ${tunnel.name} has no physical network — waiting, not counting it as dead"
                    else
                        "Handshake watchdog: physical network is back for ${tunnel.name} — counting again")
                }
                // A VLESS session: its handshake is synthetic (GoBackend reports
                // "now" while the instance runs, see XrayStatistics), so the course
                // below stays quiet while Xray lives and turns dead once it stopped.
                // Nothing TURN or WireGuard applies to it: no peer conflict to read
                // off WireGuard's log, no relays to be silent, no transport to rebuild.
                val xrayNow = xraySession
                // The config up on another device too (PeerConflictAlert): told, not
                // acted on — the watchdog's own course is left as it is, and it does
                // not fire anyway, the handshakes completing every few seconds.
                if (!xrayNow) when (conflict.poll(TurnBackend.wgPeerConflictSeconds())) {
                    PeerConflictAlert.Step.ALERT -> {
                        Log.w(TAG, "Handshake watchdog: ${tunnel.name}'s config looks to be in use on another device — telling the user")
                        notifyAlert(
                            context.getString(R.string.wgk_peer_conflict_title),
                            context.getString(R.string.wgk_peer_conflict_text),
                            PEER_CONFLICT_NOTIFICATION_ID,
                        )
                    }
                    PeerConflictAlert.Step.CLEAR -> {
                        Log.i(TAG, "Handshake watchdog: ${tunnel.name} has the session to itself again")
                        cancelAlert(PEER_CONFLICT_NOTIFICATION_ID)
                    }
                    PeerConflictAlert.Step.NONE -> Unit
                }
                // No relay answering over the network holds the rebuilds (see
                // WatchdogCourse): asked only of the proxy running for this tunnel.
                val pathSilent = !xrayNow && getTurnProxyManager().activeTunnel == tunnel.name &&
                    TurnBackend.wgTurnPathSilentSeconds() > 0
                when (val step = course.poll(now, latestHandshake, tx, hasNetwork, pathSilent)) {
                    WatchdogCourse.Step.NONE -> Unit
                    WatchdogCourse.Step.RECOVERED ->
                        Log.i(TAG, "Handshake watchdog: ${tunnel.name} handshakes again after the rebuild")
                    WatchdogCourse.Step.HOLD ->
                        Log.i(TAG, "Handshake watchdog: ${tunnel.name} has no working connection, and no relay answers " +
                            "over the network — not rebuilding: a new transport or credential would not reach them either")
                    WatchdogCourse.Step.REBUILD, WatchdogCourse.Step.REBUILD_NEW_CREDENTIALS -> if (xrayNow) {
                        Log.w(TAG, "Handshake watchdog: ${tunnel.name}'s Xray instance is not running — " +
                            "no TURN transport to rebuild in a VLESS session")
                        tearDownDeadTunnel(tunnel)
                        return@launch
                    } else {
                        Log.w(TAG, "Handshake watchdog: ${tunnel.name} has no working connection — " +
                            "rebuild ${course.rebuilds}/${WatchdogCourse.REBUILDS}")
                        val newCredentials = step == WatchdogCourse.Step.REBUILD_NEW_CREDENTIALS
                        when (val result = getTurnProxyManager().rebuildTransport(tunnel.name, newCredentials)) {
                            TurnProxyManager.Rebuild.Done -> course.rebuilt(System.currentTimeMillis())
                            TurnProxyManager.Rebuild.NotApplicable -> {
                                tearDownDeadTunnel(tunnel)
                                return@launch
                            }
                            is TurnProxyManager.Rebuild.Fatal -> {
                                tearDownForTurnFailure(
                                    tunnel.name,
                                    result.message,
                                    when (result.code) {
                                        TurnProxyManager.START_CALL_REQUIRES_AUTH -> TunnelFailure.CallRequiresAuth
                                        TurnProxyManager.START_SERVER_CREDS_UNAUTHORIZED -> TunnelFailure.ServerRefused
                                        TurnProxyManager.START_SERVER_CREDS_UNAVAILABLE,
                                        TurnProxyManager.START_SERVER_UNREACHABLE -> TunnelFailure.Credentials
                                        else -> TunnelFailure.CallUnavailable
                                    },
                                )
                                return@launch
                            }
                        }
                    }
                    WatchdogCourse.Step.TEAR_DOWN -> {
                        // Booked like a connect that failed: the next one that does
                        // too, over the other transport, offers the DNS mode (DnsOffer).
                        val turn = tunnel.turnSettings
                        val manager = getTurnProxyManager()
                        if (!xrayNow && turn != null && turn.enabled && !manager.dnsModeActive)
                            DnsOffer.noteFailure(context, manager.relayOverTcp(turn), manager.physicalNetworkHandle)
                        tearDownDeadTunnel(tunnel)
                        return@launch
                    }
                }
            } } finally {
                if (conflict.alerted) cancelAlert(PEER_CONFLICT_NOTIFICATION_ID)
            }
        }
    }

    /** The watchdog's last step: tell the user, and take the tunnel down. */
    private fun tearDownDeadTunnel(tunnel: ObservableTunnel) {
        Log.w(TAG, "Handshake watchdog: ${tunnel.name} has no working connection — tearing down")
        notifyConnectionLost()
        // Tear down on a fresh job so returning from the watchdog doesn't abort it.
        applicationScope.launch {
            try {
                setTunnelState(tunnel, Tunnel.State.DOWN)
            } catch (e: Throwable) {
                Log.w(TAG, "Watchdog teardown failed: ${Log.getStackTraceString(e)}")
            }
        }
    }

    /**
     * Waits until the next handshake-watchdog poll is due. With the screen on the
     * cadence is unchanged, so a user staring at a dead tunnel still gets a fast
     * teardown. With the screen off nobody is looking, so the watchdog stops
     * burning a JNI stats call (which parses the whole uapi config) every 30s all
     * night and instead sleeps until the screen comes back on — or for
     * [WATCHDOG_POLL_IDLE_MS], whichever happens first, so a tunnel that died in
     * the dark is still caught. The tunnel itself, its keepalives and the native
     * dead-stream detector are untouched.
     */
    private suspend fun awaitNextWatchdogPoll() {
        if (ScreenStateMonitor.screenOn.value) {
            delay(WATCHDOG_POLL_MS)
            return
        }
        withTimeoutOrNull(WATCHDOG_POLL_IDLE_MS) { ScreenStateMonitor.screenOn.first { it } }
    }

    private fun cancelHandshakeWatchdog(name: String) {
        handshakeWatchdogs.remove(name)?.cancel()
    }

    /**
     * Called from the native TURN layer when the session has failed terminally:
     * every worker gave up because retrying cannot fix the cause (an unsolvable
     * captcha, a call that has ended). Nothing will restore the transport, so the
     * tunnel is taken down with a user-visible reason instead of being left UP
     * over a dead route while the native side retries forever.
     */
    fun onTurnFatal(reason: String) {
        Log.e(TAG, "TURN reported terminal failure: $reason")
        // VK stopped taking the saved sign-in mid-session: forget it, so the next
        // connect asks for a new one (TunnelListFragment.showConnectError).
        if (reason.contains(VkAccount.REJECTED_MARKER)) VkAccount.getInstance(context).signOut()
        // And the tile's or the widget's next tap opens the sign-in first.
        if (TunnelFailure.fromTurnReason(reason) == TunnelFailure.CallRequiresAuth)
            VkAccount.getInstance(context).setRequired(true)
        // The user's own VK call has ended: the next start starts a new one (OwnVkCall).
        if (TunnelFailure.fromTurnReason(reason) == TunnelFailure.CallUnavailable && getTurnProxyManager().startedOnOwnCall)
            VkAccount.getInstance(context).forgetOwnCall()
        val activeName = getTurnProxyManager().activeTunnel
        if (activeName != null)
            getTurnProxyManager().appendLogLine(activeName, "TURN terminal failure ($reason) — disconnecting")
        tearDownForTurnFailure(
            activeName,
            context.getString(R.string.turn_fatal_text),
            // Every give-up on this path is a credential one; the reason string
            // only says which kind.
            TunnelFailure.fromTurnReason(reason) ?: TunnelFailure.Credentials,
        )
    }

    /**
     * Notifies the user and brings down the tunnel TURN was carrying. [tunnelName]
     * narrows the choice when known; the session may already have been cleared by the
     * reporter, in which case the single UP tunnel is the one that lost its transport.
     */
    private fun tearDownForTurnFailure(tunnelName: String?, text: String, failure: TunnelFailure) {
        applicationScope.launch {
            notifyAlert(context.getString(R.string.tunnel_connection_lost_title), text)
            val tunnel = withContext(Dispatchers.Main.immediate) {
                tunnelMap.firstOrNull {
                    it.state == Tunnel.State.UP && (tunnelName == null || it.name == tunnelName)
                }
            } ?: return@launch
            // After the lookup, and before the teardown. After, because a report
            // that finds nothing to take down must not leave a failure sitting on a
            // screen the user had already stopped themselves; before, because the
            // tracker has to be holding the reason by the time the tunnel flips to
            // DOWN, or the down edge emits a plain Disconnected over it.
            getTunnelStateTracker().signalFatalFailure(failure)
            try {
                setTunnelState(tunnel, Tunnel.State.DOWN)
            } catch (e: Throwable) {
                Log.w(TAG, "Teardown after TURN failure failed: ${Log.getStackTraceString(e)}")
            }
        }
    }

    /** Posts a user-visible notification that the VPN was disconnected due to a dead connection. */
    private fun notifyConnectionLost() = notifyAlert(
        context.getString(R.string.tunnel_connection_lost_title),
        context.getString(R.string.tunnel_connection_lost_text),
    )

    /** Posts a VPN-alert notification with the given title and text. */
    private fun notifyAlert(title: String, text: String, id: Int = ALERT_NOTIFICATION_ID) {
        try {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                nm.createNotificationChannel(
                    NotificationChannel(
                        ALERT_CHANNEL_ID,
                        context.getString(R.string.vpn_alert_channel_name),
                        NotificationManager.IMPORTANCE_DEFAULT,
                    )
                )
            }
            val launchIntent = GoBackend.launchIntent(context)
            val contentIntent = PendingIntent.getActivity(
                context, 0, launchIntent ?: Intent(),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val notification = NotificationCompat.Builder(context, ALERT_CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setAutoCancel(true)
                .setContentIntent(contentIntent)
                .build()
            nm.notify(id, notification)
        } catch (e: Throwable) {
            Log.w(TAG, "Failed to post connection-lost notification: $e")
        }
    }

    private fun cancelAlert(id: Int) {
        try {
            (context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager)?.cancel(id)
        } catch (e: Throwable) {
            Log.w(TAG, "Failed to cancel notification $id: $e")
        }
    }

    class IntentReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent?) {
            applicationScope.launch {
                val manager = getTunnelManager()
                if (intent == null) return@launch
                val action = intent.action ?: return@launch
                if ("com.wireguard.android.action.REFRESH_TUNNEL_STATES" == action) {
                    manager.refreshTunnelStates()
                    return@launch
                }
                val isInternal = intent.getBooleanExtra("internal", false)
                if (!isInternal && !UserKnobs.allowRemoteControlIntents.first())
                    return@launch
                val state = when (action) {
                    "com.wireguard.android.action.SET_TUNNEL_UP" -> Tunnel.State.UP
                    "com.wireguard.android.action.SET_TUNNEL_DOWN" -> Tunnel.State.DOWN
                    else -> return@launch
                }
                val tunnelName = intent.getStringExtra("tunnel") ?: return@launch
                val tunnels = manager.getTunnels()
                val tunnel = tunnels[tunnelName] ?: return@launch
                // Pre-signal the tracker so the widget/UI switches to Disconnected
                // immediately — same as pressing the button in the app.
                if (isInternal && state == Tunnel.State.DOWN) {
                    getTunnelStateTracker().signalUserDisconnect()
                }
                try {
                    manager.setTunnelState(tunnel, state)
                } catch (e: Throwable) {
                    Toast.makeText(context, ErrorMessages[e], Toast.LENGTH_LONG).show()
                } finally {
                    // For internal disconnect requests, always persist state — setTunnelState
                    // may return early (tunnel already DOWN) without calling saveState(), leaving
                    // runningTunnels DataStore stale and causing auto-reconnect on resume.
                    if (isInternal && state == Tunnel.State.DOWN) {
                        manager.saveState()
                    }
                }
            }
        }
    }

    suspend fun getTunnelState(tunnel: ObservableTunnel): Tunnel.State = withContext(Dispatchers.Main.immediate) {
        tunnel.onStateChanged(withContext(Dispatchers.IO) { getBackend().getState(tunnel) })
    }

    suspend fun getTunnelStatistics(tunnel: ObservableTunnel): Statistics = withContext(Dispatchers.Main.immediate) {
        tunnel.onStatisticsChanged(withContext(Dispatchers.IO) { getBackend().getStatistics(tunnel) })!!
    }

    companion object {
        private const val TAG = "WireGuard/TunnelManager"

        // stopIdleVpnService's wait for onDestroy, which the main thread runs in
        // milliseconds; past this the service is held by something other than us.
        private const val SERVICE_STOP_WAIT_MS = 2_000L

        /**
         * The one tunnel this client ships, created by the import flow under this name.
         * Every surface outside the main screen resolves it through [primaryTunnel];
         * the literal lives here and nowhere else.
         */
        const val PRIMARY_TUNNEL_NAME = "wgkeybot"

        // How long to wait for the first WireGuard handshake after the interface
        // comes up before declaring the connection failed and tearing it down.
        private const val HANDSHAKE_TIMEOUT_MS = 25_000L
        /** The DNS mode's: a tunnel session first, then the handshake through it. */
        private const val HANDSHAKE_TIMEOUT_DNS_MS = 90_000L
        // The handshake lands ~0.2-0.3 s after the interface comes up (the proxy
        // already has a proven stream), and the screen stays on "Connecting" until
        // this poll sees it: at 1 s every connect paid up to a second for nothing.
        // 250 ms, as iOS's WaitFirstHandshake; a stats read is a local UAPI dump.
        private const val HANDSHAKE_POLL_INTERVAL_MS = 250L

        // Background watchdog: rebuilds the transport, then tears the tunnel down,
        // on prolonged loss of handshake.
        private const val WATCHDOG_POLL_MS = 30_000L
        // Poll cadence with the screen off, where a slower verdict costs nothing.
        private const val WATCHDOG_POLL_IDLE_MS = 180_000L
        // The thresholds and the steps live with the verdict, in HandshakeWatchdog.kt.

        // Coalescing window for package installs, so a device restore that installs
        // dozens of apps back to back costs one reconnect instead of dozens.
        private const val PACKAGE_INSTALL_DEBOUNCE_MS = 5_000L

        private const val ALERT_CHANNEL_ID = "vpn_alerts"
        private const val ALERT_NOTIFICATION_ID = 2

        // Its own id: the notice about another device must not replace a
        // "connection lost", nor be cancelled with it.
        private const val PEER_CONFLICT_NOTIFICATION_ID = 3
    }
}
