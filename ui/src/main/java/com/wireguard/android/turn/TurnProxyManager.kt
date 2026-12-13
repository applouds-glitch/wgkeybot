/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.util.Log
import com.wireguard.android.BuildConfig
import com.wireguard.android.R
import com.wireguard.android.backend.TurnBackend
import com.wireguard.android.util.AuthStore
import com.wireguard.android.util.ScreenStateMonitor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap

/**
 * Lightweight manager for per-tunnel TURN client processes and logs.
 *
 * Tells native which physical network to use (PhysicalNetworkMonitor →
 * wgSetNetwork) and whether Android validates it. It does not restart the proxy
 * when the network changes: native follows the network itself — rebinding its
 * dials, parking the workers while there is none, moving the sessions left on
 * the old network (network_switch.go). The restart that used to run here landed
 * after the workers had already recovered on the new network, tore those fresh
 * sessions down and redialed the relay before VK had freed them: a 486 after
 * every network drop.
 */
class TurnProxyManager(private val context: Context) {
    // SupervisorJob + handler: этот scope живёт весь процесс и держит оба
    // сетевых коллектора. С обычным Job() любое необработанное исключение в
    // одном из них отменяло родителя — реакция на смену сети пропадала
    // навсегда, а само исключение уходило в uncaughtExceptionHandler и роняло
    // приложение. Теперь падает только сбойная ветка, и та под логом.
    private val scope = CoroutineScope(
        SupervisorJob() + Dispatchers.IO +
            CoroutineExceptionHandler { _, e -> Log.e(TAG, "Unhandled exception in TurnProxyManager scope", e) }
    )

    // State
    @Volatile private var activeTunnelName: String? = null
    private val economyLock = Any()

    /** Name of the tunnel the TURN proxy is currently running for, or null. */
    val activeTunnel: String?
        get() = activeTunnelName

    /**
     * Whether Android has any physical network at all right now — the same fact
     * that parks the native workers (wgSetNetwork(null)). The handshake watchdog
     * reads it so that "no network" is not mistaken for "dead route".
     */
    val hasPhysicalNetwork: Boolean
        get() = networkMonitor.currentPath != null

    /** The physical network the TURN sockets bind to right now, if there is one. */
    val physicalNetwork: Network?
        get() = networkMonitor.currentPath?.network

    /** What kind of network [physicalNetwork] is, for the screen's wording. */
    internal val physicalNetworkTransport: PhysicalNetworkChoice.Transport
        get() {
            val network = physicalNetwork ?: return PhysicalNetworkChoice.Transport.OTHER
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val caps = cm.getNetworkCapabilities(network) ?: return PhysicalNetworkChoice.Transport.OTHER
            return when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> PhysicalNetworkChoice.Transport.WIFI
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> PhysicalNetworkChoice.Transport.CELLULAR
                else -> PhysicalNetworkChoice.Transport.OTHER
            }
        }

    @Volatile private var activeSettings: TurnSettings? = null
    @Volatile private var userInitiatedStop: Boolean = false

    /**
     * The session runs in the DNS mode ([ConnectionMode.Mode.DNS]): the native
     * DNS transport carries WireGuard instead of the TURN proxy.
     */
    @Volatile var dnsModeActive: Boolean = false
        private set

    /** The relay transport last pushed with the network ([RelayTransport.Choice.wire]). */
    @Volatile private var relayTransportWire: Int = TurnBackend.RELAY_TRANSPORT_AS_CONFIGURED

    /**
     * Whether the TURN proxy for [settings] reaches the relays over TCP on the
     * network as it stands: what a failure to connect is booked against
     * ([DnsOffer]).
     */
    fun relayOverTcp(settings: TurnSettings): Boolean = when (relayTransportWire) {
        TurnBackend.RELAY_TRANSPORT_UDP -> false
        TurnBackend.RELAY_TRANSPORT_TCP -> true
        else -> !settings.useUdp
    }

    /** The handle of the physical network the dials bind to now, 0 for none. */
    val physicalNetworkHandle: Long
        get() = networkMonitor.currentPath?.network?.getNetworkHandle() ?: 0L

    /**
     * The running proxy joins the signed-in user's own VK call: a call that ends
     * mid-session (TURN fatal CALL_UNAVAILABLE) is forgotten, and the next start
     * starts a new one ([TunnelManager.onTurnFatal]).
     */
    @Volatile var startedOnOwnCall: Boolean = false
        private set

    // Network tracking
    private val networkMonitor = PhysicalNetworkMonitor(context)

    // Ahead of init: the collector launched there uses it, on another thread.
    private val networkPublisher = SerializedPublisher(
        readCurrent = { networkMonitor.currentPath?.network },
        publish = ::pushNetwork,
    )

    init {
        // Before any start: native reads the relays it rested back from here.
        // Android killed the process 40-95 s after almost every disconnect on one
        // tablet (field log 2026-10-20), and each connect then went straight back
        // to the relay the judge had just rested (relay_rest_store.go).
        TurnBackend.wgSetStateDir(context.filesDir.absolutePath)
        networkMonitor.start()

        // Android's validation of the network is logged and nothing else. It used to
        // gate native reconnects, and that was the wrong signal for the networks
        // this client exists for: behind a whitelist Google's connectivity check
        // fails while VK's relays answer. Both field logs of 2026-09-18 ran on
        // cellular networks that never validated, and recovery there was throttled
        // to one dial a minute (see network_availability.go). The line stays because
        // "was the network validated" is the first question about any field log.
        scope.launch {
            networkMonitor.validated.collectLatest { validated ->
                if (activeTunnelName != null) {
                    Log.i(TAG, "Physical network validated by Android: $validated")
                }
            }
        }

        // Keep the native dialer's network current. Every socket the dialer creates
        // is bound to the Network cached in JNI, and that cache used to move only
        // when the proxy (re)started — so every dial during the up-to-27s connect grace, and every
        // retry inside a start still working through the captcha ladder, bound to
        // the network the session began on. By then a dead one: the bind threw,
        // protect() left the socket unbound, and the dial failed with "network is
        // unreachable" until the restart finally landed.
        //
        // Pushed unconditionally; the comparison belongs to native, which is the
        // only writer of that state. A "already pushed this one" cache here would
        // never let a correction through, because a StateFlow does not re-emit an
        // unchanged path. The push is a JNI call per path change at most (a
        // StateFlow conflates, and a push that waited its turn publishes the
        // path current by then — the emission after it may push it again), and
        // native only takes a global ref — the Network goes over as the object we
        // already hold, so nothing has to look it up. The resolvers travel with it
        // for the same reason: a handover that moved the binding but not the DNS
        // list left every lookup starting at the dead network's servers.
        scope.launch {
            // The emission is only the cue: what gets pushed is the path that is
            // current once this push has its turn (see SerializedPublisher).
            networkMonitor.rawPath.collect { networkPublisher.publishCurrent() }
        }
    }

    /**
     * Hands native the physical network and what belongs to it: the resolvers, and
     * how the relays are reached over it ([RelayTransport]). The transport rides
     * here because it is a property of the network — it differs between the Wi-Fi
     * at home and an operator that drops relayed UDP — and because native reads it
     * on every dial: a session that moves onto such a network redials at once, and
     * that dial must already go out over TCP.
     *
     * Only ever called through [networkPublisher], one push at a time.
     */
    private fun pushNetwork(network: Network?) {
        val type = getNetworkTypeString(network)
        val transport = RelayTransport.choose(
            RelayTransport.mode(context),
            onCellular = type == "cellular",
            // Only asked for on a mobile network: the operator of a SIM says
            // nothing about the Wi-Fi the tunnel is running over.
            operator = if (type == "cellular") RelayTransport.currentOperator(context) else RelayTransport.Operator.NONE,
        )
        // The MTU comes with every path, not just the one a start saw: a
        // handover can put the tunnel on a link with a smaller one.
        Log.i(TAG, if (network == null) "Physical network: none"
            else "Physical network: $network (type=$type, mtu=${networkMonitor.mtuOf(network)}, relay transport: ${transport.reason})")
        relayTransportWire = transport.wire
        TurnBackend.wgSetNetwork(
            network,
            network?.getNetworkHandle() ?: 0L,
            networkMonitor.dnsServersOf(network),
            transport.wire,
        )
    }

    /**
     * The relay transport was changed in settings. Native takes the network and
     * the transport together and compares both, so pushing the same path again
     * changes the transport alone — and that takes effect at once: sessions and
     * pending dials on the other transport are recycled onto the new one, and a
     * worker sitting out a reconnect delay is woken (noteNetworkState in
     * network_switch.go). A change of setting that leaves the transport in effect
     * as it was moves nobody.
     */
    fun onRelayTransportChanged() {
        scope.launch { networkPublisher.publishCurrent() }
    }

    /** What [rebuildTransport] did. */
    sealed interface Rebuild {
        /** The proxy was restarted, or the attempt ended; the watchdog judges the result. */
        data object Done : Rebuild

        /** No TURN session for this tunnel, or a stop is under way: nothing to rebuild. */
        data object NotApplicable : Rebuild

        /** A start code no retry can fix ([START_CALL_REQUIRES_AUTH], [START_CALL_UNAVAILABLE], our server's). */
        data class Fatal(val code: Int, val message: String) : Rebuild
    }

    /**
     * Rebuilds the TURN proxy under a tunnel that stays up: the background
     * watchdog's step before it gives up on a session that has not handshaken for
     * minutes (see WatchdogCourse). The workers retry on their own all along;
     * what a rebuild adds is a clean start — new sessions on the server, relay
     * health and the election forgotten — and, with [newCredentials], a new VK
     * identity, at the cost of one VK request.
     *
     * Not the restart this class used to run on every network change: that one
     * tore down sessions that had just recovered. This runs only after minutes
     * without a single handshake, when there is nothing left to break.
     */
    suspend fun rebuildTransport(tunnelName: String, newCredentials: Boolean): Rebuild {
        val settings = activeSettings
        if (userInitiatedStop || activeTunnelName != tunnelName || settings == null || !settings.enabled)
            return Rebuild.NotApplicable
        if (dnsModeActive) {
            // No credentials or relays to renew: a new tunnel session is all there is.
            val line = "No WireGuard handshake for minutes — new DNS tunnel session"
            Log.w(TAG, line)
            appendLogLine(tunnelName, line)
            TurnBackend.wgDnsTransportRestart()
            return Rebuild.Done
        }
        val line = "No WireGuard handshake for minutes — rebuilding the TURN transport" +
            if (newCredentials) " on new credentials" else ""
        Log.w(TAG, line)
        appendLogLine(tunnelName, line)
        if (newCredentials) TurnBackend.wgTurnDropCredentials()
        return try {
            if (!startForTunnelInternal(tunnelName, settings))
                Log.w(TAG, "TURN rebuild did not start — the watchdog's next step decides")
            Rebuild.Done
        } catch (e: CancellationException) {
            throw e
        } catch (e: TurnStartFatal) {
            endSession()
            Rebuild.Fatal(e.code, e.message.orEmpty())
        } catch (e: LocalPortBusy) {
            // The old listener is ours and was stopped first, so another app took
            // the port meanwhile; it may let go. The watchdog's next step decides.
            Log.w(TAG, "TURN rebuild did not start — the local port is taken by another app")
            Rebuild.Done
        } catch (e: TurnVkUnreachable) {
            // Under a tunnel that is up the network may well come back; the
            // watchdog's next step decides, as for any start that did not work.
            Log.w(TAG, "TURN rebuild did not start — VK unreachable from this network")
            Rebuild.Done
        } catch (e: Exception) {
            Log.w(TAG, "TURN rebuild failed", e)
            Rebuild.Done
        }
    }

    /**
     * Drops the session, so a start still in flight abandons itself instead of
     * bringing a proxy up for it. Mirrors what [beginUserStop] does, but for a
     * failure rather than a user request.
     */
    private fun endSession() {
        activeTunnelName = null
        activeSettings = null
        userInitiatedStop = true
    }

    private data class Instance(
        val log: StringBuilder = StringBuilder(),
        @Volatile var running: Boolean = false,
    )

    private val instances = ConcurrentHashMap<String, Instance>()
    // Mutex to serialize start/stop operations: a stop must not interleave with a
    // start still working through its stream-count fallbacks
    private val operationMutex = kotlinx.coroutines.sync.Mutex()

    /**
     * Called from TurnManager when the tunnel is established.
     */
    suspend fun onTunnelEstablished(tunnelName: String, turnSettings: TurnSettings?): Boolean {
        Log.d(TAG, "onTunnelEstablished called for tunnel: $tunnelName")

        // Reset state for new session
        activeTunnelName = tunnelName
        activeSettings = turnSettings
        userInitiatedStop = false

        if (turnSettings == null || !turnSettings.enabled) {
            Log.d(TAG, "TURN not enabled, skipping")
            return true
        }

        dnsModeActive = ConnectionMode.inEffect(context, turnSettings) == ConnectionMode.Mode.DNS
        val success = try {
            if (dnsModeActive) startDnsForTunnel(tunnelName, turnSettings)
            else startForTunnelInternal(tunnelName, turnSettings)
        } catch (e: Exception) {
            Log.w(TAG, "TURN start threw exception — clearing session state")
            endSession()
            throw e
        }

        if (!success) {
            Log.w(TAG, "TURN start failed — clearing session state")
            endSession()
            return false
        }

        return true
    }

    private suspend fun startForTunnelInternal(tunnelName: String, settings: TurnSettings): Boolean =
        withContext(Dispatchers.IO) {
            // Where the credentials come from (CredentialSource). VK Teams, the
            // default, needs no account and has our server behind it
            // (vk_teams.go); our server alone the same without Teams. Either way
            // no VK account on this start — no own call, no sign-in, the config's
            // links as they are. Only the user's choice of their own account
            // goes to VK as them.
            val credSource = CredentialSource.effective(context)
            val fromServer = credSource == CredentialSource.Source.SERVER
            val asAccount = credSource == CredentialSource.Source.ACCOUNT
            // The signed-in VK user's own call (OwnVkCall), before the lock: a stop
            // must not wait on VK. Without a sign-in, or with expert mode's own
            // links standing in, there is nothing to do.
            if (asAccount && ExpertSettings.getInstance(context).vkLinksForStart() == null) OwnVkCall.ensure(context)
            // The WebView's User-Agent for the requests made as the VK user, read on
            // the main thread (VkAccount.userAgent): also before the lock.
            val vkUserAgent = if (!asAccount) null
                else VkAccount.getInstance(context).let { if (it.cookieHeader() != null) it.userAgent(context) else null }
            operationMutex.lock()
            try {
                if (!currentCoroutineContext().isActive) {
                    Log.d(TAG, "startForTunnelInternal cancelled before execution")
                    return@withContext false
                }

                val instance = instances.getOrPut(tunnelName) { Instance() }

                Log.d(TAG, "Stopping any existing TURN proxy...")
                TurnBackend.wgTurnProxyStop()
                // Give Go runtime a moment to fully clean up goroutines
                delay(100)

                // Wait for JNI to be registered
                val jniReady = TurnBackend.waitForVpnServiceRegistered(2000)
                if (!jniReady) {
                    Log.e(TAG, "TIMEOUT waiting for JNI registration!")
                    return@withContext false
                }

                // No network known: ask Android again — its "no network" can be stale
                // (PhysicalNetworkMonitor.reask) — and give the answer a moment. Native
                // takes whatever comes through the rawPath collector either way; the
                // wait is so that the startup window does not open with the workers
                // parked on a network the phone is using.
                var network = networkMonitor.currentPath?.network
                if (network == null) {
                    Log.w(TAG, "No physical network known — asking Android again")
                    networkMonitor.reaskNow()
                    network = withTimeoutOrNull(NETWORK_REASK_WAIT_MS) {
                        networkMonitor.rawPath.first { it != null }
                    }?.network
                }

                val networkHandle = network?.getNetworkHandle() ?: 0L
                val networkType = getNetworkTypeString(network)
                Log.d(TAG, "Starting TURN proxy for $tunnelName with network: $network (type=$networkType, handle=$networkHandle, mtu=${networkMonitor.mtuOf(network)}, validated=${networkMonitor.validated.value})")

                // Not for a config without the compatible mode (SRTP), whatever is stored.
                val stability = ConnectionMode.inEffect(context, settings) == ConnectionMode.Mode.COMPATIBLE
                // Expert mode's own links, while it is on and has any, stand in
                // for the config's on this start — for the start only, so the
                // bot's next config refresh changes nothing here. Without them,
                // the signed-in VK user's own call does (OwnVkCall). Counted, never
                // printed: the journal is exported, and a join link admits anyone.
                val vkAccount = VkAccount.getInstance(context)
                val ownLinks = ExpertSettings.getInstance(context).vkLinksForStart()
                var ownCall = if (ownLinks == null && asAccount) vkAccount.ownCallOfCurrentSignIn() else null
                fun linkFor(call: VkAccount.OwnCall?): String = ownLinks?.joinToString(",") ?: call?.link ?: settings.vkLink
                fun stabilityLink(link: String): String =
                    if (stability) VkLinks.split(link).firstOrNull() ?: link else link
                var configuredVkLink = linkFor(ownCall)
                if (ownLinks != null) {
                    Log.i(TAG, "Expert mode: ${ownLinks.size} own VK link(s) stand in for the ${VkLinks.split(settings.vkLink).size} from the config")
                } else if (ownCall != null) {
                    Log.i(TAG, "VK link: the own call of the signed-in VK account stands in for the ${VkLinks.split(settings.vkLink).size} from the config")
                }
                var effectiveVkLink = stabilityLink(configuredVkLink)
                // The own call ended (VK: CALL_UNAVAILABLE): a new one, once a start.
                var renewedOwnCall = false
                suspend fun renewOwnCall(): Boolean {
                    if (ownCall == null || renewedOwnCall) return false
                    renewedOwnCall = true
                    Log.w(TAG, "The own VK call has ended — starting a new one")
                    appendLogLine(tunnelName, "Own VK call has ended — starting a new one")
                    vkAccount.forgetOwnCall()
                    OwnVkCall.ensure(context)
                    ownCall = vkAccount.ownCallOfCurrentSignIn()
                    configuredVkLink = linkFor(ownCall)
                    effectiveVkLink = stabilityLink(configuredVkLink)
                    return ownCall != null
                }
                val effectivePeerType = if (stability) "proxy_v2" else settings.peerType
                val effectiveWrapKey = if (stability) "" else settings.wrapKey
                Log.d(TAG, "Mode: ${if (stability) "Stability (proxy_v2, 1 link, no WRAP)" else "Speed (${settings.peerType}, ${VkLinks.split(configuredVkLink).size} links, WRAP=${settings.wrapKey.isNotBlank()})"}${if (!stability && ConnectionMode.mode(context) == ConnectionMode.Mode.COMPATIBLE) ", compatible mode not offered for this peer type" else ""}")

                // The config's count, then its fallback; nothing from the start
                // before (StreamCounts).
                val streamCountsToTry = StreamCounts.toTry(settings.streams, settings.fallbackStreams)

                val listenAddr = "127.0.0.1:${settings.localPort}"
                var ret = -1
                for ((attempt, streamsToTry) in streamCountsToTry.withIndex()) {
                    // A user-initiated stop (stopForTunnel) may have landed while a
                    // previous attempt was in flight. Don't start another proxy — that
                    // would just re-bind the listener the user already asked to tear down.
                    if (userInitiatedStop) {
                        Log.d(TAG, "Stop requested — abandoning TURN start")
                        break
                    }
                    if (attempt > 0 && networkMonitor.currentPath == null) {
                        // The workers sat parked for the whole window: no stream count
                        // fails differently on no network. Field log 2026-10-09: every
                        // connect without one took 30s at 8 streams, then 30s at 6.
                        Log.d(TAG, "No physical network — not trying $streamsToTry streams")
                        break
                    }
                    if (attempt > 0) {
                        Log.d(TAG, "falling back to $streamsToTry streams")
                        appendLogLine(tunnelName, "Retrying with $streamsToTry streams...")
                        TurnBackend.wgTurnProxyStop()
                        delay(100)
                    }

                    // Debug builds let a bench override the layout for this start
                    // (BenchOverrides); a release never reads the file.
                    val bench = if (BuildConfig.DEBUG) {
                        java.io.File(context.filesDir, BenchOverrides.FILE_NAME).takeIf { it.isFile }
                            ?.let { BenchOverrides.parse(it.readLines()) }
                    } else null
                    val streams = bench?.streams ?: streamsToTry
                    val streamsPerCred = bench?.streamsPerCred ?: settings.streamsPerCred
                    val turnIp = bench?.turnIp ?: settings.turnIp
                    val extraRelays = bench?.extraRelays ?: settings.extraRelays
                    val peer = bench?.peer ?: settings.peer
                    if (bench != null && !bench.isEmpty) {
                        Log.i(TAG, "Bench overrides: streams=$streams spc=$streamsPerCred turnip=[$turnIp] extra=[$extraRelays]${if (bench.peer != null) " peer=[$peer]" else ""} (config: streams=$streamsToTry spc=${settings.streamsPerCred} turnip=[${settings.turnIp}] extra=[${settings.extraRelays}])")
                    }
                    // Before the start, not after: a proxy started with the screen
                    // off (always-on VPN, a reconnect at night) counts its first
                    // keepalive on the right grid.
                    pushEconomy()
                    // The VK session for when VK refuses anonymous joins (VkAccount);
                    // set every start, so a sign-in or sign-out applies at the next.
                    // None unless the user chose their own account: VK Teams and our
                    // server do not go to VK as anyone.
                    val vkCookie = if (!asAccount) "" else vkAccount.cookieHeader().orEmpty()
                    TurnBackend.wgSetVkAccount(vkCookie, if (vkCookie.isEmpty()) "" else vkUserAgent.orEmpty())
                    // And where the credentials come from, with the app's session
                    // for our server (its /api/v1/turn-creds checks the subscription).
                    // VK Teams falls back on our server: it gets the session too.
                    TurnBackend.wgSetCredsSource(
                        CredentialSource.nativeName(credSource),
                        if (!asAccount) AuthStore.getInstance(context).getAccessToken().orEmpty() else "",
                        BuildConfig.VERSION_NAME.substringBefore("-"),
                    )
                    fun startProxy() = TurnBackend.wgTurnProxyStart(
                        peer, effectiveVkLink, settings.mode, streams,
                        if (settings.useUdp) 1 else 0,
                        listenAddr,
                        turnIp,
                        settings.turnPort,
                        effectivePeerType,
                        streamsPerCred,
                        settings.watchdogTimeout,
                        effectiveWrapKey,
                        extraRelays
                    )
                    ret = startProxy()
                    if (ret == START_CALL_UNAVAILABLE && renewOwnCall()) {
                        TurnBackend.wgTurnProxyStop()
                        delay(100)
                        ret = startProxy()
                    }

                    if (ret == START_SERVER_CREDS_UNAUTHORIZED || ret == START_SERVER_CREDS_UNAVAILABLE ||
                        ret == START_SERVER_UNREACHABLE
                    ) {
                        // Our server refused the app's session, had nothing to give, or
                        // could not be reached from this network at all: no stream count
                        // changes either. The text names the way out, the user's own VK
                        // account in Settings among it.
                        val msg = context.getString(
                            when (ret) {
                                START_SERVER_CREDS_UNAUTHORIZED -> R.string.turn_server_creds_refused
                                START_SERVER_UNREACHABLE -> R.string.turn_server_unreachable
                                else -> R.string.turn_server_creds_unavailable
                            }
                        )
                        Log.e(TAG, "TURN: $msg")
                        appendLogLine(tunnelName, msg)
                        throw TurnStartFatal(ret, msg)
                    }

                    if (ret == START_VK_ACCOUNT_BANNED) {
                        // VK says the account itself is deleted, blocked or frozen:
                        // the same sign-in will not do, another account might.
                        vkAccount.signOut()
                        vkAccount.setRequired(true)
                        val msg = context.getString(R.string.turn_vk_account_banned)
                        Log.e(TAG, "TURN: $msg")
                        appendLogLine(tunnelName, msg)
                        throw TurnStartFatal(START_CALL_REQUIRES_AUTH, msg, accountRejected = true, accountBanned = true)
                    }

                    if (ret == START_VK_ACCOUNT_REJECTED) {
                        // VK no longer takes the saved session: forget it, and the
                        // connect screen asks for a new sign-in as for none at all.
                        vkAccount.signOut()
                        vkAccount.setRequired(true)
                        val msg = context.getString(R.string.turn_vk_login_rejected)
                        Log.e(TAG, "TURN: $msg")
                        appendLogLine(tunnelName, msg)
                        throw TurnStartFatal(START_CALL_REQUIRES_AUTH, msg, accountRejected = true)
                    }

                    if (ret == START_CALL_REQUIRES_AUTH) {
                        vkAccount.setRequired(true)
                        val msg = context.getString(R.string.turn_call_requires_auth)
                        Log.e(TAG, "TURN: $msg")
                        appendLogLine(tunnelName, msg)
                        throw TurnStartFatal(ret, msg)
                    }

                    if (ret == START_CALL_UNAVAILABLE) {
                        // Dead call: the VK call ended/was deleted or the join link is
                        // invalid. No captcha, credential rotation or stream count can
                        // revive a call that no longer exists — abort without retrying.
                        val msg = context.getString(R.string.turn_call_unavailable)
                        Log.e(TAG, "TURN: $msg")
                        appendLogLine(tunnelName, msg)
                        throw TurnStartFatal(ret, msg)
                    }

                    if (ret == START_VK_UNREACHABLE) {
                        // No credentials, and VK never sent a byte back over this
                        // network: no internet, no balance, or a filter in front of
                        // VK. Another stream count is the same 30s over again — the
                        // count is irrelevant before there are credentials to use it.
                        val msg = context.getString(R.string.turn_vk_unreachable)
                        Log.e(TAG, "TURN: VK unreachable from this network — not retrying other stream counts")
                        appendLogLine(tunnelName, "VK unreachable from this network — not retrying other stream counts")
                        throw TurnVkUnreachable(msg)
                    }

                    if (ret == START_LOCAL_PORT_BUSY) {
                        // Another app holds WireGuard's local port: no stream count,
                        // transport or credential gets past that, and the relays were
                        // never asked, so nothing is booked toward the DNS mode.
                        val msg = context.getString(R.string.wgk_local_port_busy, settings.localPort)
                        Log.e(TAG, "TURN: local port $listenAddr is taken — not retrying other stream counts")
                        appendLogLine(tunnelName, "Local port $listenAddr is taken by another app — not retrying other stream counts")
                        throw LocalPortBusy(msg)
                    }

                    if (ret == START_SERVER_SILENT) {
                        // The relays answered and the server behind them did not
                        // (peer_silence.go): no stream count reaches it. berlin2,
                        // 2026-12-05: the 6-stream retry after it was 30 s more and
                        // about ten allocations more on every connect.
                        val msg = "TURN: the relays answered, the server behind them did not — not retrying other stream counts"
                        Log.e(TAG, msg)
                        appendLogLine(tunnelName, msg)
                        break
                    }

                    if (ret == -3) {
                        // Captcha lockout: every credential pre-fetch failed because the
                        // captcha could not be solved. Stream count is irrelevant to a
                        // captcha challenge, so trying the next count would only reset the
                        // native lockout and re-trigger the captcha flow. Abort the start.
                        val msg = "TURN start aborted: captcha unsolved, not retrying other stream counts"
                        Log.e(TAG, msg)
                        appendLogLine(tunnelName, msg)
                        break
                    }

                    if (ret == 0) {
                        // The native stop in stopForTunnel runs without operationMutex so
                        // it can interrupt an in-flight start. If it raced ahead of this
                        // wgTurnProxyStart — before the proxy registered its cancel hook —
                        // it missed the listener and left UDP :9000 bound. Now that the
                        // proxy is up (and cancellable), honor that stop by tearing it down.
                        if (userInitiatedStop) {
                            Log.w(TAG, "Stop requested during startup — stopping freshly started proxy")
                            TurnBackend.wgTurnProxyStop()
                            instance.running = false
                            return@withContext false
                        }
                        instance.running = true
                        startedOnOwnCall = ownCall != null
                        // Through without an account: VK Teams, or our server behind it
                        // (vk_teams.go). Not a word on that from our server alone.
                        if (vkCookie.isEmpty() && !fromServer) vkAccount.setRequired(false)
                        val streamInfo = if (attempt > 0) " (via fallback $streamsToTry streams)" else ""
                        val msg = "TURN started for tunnel \"$tunnelName\" listening on $listenAddr$streamInfo"
                        Log.d(TAG, msg)
                        appendLogLine(tunnelName, msg)
                        return@withContext true
                    }

                    Log.e(TAG, "Failed to start TURN proxy with $streamsToTry streams (error $ret)")
                }

                val msg = "Failed to start TURN proxy (error $ret)"
                Log.e(TAG, msg)
                appendLogLine(tunnelName, msg)
                if ((ret == START_RELAYS_SILENT || ret == START_SERVER_SILENT) &&
                    !userInitiatedStop && currentCoroutineContext().isActive
                ) {
                    // Credentials in hand, and no relay carried a byte of the data
                    // plane over this transport: the relays did not answer — what
                    // the DNS mode is offered for once the other transport fails
                    // the same way (DnsOffer). This, more often than a missing
                    // handshake, is how a dead transport ends a connect: home
                    // Wi-Fi with UDP to the relays dead (2026-11-04), every relay
                    // silent at Allocate, error -1 with 10 and then 6 streams.
                    val overTcp = relayOverTcp(settings)
                    DnsOffer.noteFailure(context, overTcp, physicalNetworkHandle)
                    if (ret == START_SERVER_SILENT)
                        throw ServerSilent(context.getString(R.string.turn_server_silent), overTcp)
                    throw RelaysUnanswered(context.getString(R.string.turn_start_failed), overTcp)
                }
                false
            } finally {
                operationMutex.unlock()
            }
        }

    /**
     * The DNS mode's start: the native DNS transport takes WireGuard's datagrams
     * on the same local port the TURN proxy would, and carries them through the
     * DNS tunnel to our gate and on to the config's TURN proxy server. No VK on
     * the way: no own call, no sign-in, no credentials. The start returns once
     * the port is bound; the tunnel comes up behind it, and the handshake wait
     * (TunnelManager) judges whether it did.
     */
    private suspend fun startDnsForTunnel(tunnelName: String, settings: TurnSettings): Boolean =
        withContext(Dispatchers.IO) {
            operationMutex.lock()
            try {
                if (userInitiatedStop) return@withContext false
                val instance = instances.getOrPut(tunnelName) { Instance() }
                TurnBackend.wgTurnProxyStop()
                TurnBackend.wgDnsTransportStop()
                if (!TurnBackend.waitForVpnServiceRegistered(2000)) {
                    Log.e(TAG, "TIMEOUT waiting for JNI registration!")
                    return@withContext false
                }
                // The network and its resolvers are native's already (pushNetwork):
                // the transport waits for a network itself and moves with it.
                val config = JSONObject()
                    .put("local_port", settings.localPort)
                    .put("peer", settings.peer)
                    .put("wrap_key", settings.wrapKey)
                    .put("transport", "auto")
                val ret = TurnBackend.wgDnsTransportStart(config.toString())
                if (ret == TurnBackend.DNS_TRANSPORT_LISTEN) {
                    val msg = "DNS mode did not start: local port 127.0.0.1:${settings.localPort} is taken by another app"
                    Log.e(TAG, msg)
                    appendLogLine(tunnelName, msg)
                    throw LocalPortBusy(context.getString(R.string.wgk_local_port_busy, settings.localPort))
                }
                if (ret != TurnBackend.DNS_TRANSPORT_OK) {
                    val msg = "DNS mode did not start (error $ret)"
                    Log.e(TAG, msg)
                    appendLogLine(tunnelName, msg)
                    throw DnsModeFailed(context.getString(R.string.wgk_dns_failed_start))
                }
                if (userInitiatedStop) {
                    TurnBackend.wgDnsTransportStop()
                    return@withContext false
                }
                instance.running = true
                startedOnOwnCall = false
                val msg = "DNS mode started for tunnel \"$tunnelName\" on 127.0.0.1:${settings.localPort}"
                Log.i(TAG, msg)
                appendLogLine(tunnelName, msg)
                true
            } finally {
                operationMutex.unlock()
            }
        }

    /** The DNS transport's state, or null when it is not running. */
    fun dnsStatus(): DnsStatus? {
        val json = TurnBackend.wgDnsTransportStatus() ?: return null
        return try {
            val o = JSONObject(json)
            if (!o.optBoolean("running")) null
            else DnsStatus(
                state = o.optString("state"),
                sessions = o.optInt("sessions"),
                lastError = o.optString("last_error"),
            )
        } catch (e: Exception) {
            null
        }
    }

    /**
     * The streams carrying the tunnel for the screen ([com.wireguard.android.fragment.TunnelStatePolicy]):
     * the TURN proxy's, or in the DNS mode 1 while its stream is up and 0 while
     * it is being raised again; -1 with nothing running.
     */
    fun readyStreams(): Int {
        if (!dnsModeActive) return TurnBackend.wgTurnReadyStreams()
        val status = dnsStatus() ?: return -1
        return if (status.state == DnsStatus.STATE_UP) 1 else 0
    }

    data class DnsStatus(val state: String, val sessions: Int, val lastError: String) {
        companion object {
            const val STATE_UP = "up"
        }
    }

    /**
     * Signal an imminent user-initiated stop without touching the native proxy.
     * Setting userInitiatedStop / clearing the active session here, BEFORE the
     * WireGuard backend is torn down, makes a start still in flight abandon
     * itself instead of bringing a proxy up after the user disconnected.
     */
    fun beginUserStop() {
        endSession()
    }

    suspend fun stopForTunnel(tunnelName: String) =
        withContext(Dispatchers.IO) {
            beginUserStop()

            // Stop the proxy BEFORE acquiring the mutex so an in-flight start
            // (which holds the mutex for the whole native call) is interrupted
            // immediately instead of after its 30s startup window.
            TurnBackend.wgTurnProxyStop()
            TurnBackend.wgDnsTransportStop()

            // Only now drop the VpnService reference. Clearing it first pulled the
            // protect()/bindSocket globals out from under workers that were still
            // dialing for the whole drain window.
            TurnBackend.onVpnServiceCreated(null)

            operationMutex.lock()
            try {
                // Authoritative stop, serialized strictly after any in-flight
                // start. If a start raced ahead and armed its cancel only after
                // the pre-mutex stop ran, that proxy is still torn down here.
                TurnBackend.wgTurnProxyStop()
                TurnBackend.wgDnsTransportStop()
                instances[tunnelName]?.running = false
                dnsModeActive = false
                val msg = "TURN stopped for tunnel \"$tunnelName\""
                Log.d(TAG, msg)
                appendLogLine(tunnelName, msg)
            } finally {
                operationMutex.unlock()
            }
        }

    /**
     * The device was just unlocked ([com.wireguard.android.util.ScreenStateMonitor.userPresent]):
     * the native streams ask their relays whether they survived the pause, so a
     * stream whose NAT mapping died while the phone lay idle is recycled within a
     * round trip of the unlock rather than when the 90s detector gets to it. Only
     * while a proxy is running — the native side is a no-op otherwise too — and
     * off the main thread: the call is a JNI hop that takes a Go mutex.
     */
    fun onUserPresent() {
        if (activeTunnelName == null) return
        scope.launch { TurnBackend.wgTurnProxyWake() }
    }

    /**
     * The screen went off or came on, or the user moved the switch: the native
     * layer is told whether its keepalives may go out half as often
     * ([BatteryEconomy]). Only while a proxy is running — every start tells it
     * anew (see [pushEconomy]) — and off the main thread, as [onUserPresent].
     */
    fun onEconomyChanged() {
        if (activeTunnelName == null) return
        scope.launch { pushEconomy() }
    }

    /**
     * Read and told under one lock: of two calls racing on the IO pool, the one
     * that tells last has read last, so a screen that went off and on at once
     * cannot leave the native layer with the older word.
     */
    private fun pushEconomy() {
        synchronized(economyLock) {
            TurnBackend.wgTurnProxySetEconomy(
                BatteryEconomy.asks(BatteryEconomy.isEnabled(context), ScreenStateMonitor.screenOn.value)
            )
        }
    }

    fun isRunning(tunnelName: String): Boolean {
        return instances[tunnelName]?.running == true
    }

    fun getLog(tunnelName: String): String {
        return instances[tunnelName]?.log?.toString() ?: ""
    }

    fun clearLog(tunnelName: String) {
        instances[tunnelName]?.log?.setLength(0)
    }

    fun appendLogLine(tunnelName: String, line: String) {
        val instance = instances.getOrPut(tunnelName) { Instance() }
        val builder = instance.log
        synchronized(builder) {
            if (builder.isNotEmpty()) {
                builder.append('\n')
            }
            builder.append(line)
            if (builder.length > MAX_LOG_CHARS) builder.delete(0, builder.length - MAX_LOG_CHARS)
        }
    }

    /**
     * Returns a string representation of the network type (wifi, cellular, lan, unknown).
     */
    private fun getNetworkTypeString(network: Network?): String {
        if (network == null) return "unknown"

        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = cm.getNetworkCapabilities(network)

        return when {
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "wifi"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "cellular"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "lan"
            else -> "unknown"
        }
    }

    companion object {
        private const val TAG = "WireGuard/TurnProxyManager"
        private const val MAX_LOG_CHARS = 128 * 1024

        // How long a connect that knows no network waits for Android's answer to
        // being asked again (a fresh registration answers within milliseconds).
        private const val NETWORK_REASK_WAIT_MS = 1_500L

        /**
         * wgTurnProxyStart: the startup window closed without a stream proving its
         * data plane, while VK answered (startTimeoutCode in start_outcome.go).
         */
        const val START_RELAYS_SILENT = -1

        /** wgTurnProxyStart: the call refuses anonymous joins (CALL_REQUIRES_AUTH). */
        const val START_CALL_REQUIRES_AUTH = -2

        /** wgTurnProxyStart: the call has ended or the link is wrong. */
        const val START_CALL_UNAVAILABLE = -4

        /**
         * wgTurnProxyStart: no credentials, and VK never answered over this network
         * (start_outcome.go). Not fatal — the network may come back — but no other
         * stream count can do better.
         */
        const val START_VK_UNREACHABLE = -5

        /**
         * wgTurnProxyStart: VK no longer accepts the signed-in VK session
         * ([VkAccount], start_outcome.go). Surfaced as [START_CALL_REQUIRES_AUTH]
         * once the session is forgotten.
         */
        const val START_VK_ACCOUNT_REJECTED = -6

        /** wgTurnProxyStart: VK says the signed-in account is deleted or banned (start_outcome.go). */
        const val START_VK_ACCOUNT_BANNED = -7

        /**
         * wgTurnProxyStart: the credentials come from our server ([CredentialSource]),
         * and it will not serve the app's session — unknown, or the subscription ran
         * out (start_outcome.go).
         */
        const val START_SERVER_CREDS_UNAUTHORIZED = -8

        /**
         * wgTurnProxyStart: the credentials come from our server, and it gave none:
         * none ready, or it throttles (start_outcome.go).
         */
        const val START_SERVER_CREDS_UNAVAILABLE = -9

        /**
         * wgTurnProxyStart: the credentials come from our server, and it could not be
         * reached at all, directly or through the DNS tunnel: this network does not
         * let the app through (start_outcome.go). Not "try later", as -9 says: a
         * user's log of 2026-12-04 had the server answering from elsewhere.
         */
        const val START_SERVER_UNREACHABLE = -10

        /**
         * wgTurnProxyStart: the relays answered — took the allocations and granted
         * the server permission — and the server behind them did not, through any
         * of them (start_outcome.go, peer_silence.go). No stream count reaches it;
         * the bot may have moved the user to another server ([ServerSilent]).
         */
        const val START_SERVER_SILENT = -11

        /**
         * wgTurnProxyStart: WireGuard's local port could not be bound — another app
         * holds it (start_outcome.go). VK was never asked; [LocalPortBusy].
         */
        const val START_LOCAL_PORT_BUSY = -12
    }
}

/**
 * A TURN start refused with a code no retry can fix — [TurnProxyManager.START_CALL_REQUIRES_AUTH]
 * or [TurnProxyManager.START_CALL_UNAVAILABLE]. The message is the user-facing text.
 */
class TurnStartFatal(
    val code: Int,
    message: String,
    /** VK no longer takes the saved VK sign-in ([VkAccount] has forgotten it). */
    val accountRejected: Boolean = false,
    /** VK says that account is deleted or banned: another account is what to ask for. */
    val accountBanned: Boolean = false,
) : Exception(message)

/**
 * A TURN start that got no credentials because VK never answered over the
 * current network ([TurnProxyManager.START_VK_UNREACHABLE]). Unlike
 * [TurnStartFatal] it says nothing about the config: the next try on a working
 * network can succeed. The message is the user-facing text.
 */
class TurnVkUnreachable(message: String) : Exception(message)

/**
 * WireGuard's local port (127.0.0.1, [TurnSettings.localPort]) is taken by another
 * app, most likely another VPN client whose proxy kept it after its VPN was taken
 * away. Says nothing about the network, VK or the server: not a reason to offer
 * the DNS mode, which binds the same port. The message is the user-facing text.
 */
class LocalPortBusy(message: String) : Exception(message)

/**
 * The DNS mode ([ConnectionMode.Mode.DNS]) could not connect. The message is
 * the user-facing text.
 */
class DnsModeFailed(message: String) : Exception(message)
