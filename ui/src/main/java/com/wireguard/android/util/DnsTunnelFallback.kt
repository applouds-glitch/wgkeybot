/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.util

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.util.Log
import com.wireguard.android.Application
import com.wireguard.android.BuildConfig
import com.wireguard.android.backend.TurnBackend
import com.wireguard.android.turn.BenchOverrides
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.InetAddress

/**
 * Our API through the DNS tunnel (native dnstun_side.go), for [ApiClient] when
 * the direct request cannot get through.
 *
 * WHY. Under the RTK whitelist on 2026-11-11 the config API reset TLS while the
 * VK relays still worked, so a user whose config had to be fetched again had
 * no way to get it. On 2026-12-03 a config import through the tunnel took about
 * 3 s on the Pixel over the ten best open resolvers, which the native library
 * keeps built in and masked (dnstun/builtin.go): the app names no server, key
 * or resolver, only the current network's own DNS servers, tried first — on a
 * hotspot the operator's resolver carried the tunnel.
 *
 * Only a failure to reach the API counts ([worthTunnel]): an answer from the API
 * itself (401, 426, any status) is the API's word, and asking it again through
 * the tunnel would get the same.
 *
 * Never while our own WireGuard tunnel is up or being raised ([ourTunnelUp]),
 * whatever asked — a refresh tapped with the tunnel up above all (the user's
 * rule, 2026-12-03). The app's own requests then go through the tunnel
 * (GoBackend keeps the app inside it), so a direct request that fails says the
 * tunnel is not carrying, not that a whitelist stands in the way; and the DNS
 * tunnel would send its queries past the VPN, over the physical network.
 */
object DnsTunnelFallback {
    private const val TAG = "WireGuard/DnsTunnel"

    /**
     * The whole tunnel call, session and request. A session came up in 2-5 s on
     * 2026-12-03 and the import's request took about a second more; 45 s leaves
     * room for a slow resolver pool without holding a refresh for minutes.
     */
    const val TIMEOUT_MS = 45_000

    /** TLS session tickets through the tunnel, so the first request after a restart resumes. */
    private const val TICKET_FILE = "dnstun_tls.json"

    sealed class Result {
        data class Ok(val code: Int, val body: String, val transport: String?) : Result()

        /** [reason]: native's "config", "no_session" or "request"; null for the app's own failures. */
        data class Failed(val reason: String?, val message: String?) : Result()
    }

    /** The tunnel's failure, added as suppressed to the direct request's exception. */
    class TunnelFailedException(failure: Result.Failed) :
        IOException("DNS tunnel failed (${failure.reason ?: "app"}): ${failure.message ?: ""}")

    /** The debug override skipped the direct request ([skipDirect]). */
    class DirectSkippedException : IOException("direct request skipped (debug api=dnstun)")

    /**
     * Whether a failed direct request is worth the tunnel: any [IOException] —
     * no DNS answer, a connect timeout (a whitelist drops the SYN), a TLS reset
     * (RTK, 2026-11-11), a connection cut mid-body — unless our own tunnel is up
     * or being raised. An HTTP status never reaches here as an exception of this
     * kind.
     */
    fun worthTunnel(e: Exception, ourTunnelUp: Boolean): Boolean = e is IOException && !ourTunnelUp

    /**
     * [com.wireguard.android.model.TunnelManager.tunnelUpOrRising], for the
     * API client's IO thread. Asked before the direct request and again after it
     * fails: a connect can take the tunnel up during the direct request's wait.
     */
    fun ourTunnelUp(): Boolean = runBlocking { Application.getTunnelManager().tunnelUpOrRising() }

    /** The tunnel config for native: no server of the app's own, so the built-in one. */
    fun configJson(resolvers: List<String>, ticketFile: String?, timeoutMs: Int): String =
        JSONObject().apply {
            put("resolvers", JSONArray().apply { resolvers.forEach { put(it) } })
            if (ticketFile != null) put("ticket_file", ticketFile)
            put("timeout_ms", timeoutMs)
        }.toString()

    /**
     * The network's DNS servers as native takes them: a link-local address needs
     * its interface, which the tunnel's sockets do not bind to, so it is left
     * out; any scope suffix goes.
     */
    fun usableResolvers(servers: List<InetAddress>): List<String> =
        servers.filterNot { it.isLinkLocalAddress || it.isAnyLocalAddress || it.isLoopbackAddress }
            .mapNotNull { it.hostAddress?.substringBefore('%') }
            .distinct()

    /** native's JSON answer; anything unreadable is a failure. */
    fun parse(json: String?): Result {
        val obj = try {
            JSONObject(json ?: return Result.Failed(null, "no answer"))
        } catch (_: Exception) {
            return Result.Failed(null, "unreadable answer")
        }
        if (obj.optString("status") != "ok" || !obj.has("code"))
            return Result.Failed(obj.optString("reason").ifEmpty { null }, obj.optString("message").ifEmpty { null })
        return Result.Ok(obj.optInt("code"), obj.optString("body"), obj.optString("transport").ifEmpty { null })
    }

    /**
     * Debug builds: `api=dnstun` in `files/ab.txt` (see turn.BenchOverrides)
     * skips the direct request, so the tunnel path can be checked on a network
     * that reaches the API. Not while our tunnel is up: [ApiClient] asks
     * [ourTunnelUp] first and goes direct then.
     */
    fun skipDirect(lines: List<String>): Boolean = lines.any { line ->
        val parts = line.split('=', limit = 2)
        parts.size == 2 && parts[0].trim() == "api" && parts[1].trim() == "dnstun"
    }

    fun skipDirect(context: Context): Boolean {
        if (!BuildConfig.DEBUG) return false
        val file = File(context.filesDir, BenchOverrides.FILE_NAME)
        return file.isFile && skipDirect(runCatching { file.readLines() }.getOrDefault(emptyList()))
    }

    /**
     * GETs [url] with [headers] through the tunnel. Blocking for up to
     * [TIMEOUT_MS]: called on an IO thread, as [ApiClient] is. The log names the
     * outcome only: the URL may carry the config token, the body a private key.
     */
    fun get(context: Context, url: String, headers: Map<String, String>): Result {
        val network = physicalNetwork(context)
            ?: return Result.Failed(null, "no network").also { Log.i(TAG, "no physical network: not trying the tunnel") }
        val resolvers = networkResolvers(context, network)
        val config = configJson(resolvers, File(context.filesDir, TICKET_FILE).path, TIMEOUT_MS)
        Log.i(TAG, "trying the API through the DNS tunnel (${resolvers.size} resolver(s) of the network first)")
        val json = try {
            // The backend's construction is what loads the native library.
            runBlocking { Application.getBackend() }
            TurnBackend.wgDnsTunnelGet(config, url, JSONObject(headers as Map<*, *>).toString())
        } catch (e: UnsatisfiedLinkError) {
            // A build whose native library predates the entry point.
            Log.e(TAG, "native DNS tunnel unavailable", e)
            return Result.Failed(null, "native DNS tunnel unavailable")
        }
        return parse(json).also {
            when (it) {
                is Result.Ok -> Log.i(TAG, "API through the DNS tunnel: HTTP ${it.code} over ${it.transport}")
                is Result.Failed -> Log.w(TAG, "DNS tunnel failed (${it.reason ?: "app"}): ${it.message}")
            }
        }
    }

    /**
     * The network the tunnel's resolver sockets will leave through: Android's
     * default when it is not a VPN (ours while the tunnel is up), else the first
     * other network with internet. Null with none: no tunnel can work then.
     */
    @Suppress("DEPRECATION") // allNetworks: the only list of networks without a callback
    private fun physicalNetwork(context: Context): Network? {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        fun physical(n: Network): Boolean {
            val caps = cm.getNetworkCapabilities(n) ?: return false
            return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        }
        cm.activeNetwork?.takeIf(::physical)?.let { return it }
        return cm.allNetworks.firstOrNull(::physical)
    }

    private fun networkResolvers(context: Context, network: Network): List<String> {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return emptyList()
        return usableResolvers(cm.getLinkProperties(network)?.dnsServers.orEmpty())
    }
}
