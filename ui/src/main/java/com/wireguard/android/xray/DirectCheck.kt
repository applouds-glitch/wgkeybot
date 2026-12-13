/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import android.net.Network
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Is the network itself whitelist-only? Asked once a VLESS connect got nothing
 * through the tunnel and the tunnel is down again: two plain HTTPS GETs from
 * this process over the physical network, at the same time — Google's
 * generate_204 (what the probe asks through the tunnel; ok only on 204) and
 * api.vk.ru (a VK host the Whitelists way itself depends on; ok on any HTTP
 * answer: reaching it is the point). Ported from the iOS client (a85d54f,
 * 2026-12-13: `XrayDirectProbe`, `Vless.directCheckInApp`), with the same hosts,
 * rules and verdicts. iOS asks while the probe still fails, from the extension
 * that may stay up; here a failed probe takes the tunnel down anyway, so the
 * check runs after that, outside it.
 *
 * Results are classes only ("ok", "timeout", "http 302", an exception's
 * name): no address, no URL, safe to log.
 */
object DirectCheck {

    /** Same as iOS `probeURLString`: the default probe, not a debug override. */
    private const val GOOGLE_URL = XrayOverrides.DEFAULT_PROBE_URL
    private const val DOMESTIC_URL = "https://api.vk.ru/"

    /** Per request, as iOS `directCheckTimeout`. */
    const val TIMEOUT_MS = 5_000L

    enum class Verdict {
        /** Google does not get through, the domestic host does: only whitelisted sites pass. */
        WHITELIST,

        /** Google gets through: the VLESS server is the problem. */
        SERVER,

        /** Neither: no network to speak of. */
        OFFLINE,
    }

    data class Result(val google: String, val domestic: String, val ms: Long) {
        val verdict: Verdict get() = verdictOf(google, domestic)
    }

    fun verdictOf(google: String, domestic: String): Verdict = when {
        google == OK -> Verdict.SERVER
        domestic == OK -> Verdict.WHITELIST
        else -> Verdict.OFFLINE
    }

    /** The class one answer gets: [OK] when [accept] takes its status. */
    internal fun classOf(code: Int, accept: (Int) -> Boolean): String = if (accept(code)) OK else "http $code"

    internal const val OK = "ok"

    /**
     * Both requests over [network] (the physical one; null — the default), in
     * parallel, each bounded by [TIMEOUT_MS]. Blocking; call it off the main thread.
     */
    fun run(network: Network?): Result {
        val started = System.currentTimeMillis()
        val pool = Executors.newFixedThreadPool(2)
        try {
            val google = pool.submit<String> { get(network, GOOGLE_URL) { it == 204 } }
            val domestic = pool.submit<String> { get(network, DOMESTIC_URL) { it in 100..599 } }
            return Result(await(google), await(domestic), System.currentTimeMillis() - started)
        } finally {
            pool.shutdownNow()
        }
    }

    /** A request whose connect and read timeouts both ran still ends in time. */
    private fun await(f: Future<String>): String = try {
        f.get(TIMEOUT_MS * 2 + 500, TimeUnit.MILLISECONDS)
    } catch (_: TimeoutException) {
        f.cancel(true)
        "timeout"
    } catch (e: Exception) {
        (e.cause ?: e).javaClass.simpleName
    }

    private fun get(network: Network?, url: String, accept: (Int) -> Boolean): String {
        val u = URL(url)
        val conn = (network?.openConnection(u) ?: u.openConnection()) as HttpURLConnection
        return try {
            conn.connectTimeout = TIMEOUT_MS.toInt()
            conn.readTimeout = TIMEOUT_MS.toInt()
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            classOf(conn.responseCode, accept)
        } catch (_: SocketTimeoutException) {
            "timeout"
        } catch (e: Exception) {
            e.javaClass.simpleName
        } finally {
            conn.disconnect()
        }
    }
}
