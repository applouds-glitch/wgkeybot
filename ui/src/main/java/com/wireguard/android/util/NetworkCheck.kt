/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import com.wireguard.android.BuildConfig
import com.wireguard.android.turn.BenchOverrides
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.abs

/**
 * Why a connect fails when the VPN is not the reason: the network waits for a
 * sign-in (a hotel's or a café's Wi-Fi), or the device's date is wrong (a TV
 * box without a clock battery; every TLS handshake fails then). Both looked
 * like a broken VPN: the failure's text was about relays or VK, and VLESS said
 * nothing at all. Ported from the iOS client (5f6914d, 2026-12-19:
 * `NetworkCheck`).
 *
 * Asked by the main screen once a connect has failed and the tunnel is down:
 * what Android itself says about the network (its own captive-portal check),
 * then one request without TLS to Google's connectivity-check page, the one
 * that check uses — without TLS because a wrong date fails TLS, and a sign-in
 * page takes over plain HTTP only. It carries nothing about the user. No
 * answer is no conclusion: a whitelist-only network does not let Google
 * through, and neither problem is told apart there.
 *
 * The request is written to a socket by hand: the platform's HTTP stack
 * refuses cleartext for this app, and the answer is judged as it arrives.
 *
 * The verdict ([evaluate]) is pure, so that JVM tests pin it.
 */
object NetworkCheck {

    enum class Problem { SIGN_IN, WRONG_DATE }

    sealed interface Verdict {
        /** The answer is not all here yet. */
        data object More : Verdict

        /** [detail] is a class for the log ("http 302", "clock -86400 s"): no address, no page. */
        data class Done(val problem: Problem?, val detail: String) : Verdict
    }

    private const val HOST = "connectivitycheck.gstatic.com"
    private const val PATH = "/generate_204"

    /** What "Open the sign-in page" opens: any plain-HTTP page, which the network answers with its own. */
    const val SIGN_IN_PAGE = "http://$HOST$PATH"

    /** For the whole check, name lookup included. */
    const val TIMEOUT_MS = 3_000L
    private const val MAX_BYTES = 8 * 1024

    /** How far the clock may be off before the date is called wrong. */
    const val MAX_CLOCK_SKEW_MS = 10 * 60_000L

    /**
     * Reads [response], the bytes so far of the answer to the request as
     * text. [signInPossible]: a sign-in is told only on Wi-Fi or Ethernet —
     * on a cellular network it is the operator that redirects (no balance, a
     * block), and there is nowhere to sign in.
     */
    fun evaluate(response: String, isFinal: Boolean, signInPossible: Boolean, nowMs: Long): Verdict {
        val headEnd = response.indexOf("\r\n\r\n")
        if (headEnd < 0) return if (isFinal) Verdict.Done(null, "no answer") else Verdict.More
        val lines = response.substring(0, headEnd).split("\r\n")
        val status = lines[0].split(' ').filter { it.isNotEmpty() }
        val code = status.getOrNull(1)?.toIntOrNull()
        if (code == null || !status[0].startsWith("HTTP/")) return Verdict.Done(null, "not http")
        val signIn = Problem.SIGN_IN.takeIf { signInPossible }

        // 511 is Network Authentication Required (RFC 6585).
        if (code in 300..399 || code == 511) return Verdict.Done(signIn, "http $code")
        if (code == 200) {
            // The real page is a 204 without a body; a page here is the network's own.
            if (response.substring(headEnd + 4).isNotBlank()) return Verdict.Done(signIn, "http 200 with a page")
            return if (isFinal) Verdict.Done(null, "http 200, empty") else Verdict.More
        }
        if (code != 204) return Verdict.Done(null, "http $code")

        // Google's own answer: the clock is checked against it. Age is there
        // only if a cache answered — then Date is when the cache got it.
        val headers = lines.drop(1).mapNotNull { line ->
            val colon = line.indexOf(':')
            if (colon <= 0) null else line.substring(0, colon).trim().lowercase(Locale.ROOT) to line.substring(colon + 1).trim()
        }.toMap()
        val stamp = headers["date"]?.let(::httpDate) ?: return Verdict.Done(null, "http 204 without a date")
        val real = stamp + (headers["age"]?.toLongOrNull()?.coerceAtLeast(0) ?: 0) * 1000
        val skew = nowMs - real
        return Verdict.Done(Problem.WRONG_DATE.takeIf { abs(skew) > MAX_CLOCK_SKEW_MS }, "clock ${skew / 1000} s")
    }

    private fun httpDate(value: String): Long? = try {
        SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss zzz", Locale.US)
            .apply { timeZone = TimeZone.getTimeZone("GMT") }
            .parse(value)?.time
    } catch (_: Exception) {
        null
    }

    /** Debug builds: `netcheck=signin|date` in `files/ab.txt` is the answer, nothing is asked. */
    fun override(lines: List<String>): Problem? {
        val value = lines.mapNotNull { line ->
            val parts = line.split('=', limit = 2)
            if (parts.size == 2 && parts[0].trim() == "netcheck") parts[1].trim() else null
        }.lastOrNull()
        return when (value) {
            "signin" -> Problem.SIGN_IN
            "date" -> Problem.WRONG_DATE
            else -> null
        }
    }

    // ── Android ────────────────────────────────────────────────────────────────

    /**
     * The check over [network] (the physical one; null — the default), at
     * most [TIMEOUT_MS]. Blocking; call it off the main thread, with the
     * tunnel down.
     */
    fun run(context: Context, network: Network?): Verdict.Done {
        debugOverride(context)?.let { return Verdict.Done(it, "debug override") }
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = (network ?: cm.activeNetwork)?.let(cm::getNetworkCapabilities)
        val signInPossible = caps != null &&
            (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
        // Android found the sign-in page itself; the clock is not the question then.
        if (signInPossible && caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true)
            return Verdict.Done(Problem.SIGN_IN, "the system's check")

        val pool = Executors.newSingleThreadExecutor()
        val socket = AtomicReference<Socket?>()
        return try {
            pool.submit<Verdict.Done> { ask(network, signInPossible, socket) }.get(TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            Verdict.Done(null, "timeout")
        } catch (e: Exception) {
            Verdict.Done(null, (e.cause ?: e).javaClass.simpleName)
        } finally {
            // Ends a read still waiting; a name lookup still waiting ends by itself.
            runCatching { socket.get()?.close() }
            pool.shutdownNow()
        }
    }

    private fun ask(network: Network?, signInPossible: Boolean, holder: AtomicReference<Socket?>): Verdict.Done {
        val address = network?.getByName(HOST) ?: InetAddress.getByName(HOST)
        val socket = network?.socketFactory?.createSocket() ?: Socket()
        holder.set(socket)
        socket.connect(InetSocketAddress(address, 80), TIMEOUT_MS.toInt())
        socket.soTimeout = TIMEOUT_MS.toInt()
        socket.getOutputStream().apply {
            write("GET $PATH HTTP/1.1\r\nHost: $HOST\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
            flush()
        }
        val input = socket.getInputStream()
        val received = StringBuilder()
        val chunk = ByteArray(2048)
        while (true) {
            val n = input.read(chunk)
            if (n > 0) received.append(String(chunk, 0, n, Charsets.ISO_8859_1))
            val isFinal = n < 0 || received.length >= MAX_BYTES
            val verdict = evaluate(received.toString(), isFinal, signInPossible, System.currentTimeMillis())
            if (verdict is Verdict.Done) return verdict
        }
    }

    private fun debugOverride(context: Context): Problem? {
        if (!BuildConfig.DEBUG) return null
        val file = File(context.filesDir, BenchOverrides.FILE_NAME)
        return if (file.isFile) override(file.readLines()) else null
    }
}
