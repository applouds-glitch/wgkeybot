/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import android.annotation.SuppressLint
import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.provider.Settings
import android.util.Log
import androidx.core.content.edit
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.wireguard.android.Application
import com.wireguard.android.R
import com.wireguard.android.backend.TurnBackend
import com.wireguard.android.util.SecureFileStorage
import kotlinx.coroutines.runBlocking
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * The VLESS subscription: fetched as Happ fetches it, checked, and kept as the
 * last good copy to fall back on.
 *
 * WHY "as Happ" (2026-12-11, live, our Remnawave panel): the panel answers the
 * Xray JSON — an array of complete configs, one per server, each with a
 * `remarks` name — only to `User-Agent: Happ/<version>` together with `x-hwid`,
 * `x-device-os`, `x-ver-os` and `x-device-model`. Without `x-hwid` it answers a
 * one-entry stub "App not supported"; with our own User-Agent, base64 `vless://`
 * links, which Xray-core cannot run as they are.
 *
 * WHY the retries and the copy: the panel's host drops connections now and
 * then — on the phone 3 of 8 requests ended in a 10 s connect timeout, the
 * others answered in about 0.3 s. So a short connect timeout, a few attempts,
 * and the last good body (encrypted: it holds UUIDs and keys) when none answers.
 *
 * A connect does not wait for the panel when the copy will do ([ConnectSource],
 * 2026-12-11): it runs on the copy and fetches afterwards, through the tunnel.
 *
 * WHY the `routing` header (2026-12-11): the panel sends its Happ routing
 * profile beside the body, not in it; it is kept with the copy, decided by
 * [XrayRouting.afterFetch] and applied at connect ([XrayConnect.prepareLaunch]).
 *
 * WHY the `fallback-url` header (2026-12-12): the panel's spare address for
 * the same subscription, kept with the copy and asked when its own address
 * gives nothing usable ([SubscriptionFallback]).
 *
 * The URL, the body, the header and the device id never reach a log line, an
 * error text or an exception message.
 */
object XraySubscription {
    private const val TAG = "WireGuard/XraySubscription"

    /**
     * The User-Agent of the request: Happ's, the version on the test phone on
     * 2026-12-11. The panel picks the answer's format by it (see above).
     */
    const val HAPP_USER_AGENT = "Happ/4.8.0"

    /** The cap on the body: a panel's answer is kilobytes. */
    const val MAX_BODY_BYTES = 4 * 1024 * 1024

    // A healthy panel connects in ~0.3 s; a dropped SYN is cut off after this
    // rather than the 10 s that cost a connect half its patience (2026-12-11).
    private const val CONNECT_TIMEOUT_MS = 4_000
    private const val READ_TIMEOUT_MS = 10_000
    const val ATTEMPTS = 3

    private const val CACHE_FILE = "xray_subscription.bin"
    private const val DEVICE_PREFS = "xray_device"
    private const val KEY_DEVICE_ID = "hwid"

    /** The remark of the stub a panel serves an app or device it did not accept. */
    const val STUB_REMARK = "App not supported"

    /** Why there is no usable body; each kind has its own text for the user. */
    enum class Kind {
        /** No answer, or an answer that was not 2xx. */
        UNREACHABLE,

        /** The panel's stub: it did not accept this app or device ([refuseStub]). */
        REFUSED,

        /** An answer, but no server in it Xray-core could take. */
        UNUSABLE,

        /** The panel's device limit is reached, by its own header ([refusalByHeaders]). */
        DEVICE_LIMIT,
    }

    /**
     * The headers a Remnawave panel sets beside an answer it gives no servers
     * in (its subscription.service.ts, branch main, read 2026-12-12; not seen
     * live): the first when the user already has as many devices as allowed and
     * this `x-hwid` is not one of them, the second when the request named no
     * usable `x-hwid`. `x-hwid-limit` comes with both and tells them apart from
     * nothing, so it is not read.
     */
    internal const val HEADER_MAX_DEVICES = "x-hwid-max-devices-reached"
    internal const val HEADER_NOT_SUPPORTED = "x-hwid-not-supported"

    /** [Kind] and a detail safe to log: a class name, a status, a count — never the URL or body. */
    class FetchException(val kind: Kind, val detail: String, val retryable: Boolean = false) : Exception(detail)

    /**
     * A body known good, the servers in it, and the panel's routing profile
     * that came with it ([XrayRouting.afterFetch]; null: none).
     */
    class Obtained(
        val body: String,
        val remarks: List<String>,
        val fetchedAtMs: Long,
        val fresh: Boolean,
        val profile: HappRoutingProfile? = null,
    )

    /** The localized text for a failure of [kind], for a connect and for the server row alike. */
    fun messageRes(kind: Kind): Int = when (kind) {
        Kind.UNREACHABLE -> R.string.wgk_vless_failed_no_subscription
        Kind.REFUSED -> R.string.wgk_vless_failed_device_refused
        Kind.UNUSABLE -> R.string.wgk_vless_failed_unusable
        Kind.DEVICE_LIMIT -> R.string.wgk_vless_failed_device_limit
    }

    /**
     * The panel's refusal as its headers state it, or null when they state
     * none. WHY the headers and not the body (2026-12-12): what the panel puts
     * in the body of a refusal is its operator's setting — nothing at all
     * (read as [Kind.UNUSABLE], "could not be read"), or a stub of one server
     * named by a text of the operator's own, which [refuseStub] knows only for
     * a missing `x-hwid`; a limit's stub passed for a subscription, replaced
     * the saved copy and failed the probe as a dead server. The limit goes
     * first: it is the one the user can do something about.
     */
    internal fun refusalByHeaders(maxDevicesReached: String?, notSupported: String?): FetchException? = when {
        isTrue(maxDevicesReached) ->
            FetchException(Kind.DEVICE_LIMIT, "the panel says its device limit is reached ($HEADER_MAX_DEVICES)")
        isTrue(notSupported) ->
            FetchException(Kind.REFUSED, "the panel says it got no usable device id ($HEADER_NOT_SUPPORTED)")
        else -> null
    }

    private fun isTrue(value: String?) = value?.trim().equals("true", ignoreCase = true)

    /**
     * Whether a connect may run on the saved copy after a failure of [kind].
     * Not after the device limit: the copy is from when this device still had
     * its slot, and running on it would say nothing while the panel says no
     * (the user's call, 2026-12-12). Every other kind as before — the panel's
     * host drops connections, and that is what the copy is for.
     */
    internal fun fallsBackToCopy(kind: Kind): Boolean = kind != Kind.DEVICE_LIMIT

    /**
     * Whether the refresh button says a failure of [kind] when the server list
     * is already on the screen. Only the device limit (the user's call,
     * 2026-12-19): connects go on running on the saved copy, so a device that
     * lost its slot kept an old list and was never told why. Any other failure
     * leaves the list as good as it was and goes to the log only.
     */
    internal fun shownOverKnownList(kind: Kind): Boolean = kind == Kind.DEVICE_LIMIT

    /**
     * The subscription at [url]: fetched now if the panel answers (and kept as
     * the last good copy), the last good copy otherwise when [orCached]. Blocking;
     * call it off the main thread. Throws [FetchException] when neither gives one.
     */
    fun obtain(context: Context, url: String, knobs: XrayOverrides, orCached: Boolean): Obtained {
        val key = urlKey(url)
        val saved = readCache(context, key)
        val fresh = try {
            val hwid = deviceId(context, knobs.hwid)
            val userAgent = knobs.userAgent ?: HAPP_USER_AGENT
            // The address the panel named in an earlier answer (SubscriptionFallback);
            // debug `xraysubfb=` stands in for it on a bench.
            val spareUrl = knobs.subscriptionFallback ?: saved?.fallback
            val (got, fromSpare) = SubscriptionFallback.fetch(
                primary = { fetchUsable(url, userAgent, hwid, ATTEMPTS, spare = false) },
                spare = spareUrl?.let { spare -> { fetchUsable(spare, userAgent, hwid, SubscriptionFallback.ATTEMPTS, spare = true) } },
                onSpare = { e ->
                    Log.i(TAG, "VLESS subscription: nothing usable from the panel's address (${e.detail}); trying the spare address")
                },
            )
            val (response, remarks) = got
            val body = response.body
            val now = System.currentTimeMillis()
            // After listServers: a body that is no subscription changes nothing,
            // the profile and the spare address kept with the last good copy included.
            val routing = XrayRouting.afterFetch(response.routing, saved?.routing, fromSpare)
            val spare = SubscriptionFallback.afterFetch(response.fallback, saved?.fallback, url, fromSpare)
            try {
                SecureFileStorage.write(
                    context, cacheFile(context),
                    encodeCache(key, now, body, routing.profileJson, spare.address).toByteArray(Charsets.UTF_8),
                )
            } catch (e: Exception) {
                Log.w(TAG, "VLESS subscription: the copy was not saved: ${e.javaClass.simpleName}")
            }
            Log.i(TAG, "VLESS subscription: fetched${if (fromSpare) " from the spare address" else ""}, ${body.length} chars, " +
                "${remarks.size} server(s); ${XrayRouting.describe(routing)}; ${SubscriptionFallback.describe(spare)}")
            return Obtained(body, remarks, now, fresh = true, profile = routing.profileJson?.let(HappRoutingProfile::fromJson))
        } catch (e: FetchException) {
            e
        }
        if (!orCached) throw fresh
        if (!fallsBackToCopy(fresh.kind)) {
            Log.w(TAG, "VLESS subscription: no fresh copy (${fresh.detail}); the saved one is not used after that")
            throw fresh
        }
        val cached = readCache(context, key)
        if (cached == null) {
            Log.w(TAG, "VLESS subscription: no fresh copy (${fresh.detail}) and none saved")
            throw fresh
        }
        val remarks = try {
            listServers(cached.body)
        } catch (e: FetchException) {
            Log.w(TAG, "VLESS subscription: no fresh copy (${fresh.detail}), and the saved one is unusable (${e.detail})")
            throw fresh
        }
        val ageMin = (System.currentTimeMillis() - cached.fetchedAtMs) / 60_000
        Log.i(TAG, "VLESS subscription: no fresh copy (${fresh.detail}); using the saved one from $ageMin min ago, " +
            "${remarks.size} server(s)")
        return Obtained(cached.body, remarks, cached.fetchedAtMs, fresh = false, profile = cached.profile)
    }

    /**
     * The saved copy for [url] without its body (empty), or null without one:
     * its servers and its routing profile, for the screen. Blocking.
     */
    fun cached(context: Context, url: String): Obtained? =
        saved(context, url)?.let { Obtained("", it.remarks, it.fetchedAtMs, fresh = false, profile = it.profile) }

    /**
     * The saved copy for [url] whole, body included, or null without a usable
     * one: what a connect runs on at once ([ConnectSource]). No network. Blocking:
     * decrypts the copy and asks native for its servers.
     */
    fun saved(context: Context, url: String): Obtained? {
        val cached = readCache(context, urlKey(url)) ?: return null
        val remarks = try {
            listServers(cached.body)
        } catch (_: FetchException) {
            return null
        }
        return Obtained(cached.body, remarks, cached.fetchedAtMs, fresh = false, profile = cached.profile)
    }

    /** When the saved copy for [url] was fetched, or null without one. No native call. Blocking. */
    fun savedAt(context: Context, url: String): Long? = readCache(context, urlKey(url))?.fetchedAtMs

    /** The routing profile kept with the saved copy for [url], or null. Blocking; no native call. */
    fun cachedProfile(context: Context, url: String): HappRoutingProfile? = readCache(context, urlKey(url))?.profile

    /**
     * The servers in [body], or [FetchException]: none at all (base64 links, an
     * error page, broken JSON) is [Kind.UNUSABLE]; the panel's stub is
     * [Kind.REFUSED]. Asked of native itself (index -1 only lists), so the names
     * are the ones a connect picks from. Blocking: may load the native library.
     */
    fun listServers(body: String): List<String> {
        // The backend's construction is what loads the native library.
        runBlocking { Application.getBackend() }
        val listing = XrayPrepared.parse(TurnBackend.wgXrayPrepare(body, -1, ""))
        if (listing.count <= 0)
            throw FetchException(Kind.UNUSABLE, "no server in the subscription: ${listing.error}")
        refuseStub(listing.count, listing.remarks)
        return listing.remarks
    }

    /**
     * Throws [Kind.REFUSED] when the listing is the panel's stub rather than a
     * subscription: exactly one config, remarked [STUB_REMARK]. 2026-12-11,
     * live: a Remnawave panel with its HWID device limit on answers a request
     * without `x-hwid` with HTTP 200 and that stub, a VLESS outbound to port 1.
     * Run as a config it only fails the probe 20 s later, which reads as a dead
     * server; kept as the saved copy it would replace a good one. A subscription
     * of several configs, one of them so named, is the provider's own business.
     */
    internal fun refuseStub(count: Int, remarks: List<String>) {
        if (count != 1) return
        if (!remarks.firstOrNull()?.trim().equals(STUB_REMARK, ignoreCase = true)) return
        throw FetchException(Kind.REFUSED, "the panel sent its \"$STUB_REMARK\" stub")
    }

    /**
     * The device id Happ sends as `x-hwid`: [override] (debug `xrayhwid=`) if
     * given, else 16 hex characters derived from ANDROID_ID, so a reinstall or a
     * data wipe keeps the same id and the same device slot on the panel (its
     * HWID limit); a random id kept in encrypted preferences only where
     * ANDROID_ID is of no use. The order and the why: [XrayDeviceId]. Never
     * logged: it names the device on the panel.
     */
    @Synchronized
    fun deviceId(context: Context, override: String?): String {
        val choice = XrayDeviceId.choose(
            override,
            androidId(context),
            stored = { devicePrefs(context).getString(KEY_DEVICE_ID, null) },
            generate = {
                val bytes = ByteArray(XrayDeviceId.ID_HEX_CHARS / 2).also { SecureRandom().nextBytes(it) }
                bytes.joinToString("") { "%02x".format(it) }
            },
        )
        // Written through before the first request carries it: a second id after
        // a crash in between would take a second device slot on the panel.
        if (choice.storeRandom) devicePrefs(context).edit(commit = true) { putString(KEY_DEVICE_ID, choice.id) }
        return choice.id
    }

    /**
     * `Settings.Secure.ANDROID_ID`, or null when it cannot be read. HardwareIds
     * is suppressed here alone, on purpose: the panel's device limit needs an id
     * that survives a reinstall and a data wipe, which no install-scoped id does;
     * since API 26 this one is scoped to our signing key — Android's own design
     * for a per-developer device id — and it needs no permission. It is hashed
     * before it leaves ([XrayDeviceId.derive]).
     */
    @SuppressLint("HardwareIds")
    private fun androidId(context: Context): String? = try {
        Settings.Secure.getString(context.applicationContext.contentResolver, Settings.Secure.ANDROID_ID)
    } catch (_: Exception) {
        null
    }

    /**
     * The device headers Happ sends with a subscription request, for [hwid];
     * none without it. [osVersion] and [model] come from Build and are not ours
     * to trust: everything outside printable ASCII (CR and LF too, which would
     * split the header) is dropped, and a value left empty drops its header.
     */
    internal fun deviceHeaders(hwid: String?, osVersion: String, model: String): Map<String, String> {
        val id = hwid?.let(::headerSafe)
        if (id.isNullOrEmpty()) return emptyMap()
        val headers = linkedMapOf("x-hwid" to id, "x-device-os" to "Android")
        headerSafe(osVersion).takeIf { it.isNotEmpty() }?.let { headers["x-ver-os"] = it }
        headerSafe(model).takeIf { it.isNotEmpty() }?.let { headers["x-device-model"] = it }
        return headers
    }

    private fun headerSafe(value: String): String = value.filter { it in ' '..'~' }.trim()

    /**
     * [block] up to [attempts] times while it throws a [FetchException] that is
     * [FetchException.retryable] (no answer, or a 5xx); the last one is thrown,
     * and [onRetry] hears of each before it. No pause in between: the drops seen
     * were of a single connection, and the next one answered.
     */
    internal fun <T> withRetries(
        attempts: Int,
        onRetry: (attempt: Int, FetchException) -> Unit,
        block: (attempt: Int) -> T,
    ): T {
        var attempt = 1
        while (true) {
            try {
                return block(attempt)
            } catch (e: FetchException) {
                if (attempt >= attempts || !e.retryable) throw e
                onRetry(attempt, e)
                attempt++
            }
        }
    }

    /**
     * An answer: the body, the `routing` header and the `fallback-url` header
     * as sent (none of them ever logged).
     */
    internal class Response(val body: String, val routing: String?, val fallback: String? = null)

    /**
     * An answer from [url] in up to [attempts] tries, and the servers in it; a
     * body Xray cannot run throws as [listServers] does. [spare]: the panel's
     * spare address ([SubscriptionFallback]), for the log lines only.
     */
    private fun fetchUsable(url: String, userAgent: String, hwid: String, attempts: Int, spare: Boolean): Pair<Response, List<String>> {
        val which = if (spare) "spare address, " else ""
        val response = withRetries(attempts, { attempt, e ->
            Log.i(TAG, "VLESS subscription: ${which}attempt $attempt/$attempts failed (${e.detail}), trying again")
        }) { attempt ->
            fetchOnce(url, userAgent, hwid, if (spare) "$attempt, spare address" else "$attempt")
        }
        return response to listServers(response.body)
    }

    private fun fetchOnce(url: String, userAgent: String, hwid: String, attempt: String): Response {
        // Exception messages are not passed on: an UnknownHostException or an
        // SSL error can carry the URL, and its path names the user.
        val conn = try {
            URL(url).openConnection() as HttpURLConnection
        } catch (e: Exception) {
            throw FetchException(Kind.UNREACHABLE, "the URL is not usable: ${e.javaClass.simpleName}")
        }
        val started = System.nanoTime()
        try {
            conn.connectTimeout = CONNECT_TIMEOUT_MS
            conn.readTimeout = READ_TIMEOUT_MS
            conn.requestMethod = "GET"
            conn.useCaches = false
            conn.setRequestProperty("User-Agent", userAgent)
            conn.setRequestProperty("Accept", "application/json")
            deviceHeaders(hwid, Build.VERSION.RELEASE.orEmpty(), Build.MODEL.orEmpty())
                .forEach { (name, value) -> conn.setRequestProperty(name, value) }
            val code = conn.responseCode
            // Before the status and the body: neither is the same from panel to
            // panel for a refusal (refusalByHeaders).
            refusalByHeaders(conn.getHeaderField(HEADER_MAX_DEVICES), conn.getHeaderField(HEADER_NOT_SUPPORTED))
                ?.let { throw it }
            if (code !in 200..299)
                throw FetchException(Kind.UNREACHABLE, "HTTP $code", retryable = code >= 500)
            val body = conn.inputStream.use { readCapped(it, MAX_BODY_BYTES) }
            Log.i(TAG, "VLESS subscription: HTTP $code, ${body.size} bytes in " +
                "${(System.nanoTime() - started) / 1_000_000} ms (attempt $attempt), content type ${conn.contentType ?: "none"}")
            return Response(
                String(body, Charsets.UTF_8),
                conn.getHeaderField(XrayRouting.HEADER),
                conn.getHeaderField(SubscriptionFallback.HEADER),
            )
        } catch (e: FetchException) {
            throw e
        } catch (e: Exception) {
            throw FetchException(
                Kind.UNREACHABLE,
                "${e.javaClass.simpleName} after ${(System.nanoTime() - started) / 1_000_000} ms",
                retryable = e is IOException,
            )
        } finally {
            conn.disconnect()
        }
    }

    /** All of [input], or [FetchException] once it passes [cap] bytes. */
    internal fun readCapped(input: InputStream, cap: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            if (out.size() + n > cap)
                throw FetchException(Kind.UNUSABLE, "the subscription is larger than ${cap / (1024 * 1024)} MiB")
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    /**
     * The last good body, as kept: for the URL it was fetched from ([urlKey]),
     * with the routing profile's JSON that came with it ([HappRoutingProfile.toJson])
     * and the panel's spare address ([SubscriptionFallback]).
     */
    internal class Cached(val fetchedAtMs: Long, val body: String, val routing: String? = null, val fallback: String? = null) {
        val profile: HappRoutingProfile?
            get() = routing?.let(HappRoutingProfile::fromJson)
    }

    /** Which URL a copy belongs to, without keeping the URL itself next to it. */
    internal fun urlKey(url: String): String =
        MessageDigest.getInstance("SHA-256").digest(url.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

    internal fun encodeCache(urlKey: String, fetchedAtMs: Long, body: String, routing: String? = null, fallback: String? = null): String =
        JSONObject().put("url", urlKey).put("fetched_at", fetchedAtMs).put("body", body)
            .also { o -> routing?.let { o.put("routing", it) } }
            .also { o -> fallback?.let { o.put("fallback", it) } }.toString()

    /**
     * The copy in [text] if it belongs to [urlKey]: a copy of another URL (the
     * API handed out a new one) is no copy of this subscription, and its spare
     * address goes with it. A copy saved before the routing profile
     * (2026-12-11) has none, one saved before the spare address (2026-12-12)
     * no spare address.
     */
    internal fun decodeCache(text: String, urlKey: String): Cached? = try {
        val o = JSONObject(text)
        val body = o.optString("body")
        if (o.optString("url") != urlKey || body.isEmpty()) null
        else Cached(
            o.optLong("fetched_at"), body,
            o.optString("routing").takeIf { it.isNotEmpty() },
            o.optString("fallback").takeIf { it.isNotEmpty() },
        )
    } catch (_: JSONException) {
        null
    }

    private fun readCache(context: Context, urlKey: String): Cached? {
        val file = cacheFile(context)
        if (!file.isFile) return null
        return try {
            decodeCache(String(SecureFileStorage.read(context, file), Charsets.UTF_8), urlKey)
        } catch (e: Exception) {
            Log.w(TAG, "VLESS subscription: the saved copy is unreadable: ${e.javaClass.simpleName}")
            null
        }
    }

    private fun cacheFile(context: Context) = File(context.filesDir, CACHE_FILE)

    @Volatile private var devicePrefsCache: SharedPreferences? = null

    private fun devicePrefs(context: Context): SharedPreferences = devicePrefsCache ?: try {
        EncryptedSharedPreferences.create(
            context.applicationContext,
            DEVICE_PREFS,
            MasterKey.Builder(context.applicationContext).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    } catch (_: Exception) {
        context.applicationContext.getSharedPreferences(DEVICE_PREFS, Context.MODE_PRIVATE)
    }.also { devicePrefsCache = it }
}
