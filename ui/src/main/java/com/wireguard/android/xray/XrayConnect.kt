/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import android.content.Context
import android.util.Log
import androidx.core.content.edit
import com.wireguard.android.R
import com.wireguard.android.backend.TurnBackend
import com.wireguard.android.backend.XrayLaunch
import com.wireguard.android.util.applicationScope
import com.wireguard.android.xray.XraySubscription.FetchException
import com.wireguard.android.xray.XraySubscription.Kind
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/**
 * A VLESS connect could not go on; the message is localized for the user and
 * safe to show and log (no URL, body or config in it). The English detail goes
 * to the log where it is thrown.
 */
class XrayFailure(
    message: String,
    /**
     * What the check outside the tunnel found after nothing got through it
     * ([DirectCheck]); null when it was not asked. The main screen offers
     * Whitelists on [DirectCheck.Verdict.WHITELIST].
     */
    val direct: DirectCheck.Verdict? = null,
) : Exception(message)

/**
 * The steps of a VLESS connect around [com.wireguard.android.model.TunnelManager]'s
 * connect: whether this connect is one ([plan]), the subscription body, its
 * preparation by native for the chosen server, the launch
 * [com.wireguard.android.backend.GoBackend] is armed with, and the probe through
 * the tunnel that stands in for the WireGuard handshake wait.
 */
object XrayConnect {
    private const val TAG = "WireGuard/XrayConnect"

    /** How long a connect waits for the probe to get through the tunnel. */
    const val PROBE_TIMEOUT_MS = 20_000L
    private const val PROBE_ATTEMPT_TIMEOUT_MS = 5_000L
    private const val PROBE_RETRY_MS = 500L

    /** Where a VLESS connect gets its subscription, and the knobs it runs with. */
    class Plan(val knobs: XrayOverrides, val apiUrl: String?) {
        /** The subscription URL to fetch: a debug `xraysub` over the API's. */
        val url: String?
            get() = (knobs.source as? XrayOverrides.Source.Url)?.url ?: apiUrl

        /** For the log line: which source, never the URL. */
        val sourceName: String
            get() = when (knobs.source) {
                is XrayOverrides.Source.AppFile -> "debug xrayfile"
                is XrayOverrides.Source.Url -> "debug xraysub"
                is XrayOverrides.Source.Invalid -> "debug, unusable"
                null -> "API"
            }

        override fun toString() = "Plan(source=$sourceName, knobs=$knobs)"
    }

    /**
     * The plan if VLESS is offered ([VlessRules.available]), whatever is chosen;
     * null without a subscription. Blocking in a debug build (reads `files/ab.txt`).
     */
    fun offer(context: Context): Plan? {
        val debug = ProtocolChoice.debugOverrides(context)
        val apiUrl = ProtocolChoice.subscriptionUrl(context)
        if (!VlessRules.available(apiUrl, debug?.source)) return null
        return Plan(debug ?: XrayOverrides.NONE, apiUrl)
    }

    /** The plan of the next connect if it is a VLESS one ([VlessRules.inEffect]); null: the usual way. */
    fun plan(context: Context): Plan? =
        offer(context)?.takeIf { ProtocolChoice.chosen(context) == VlessRules.Protocol.VLESS }

    /** How [obtain] may get the subscription. */
    enum class Fetch {
        /** The panel's answer now, or the saved copy: a connect that asks first ([ConnectSource]). */
        FRESH_OR_SAVED,

        /** The panel's answer now only: the refresh button, the server row, the refresh after a connect. */
        FRESH,

        /** The saved copy only, no network, and without its body: drawing the server row. */
        SAVED,
    }

    /**
     * The subscription of [plan], or null for [Fetch.SAVED] when nothing is
     * saved. Throws [FetchException]. Blocking; call it on Dispatchers.IO.
     *
     * A fresh answer with a routing profile starts the sync of its geo files in
     * the background ([XrayRouting.syncInBackground]): the refresh button and
     * the server row fetch this way too, so the first connect usually finds
     * them on disk. Not with `xrayroute=off` ([VlessRules.routingWanted]):
     * the server's own rules read the files (2026-12-13). The profile itself is kept either way (XraySubscription).
     */
    fun obtain(context: Context, plan: Plan, how: Fetch): XraySubscription.Obtained? =
        obtainBody(context, plan, how)?.also { got ->
            if (got.fresh && VlessRules.routingWanted(plan.knobs.routing))
                got.profile?.let { XrayRouting.syncInBackground(context, it, got.body) }
        }

    private fun obtainBody(context: Context, plan: Plan, how: Fetch): XraySubscription.Obtained? {
        when (val source = plan.knobs.source) {
            is XrayOverrides.Source.Invalid -> throw FetchException(Kind.UNUSABLE, source.reason)
            is XrayOverrides.Source.AppFile -> {
                val file = File(context.filesDir, source.name)
                if (!file.isFile) throw FetchException(Kind.UNREACHABLE, "no file \"${source.name}\" in the app's files directory")
                val body = try {
                    String(file.inputStream().use { XraySubscription.readCapped(it, XraySubscription.MAX_BODY_BYTES) }, Charsets.UTF_8)
                } catch (e: IOException) {
                    throw FetchException(Kind.UNREACHABLE, "reading \"${source.name}\" failed: ${e.javaClass.simpleName}")
                }
                return XraySubscription.Obtained(body, XraySubscription.listServers(body), file.lastModified(), fresh = true)
            }
            is XrayOverrides.Source.Url, null -> Unit
        }
        val url = plan.url ?: throw FetchException(Kind.UNREACHABLE, "no subscription URL")
        return when (how) {
            Fetch.FRESH_OR_SAVED -> XraySubscription.obtain(context, url, plan.knobs, orCached = true)
            Fetch.FRESH -> XraySubscription.obtain(context, url, plan.knobs, orCached = false)
            Fetch.SAVED -> XraySubscription.cached(context, url)
        }
    }

    /**
     * [VlessRules.routingUse] for [profile] of the subscription at [url]: the
     * debug keys and the refused mark of a merged
     * profile (keyed as [XrayRouting.key], with a debug `xrayfakedns`).
     */
    private fun routingUse(context: Context, plan: Plan, url: String, profile: HappRoutingProfile?): VlessRules.RoutingUse {
        val refused = plan.knobs.mergeProfile && profile != null &&
            XrayRouting.isRefused(context, XrayRouting.key(XraySubscription.urlKey(url), profile, plan.knobs.fakeDns))
        return VlessRules.routingUse(plan.knobs.routing, plan.knobs.mergeProfile, refused)
    }

    /**
     * A prepared launch, and the key of the routing profile merged into it
     * ([XrayRouting.key]; null: none, always so but with `xrayroute=merge`) — to mark refused when the launch had
     * to fall back ([XrayLaunch.isFallbackTaken]). [refreshAfterConnect]: the
     * connect ran on the saved copy, and the fresh one is due once it is up
     * ([refreshAfterConnect], [ConnectSource.refreshAfterConnect]). [copy]:
     * the copy it ran on, for [noteProven]/[noteUndecided]; null for a debug
     * `xrayfile`, which has no copy.
     */
    class Prepared internal constructor(
        val launch: XrayLaunch,
        val routingKey: String?,
        val refreshAfterConnect: Boolean = false,
        internal val copy: CopyAttempt? = null,
    ) {
        override fun toString() = "Prepared($launch, routing=${routingKey != null}, refreshAfterConnect=$refreshAfterConnect)"
    }

    /**
     * The copy a connect runs on ([copyId]) and the record of the last connect
     * before this one ([Record]; null: none), to put back when this one proves
     * nothing either way ([noteUndecided]).
     */
    internal class CopyAttempt(val id: String, val previous: Record?)

    /** How the last connect on the copy [copyId] ended: [proven], or not (failed, or never finished). */
    internal data class Record(val copyId: String, val proven: Boolean)

    /**
     * Everything up to the armed launch, blocking (call it on Dispatchers.IO):
     * the subscription — the saved copy at once when [ConnectSource] trusts it,
     * else the panel first over the physical network (our VPN is not up yet)
     * and the saved copy if it does not answer — then native's preparation of the server
     * chosen ([VlessRules.pickServer]), with the panel's routing profile
     * used as Happ uses it, or merged with `xrayroute=merge` ([route]). [aborted] is a disconnect queued behind
     * the connect: it cuts a wait for geo files short. Throws [XrayFailure].
     */
    fun prepareLaunch(context: Context, plan: Plan, aborted: () -> Boolean = { false }): Prepared {
        val forConnect = try {
            subscriptionForConnect(context, plan)
        } catch (e: FetchException) {
            Log.w(TAG, "VLESS: no subscription (${plan.sourceName}): ${e.kind}, ${e.detail}")
            throw XrayFailure(context.getString(XraySubscription.messageRes(e.kind)))
        }
        val subscription = forConnect.obtained
        // Booked as not proven before anything can fail: a connect that throws
        // below, or never finishes, leaves this copy suspect (ConnectSource).
        val copy = copyUrl(plan)?.let { url -> beginAttempt(context, copyId(url, subscription.fetchedAtMs)) }
        val built = launchFor(context, plan, subscription, aborted)
        return Prepared(built.launch, built.routingKey, forConnect.refreshAfter, copy)
    }

    /** A launch for the server chosen now, and the merged profile's key ([Prepared.routingKey]). */
    class Built internal constructor(val launch: XrayLaunch, val routingKey: String?)

    /**
     * The launch for another server in the session that is up
     * ([TunnelManager.switchXrayServer]): the saved copy of the subscription —
     * the one the server list came from; the panel only when nothing is saved
     * — and the same preparation and routing as a connect. Books nothing about
     * the copy: switching servers says nothing about it. Blocking; throws
     * [XrayFailure].
     *
     * The copy is read whole ([XraySubscription.saved]), not by [Fetch.SAVED]:
     * that one is the screen's and carries no body, and every switch ended in
     * "subscription body is empty" (the release copy on the Pixel, 2026-12-13).
     */
    fun prepareSwitch(context: Context, plan: Plan, aborted: () -> Boolean = { false }): Built {
        val subscription = try {
            copyUrl(plan)?.let { XraySubscription.saved(context, it) }
                ?: obtain(context, plan, Fetch.FRESH_OR_SAVED)!!
        } catch (e: FetchException) {
            Log.w(TAG, "VLESS: no subscription to switch servers (${plan.sourceName}): ${e.kind}, ${e.detail}")
            throw XrayFailure(context.getString(XraySubscription.messageRes(e.kind)))
        }
        return launchFor(context, plan, subscription, aborted)
    }

    /**
     * Native's preparation of the server chosen ([VlessRules.pickServer]) out
     * of [subscription], with the panel's routing profile used as Happ uses it,
     * or merged with `xrayroute=merge` ([route]). Throws [XrayFailure].
     */
    private fun launchFor(
        context: Context,
        plan: Plan,
        subscription: XraySubscription.Obtained,
        aborted: () -> Boolean,
    ): Built {
        val knobs = plan.knobs
        val stored = ProtocolChoice.server(context)
        val index = VlessRules.pickServer(subscription.remarks, stored, knobs.index)
        val prepared = XrayPrepared.parse(TurnBackend.wgXrayPrepare(subscription.body, index, knobs.prepareOptions()))
        if (!prepared.ok) {
            Log.w(TAG, "VLESS: server #$index of ${prepared.count} was not usable: ${prepared.error}")
            throw XrayFailure(context.getString(R.string.wgk_vless_failed_unusable))
        }
        val why = when {
            knobs.index != null -> "xrayidx"
            stored != null && subscription.remarks.getOrNull(index) == stored -> "chosen"
            stored != null -> "the chosen one is gone, the first"
            else -> "none chosen, the first"
        }
        // The provider's server names are no secret; the config is.
        Log.i(TAG, "VLESS: ${prepared.count} server(s) in the subscription (${plan.sourceName}, " +
            "${if (subscription.fresh) "fresh" else "saved copy"}), running #${prepared.index} " +
            "\"${prepared.remark.orEmpty()}\" ($why; ${prepared.config.length} chars prepared)")
        val assetDir = XrayGeoFiles.dir(context).apply { mkdirs() }
        val routed = route(context, plan, subscription, prepared.index, aborted)
        val merged = routed as? Routed.Merged
        return Built(
            XrayLaunch(
                merged?.config ?: prepared.config,
                knobs.startOptions(assetDir.absolutePath),
                knobs.mtu,
                knobs.dns,
                knobs.ipv6,
                // Xray alone can tell whether it takes a merged profile; if
                // not, the server as the panel wrote it (XrayLaunch.start).
                if (merged != null) prepared.config else null,
                (routed as? Routed.AsHapp)?.excludedRoutes.orEmpty(),
            ),
            merged?.key,
        )
    }

    /** The subscription a connect runs on, and whether the fresh one is due after it. */
    private class ForConnect(val obtained: XraySubscription.Obtained, val refreshAfter: Boolean)

    /**
     * The subscription for a connect, by [ConnectSource.decide]: the saved copy
     * at once whenever there is one, else the panel first ([Fetch.FRESH_OR_SAVED],
     * bounded by [XraySubscription]'s attempts). A debug `xrayfile` is read as
     * before. Throws [FetchException].
     */
    private fun subscriptionForConnect(context: Context, plan: Plan): ForConnect {
        val url = copyUrl(plan) ?: return ForConnect(obtain(context, plan, Fetch.FRESH_OR_SAVED)!!, false)
        val now = System.currentTimeMillis()
        val savedAt = XraySubscription.savedAt(context, url)
        if (ConnectSource.decide(savedAt) == ConnectSource.Way.SAVED_NOW) {
            val saved = XraySubscription.saved(context, url)
            if (saved != null) {
                val refreshAfter = ConnectSource.refreshAfterConnect(saved.fetchedAtMs, now)
                val lastConnect = when (lastProven(context, copyId(url, saved.fetchedAtMs))) {
                    true -> "got through"
                    false -> "did not get through"
                    null -> "none yet"
                }
                Log.i(TAG, "VLESS: the saved subscription from ${(now - saved.fetchedAtMs) / 60_000} min ago, at once " +
                    "(last connect on it: $lastConnect); the panel is asked after the connect: " +
                    if (refreshAfter) "yes" else "no (younger than a day)")
                return ForConnect(saved, refreshAfter)
            }
            Log.i(TAG, "VLESS: the saved subscription is unusable; asking the panel first")
        } else {
            Log.i(TAG, "VLESS: asking the panel first (no saved subscription for this URL)")
        }
        val got = obtain(context, plan, Fetch.FRESH_OR_SAVED)!!
        // The panel did not answer and the saved copy stood in: ask again
        // through the tunnel, where it may answer when the physical network does not.
        return ForConnect(got, !got.fresh && ConnectSource.refreshAfterConnect(got.fetchedAtMs, now))
    }

    /** The URL whose saved copy a connect may run on; null for a debug `xrayfile` (or an unusable one). */
    private fun copyUrl(plan: Plan): String? = when (plan.knobs.source) {
        is XrayOverrides.Source.AppFile, is XrayOverrides.Source.Invalid -> null
        is XrayOverrides.Source.Url, null -> plan.url
    }

    // ---- the record of the last connect on a copy ------------------------

    private const val PREFS = "xray_connect"
    private const val KEY_COPY = "copy"
    private const val KEY_PROVEN = "proven"

    /**
     * Which saved copy: the URL's hash and when it was fetched, hashed again.
     * Plain preferences keep it, so it must say nothing of the URL.
     */
    internal fun copyId(url: String, fetchedAtMs: Long): String =
        MessageDigest.getInstance("SHA-256")
            .digest((XraySubscription.urlKey(url) + "\n" + fetchedAtMs).toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private fun prefs(context: Context) = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun readRecord(context: Context): Record? {
        val p = prefs(context)
        val id = p.getString(KEY_COPY, null) ?: return null
        return Record(id, p.getBoolean(KEY_PROVEN, false))
    }

    private fun writeRecord(context: Context, record: Record?) {
        // Written through: the record must outlive a process killed mid-connect.
        prefs(context).edit(commit = true) {
            if (record == null) clear() else putString(KEY_COPY, record.copyId).putBoolean(KEY_PROVEN, record.proven)
        }
    }

    /** How the last connect on the copy [copyId] ended, for the journal: true got through, false not, null none. */
    private fun lastProven(context: Context, copyId: String): Boolean? =
        readRecord(context)?.takeIf { it.copyId == copyId }?.proven

    private fun beginAttempt(context: Context, copyId: String): CopyAttempt {
        val previous = readRecord(context)
        writeRecord(context, Record(copyId, proven = false))
        return CopyAttempt(copyId, previous)
    }

    /** The connect of [prepared] got through (the probe): its copy is good for the next connect at once. Blocking. */
    fun noteProven(context: Context, prepared: Prepared) {
        val copy = prepared.copy ?: return
        writeRecord(context, Record(copy.id, proven = true))
    }

    /**
     * The connect of [prepared] proved nothing either way — a stop came in
     * first, or a restore came up without the probe: the record goes back to
     * what it was before it. Blocking.
     */
    fun noteUndecided(context: Context, prepared: Prepared) {
        val copy = prepared.copy ?: return
        if (readRecord(context)?.copyId == copy.id) writeRecord(context, copy.previous)
    }

    private val refreshing = AtomicBoolean(false)

    /**
     * Fetches the subscription of [plan] after a connect that ran on the saved
     * copy ([Prepared.refreshAfterConnect]) and keeps it for the next connect;
     * the main screen reads its servers and routing line again
     * ([XrayRouting.noteSubscriptionSaved]). The running tunnel is never
     * touched: a new copy changes the next connect, not this one.
     *
     * The request is not protected: this package is always inside our VPN
     * (GoBackend's applyApplicationRules keeps it there whatever the split
     * tunnel), so while the tunnel is up it goes TUN → Xray → the server →
     * the panel, like the probe and the app's other requests, and once the
     * tunnel is down again, over the physical network. A failure keeps the
     * saved copy and is only logged. One at a time. Blocking; call it on
     * Dispatchers.IO.
     */
    fun refreshAfterConnect(context: Context, plan: Plan) {
        if (!refreshing.compareAndSet(false, true)) {
            Log.i(TAG, "VLESS: a refresh of the subscription is already under way")
            return
        }
        val started = System.nanoTime()
        try {
            val got = obtain(context, plan, Fetch.FRESH)
            Log.i(TAG, "VLESS: the subscription refreshed after the connect in ${(System.nanoTime() - started) / 1_000_000} ms, " +
                "${got?.remarks?.size ?: 0} server(s); the next connect runs on it")
            XrayRouting.noteSubscriptionSaved()
        } catch (e: FetchException) {
            Log.i(TAG, "VLESS: the refresh after the connect failed (${e.kind}, ${e.detail}); the saved copy stays")
        } catch (e: Exception) {
            Log.w(TAG, "VLESS: the refresh after the connect failed: ${e.javaClass.simpleName}; the saved copy stays")
        } finally {
            refreshing.set(false)
        }
    }

    /**
     * The subscription is set but has no saved copy (its last fetch failed, or
     * none was made: a config from the API brings the link, and only a VLESS
     * connect, the refresh button or the server row fetch it): fetch it now.
     * Called when a WireGuard tunnel has its first handshake — the request then
     * goes through the tunnel (our package is always inside the VPN), past a
     * network that does not let the panel through — and when a config from the
     * API arrived. As iOS `Vless.fetchIfMissing` (a85d54f); 2026-12-13, the user:
     * while a WireGuard tunnel is up the way cannot be switched, so the server
     * list would stay empty, and a later VLESS connect under a whitelist would
     * find the panel unreachable and no copy to run on. Nothing with a copy, a
     * debug `xrayfile`, VLESS not offered, or another fetch of this kind under
     * way; a failure leaves it for the next trigger. Blocking; call it on
     * Dispatchers.IO.
     */
    fun fetchIfMissing(context: Context, trigger: String) {
        val plan = offer(context) ?: return
        val url = copyUrl(plan) ?: return
        if (XraySubscription.savedAt(context, url) != null) return
        if (!refreshing.compareAndSet(false, true)) {
            Log.i(TAG, "VLESS: no saved subscription ($trigger), but a fetch is already under way")
            return
        }
        val started = System.nanoTime()
        try {
            Log.i(TAG, "VLESS: no saved subscription; fetching it ($trigger)")
            val got = obtain(context, plan, Fetch.FRESH)
            Log.i(TAG, "VLESS: the missing subscription fetched ($trigger) in ${(System.nanoTime() - started) / 1_000_000} ms, " +
                "${got?.remarks?.size ?: 0} server(s)")
            XrayRouting.noteSubscriptionSaved()
        } catch (e: FetchException) {
            Log.i(TAG, "VLESS: the missing subscription not fetched ($trigger: ${e.kind}, ${e.detail})")
        } catch (e: Exception) {
            Log.w(TAG, "VLESS: the missing subscription not fetched ($trigger): ${e.javaClass.simpleName}")
        } finally {
            refreshing.set(false)
        }
    }

    /** [fetchIfMissing] on the application scope, for callers on the main thread. */
    fun fetchIfMissingInBackground(context: Context, trigger: String) {
        val appContext = context.applicationContext
        appContext.applicationScope.launch(Dispatchers.IO) { fetchIfMissing(appContext, trigger) }
    }

    /** What [route] made of the routing profile; null: nothing. */
    private sealed interface Routed {
        /** As Happ: the config untouched, these prefixes out of the tunnel ([DirectRoutes]). */
        class AsHapp(val excludedRoutes: List<String>) : Routed

        /** `xrayroute=merge`: the config with the profile in it, and its key for the refused mark. */
        class Merged(val config: String, val key: String) : Routed
    }

    /**
     * What the routing profile of [subscription] does for server [index]
     * ([VlessRules.routingUse]); null: nothing, the server runs exactly as
     * prepared — none came with the subscription, or `xrayroute=off`.
     *
     * As Happ (the default since 2026-12-13, the user: "Да, как в Happ"): the
     * server's config is not touched — the Happ client runs a full-JSON server
     * as delivered (decompiled APK, to9.java: m() for a CUSTOM config never
     * calls the profile's rule, DNS or FakeDNS writers u()/e()/f()) — and the
     * profile gives what Happ takes from it for such a server: its geo files
     * as Xray's asset directory, waited for up to [XrayRouting.CONNECT_WAIT_MS]
     * when missing (the server's own `geosite:` rules read them, and Xray
     * refuses a config whose file is not there), and its DirectIp addresses
     * out of the tunnel ([DirectRoutes]; HappVpnService, Android 13+).
     *
     * Merged ([mergeRoute], debug `xrayroute=merge`): what every connect did
     * before 2026-12-13.
     */
    private fun route(
        context: Context,
        plan: Plan,
        subscription: XraySubscription.Obtained,
        index: Int,
        aborted: () -> Boolean,
    ): Routed? {
        val profile = subscription.profile ?: return null
        val url = plan.url ?: return null
        val use = routingUse(context, plan, url, profile)
        when (use) {
            VlessRules.RoutingUse.OFF_DEBUG -> {
                Log.i(TAG, "VLESS: routing profile off (xrayroute=off)")
                return null
            }
            VlessRules.RoutingUse.REFUSED -> {
                Log.w(TAG, "VLESS: routing profile ${profile.summary()} was refused by Xray before; without it until the panel changes it")
                return null
            }
            VlessRules.RoutingUse.MERGE -> return mergeRoute(context, plan, subscription, index, aborted, profile, url)
            VlessRules.RoutingUse.AS_HAPP -> Unit
        }
        XrayRouting.presentAfterWait(context, profile, XrayRouting.CONNECT_WAIT_MS, aborted, subscription.body)
        if (aborted()) return null
        // The cut (UseChunkFiles) or the full files in place for the codes the
        // subscription's configs read; logs what is missing.
        XrayRouting.geoCodes(context, profile, subscription.body)
        val direct = DirectRoutes.of(profile.directIp, plan.knobs.ipv6, plan.knobs.dns)
        // Counts only: the addresses are the panel's.
        Log.i(TAG, "VLESS: the server's config as delivered (as Happ), routing profile ${profile.summary()} " +
            "for its geo files and ${direct.routes.size} DirectIp route(s) out of the tunnel (${direct.skipped} entries not)")
        return Routed.AsHapp(direct.routes)
    }

    /**
     * Server [index] of [subscription] prepared with [profile] merged in, or
     * null to run it without: the config's own rules need a geo file that is
     * not there, or native refused the result. Geo files: what is on disk,
     * after a bounded wait for missing ones ([XrayRouting.presentAfterWait]);
     * entries whose file did not come are left out
     * ([HappRouting.applyWithFiles]). Logs the summary and file names only.
     */
    private fun mergeRoute(
        context: Context,
        plan: Plan,
        subscription: XraySubscription.Obtained,
        index: Int,
        aborted: () -> Boolean,
        profile: HappRoutingProfile,
        url: String,
    ): Routed.Merged? {
        val fakeDns = plan.knobs.fakeDns ?: profile.fakeDns
        val key = XrayRouting.key(XraySubscription.urlKey(url), profile, plan.knobs.fakeDns)
        val present = XrayRouting.presentAfterWait(context, profile, XrayRouting.CONNECT_WAIT_MS, aborted, subscription.body)
        if (aborted()) return null
        val server = serverConfig(subscription.body, index) ?: run {
            Log.w(TAG, "VLESS: server #$index could not be read for the routing profile; without it")
            return null
        }
        // The cut (UseChunkFiles) or the full files in place, and which codes
        // they have: an entry whose code is not there is left out, not the profile.
        val codes = XrayRouting.geoCodes(context, profile, subscription.body)
        val applied = HappRouting.applyWithFiles(server, profile, present, codes, fakeDns, plan.knobs.ipv6)
        if (applied.droppedFiles.isNotEmpty())
            Log.w(TAG, "VLESS: routing profile without its entries that read ${applied.droppedFiles.joinToString()}: not on disk")
        // Codes are no secret: the panel's list names, as in its geo files.
        for ((file, missing) in applied.droppedCodes)
            Log.w(TAG, "VLESS: routing profile without its entries for ${missing.sorted().joinToString()}: not in $file")
        if (applied.stillMissing.isNotEmpty() || applied.stillMissingCodes.isNotEmpty()) {
            val what = applied.stillMissing + applied.stillMissingCodes.map { (f, cs) -> "${cs.sorted().joinToString()} of $f" }
            Log.w(TAG, "VLESS: the server's own rules read ${what.joinToString()}, not on disk; " +
                "the routing profile is not applied")
            return null
        }
        if (fakeDns) {
            Log.i(TAG, "VLESS: FakeDNS " + (if (applied.fakeDns) "on (${HappRouting.FAKE_POOL_V4}" +
                (if (plan.knobs.ipv6) ", ${HappRouting.FAKE_POOL_V6}" else "") + ")"
            else "asked for, but no real resolver to keep behind it: off") +
                (if (plan.knobs.fakeDns != null) ", xrayfakedns" else ", the profile's"))
        }
        val routed = XrayPrepared.parse(
            TurnBackend.wgXrayPrepare(JSONArray().put(applied.config).toString(), 0, plan.knobs.prepareOptions()),
        )
        if (!routed.ok) {
            Log.w(TAG, "VLESS: the config with the routing profile was not usable (${routed.error}); without it")
            return null
        }
        Log.i(TAG, "VLESS: routing profile ${profile.summary()} merged (xrayroute=merge)" +
            (if (applied.droppedFiles.isNotEmpty()) " in part" else "") + " (${routed.config.length} chars prepared)")
        return Routed.Merged(routed.config, key)
    }

    /**
     * Config [index] of the subscription [body] as native counts them (an array
     * of configs, or one config at index 0), or null. A copy: the profile is
     * applied to it, never to the body.
     */
    internal fun serverConfig(body: String, index: Int): JSONObject? = try {
        val text = body.trimStart('\uFEFF').trim()
        when {
            text.startsWith("[") -> JSONArray(text).optJSONObject(index)
            text.startsWith("{") && index == 0 -> JSONObject(text)
            else -> null
        }
    } catch (_: JSONException) {
        null
    }

    /** What the probe through the tunnel came to. */
    sealed interface Probe {
        data class Ok(val code: Int, val afterMs: Long) : Probe

        /** A disconnect is queued behind this connect. */
        data object Aborted : Probe

        /** The tunnel went down under the probe. */
        data object Down : Probe

        /** Nothing got through in time; [lastProblem] is the last attempt's, safe to log. */
        data class Failed(val lastProblem: String) : Probe
    }

    /**
     * Fetches [url] from this process until it answers 2xx/3xx or [PROBE_TIMEOUT_MS]
     * runs out. Our own package is always inside the VPN (GoBackend never
     * disallows it), so the request goes TUN → Xray → the server: an answer is
     * the proof a WireGuard handshake gives in the other mode. Blocking
     * attempts; call it on Dispatchers.IO.
     */
    suspend fun probe(url: String, aborted: () -> Boolean, stillUp: suspend () -> Boolean): Probe =
        probeLoop(PROBE_TIMEOUT_MS, PROBE_RETRY_MS, aborted, stillUp, System::currentTimeMillis) { timeout ->
            probeOnce(url, timeout)
        }

    /** [probe]'s course, with the request and the clock passed in for the JVM test. */
    internal suspend fun probeLoop(
        timeoutMs: Long,
        retryMs: Long,
        aborted: () -> Boolean,
        stillUp: suspend () -> Boolean,
        now: () -> Long,
        attempt: (timeoutMs: Long) -> Int,
    ): Probe {
        val start = now()
        val deadline = start + timeoutMs
        var lastProblem = "no attempt"
        var attempts = 0
        while (true) {
            if (aborted()) return Probe.Aborted
            if (!stillUp()) return Probe.Down
            val left = deadline - now()
            if (left <= 0) break
            attempts++
            try {
                val code = attempt(minOf(PROBE_ATTEMPT_TIMEOUT_MS, left))
                if (code in 200..399) return Probe.Ok(code, now() - start)
                lastProblem = "HTTP $code"
            } catch (e: Exception) {
                lastProblem = e.javaClass.simpleName
            }
            if (deadline - now() <= 0) break
            delay(retryMs)
        }
        return Probe.Failed("$lastProblem after $attempts attempt(s)")
    }

    private fun probeOnce(url: String, timeoutMs: Long): Int {
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = timeoutMs.toInt()
            conn.readTimeout = timeoutMs.toInt()
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            return conn.responseCode
        } finally {
            conn.disconnect()
        }
    }
}
