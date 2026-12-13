/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import android.content.Context
import android.util.Log
import androidx.core.content.edit
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import java.security.MessageDigest
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * The panel's Happ routing profile ([HappRoutingProfile]) around a VLESS
 * connect: what a subscription fetch does to the stored one ([afterFetch]),
 * the geo files it reads ([syncInBackground], [presentAfterWait]), a profile
 * Xray refused ([noteRefused]), and what the main screen says about it
 * ([statusOf]).
 *
 * WHY (2026-12-11, the user's call: "правила маршрутизации перенеси в
 * приложение как профиль happ"): our panel sends its rules only in the
 * subscription's `routing` response header, the configs carry a nearly empty
 * `routing`; the app applies the profile itself ([HappRouting]) as Happ does.
 *
 * The profile is kept with the cached subscription (encrypted, XraySubscription's
 * cache), the geo files in `<filesDir>/xray` ([XrayGeoFiles.dir]), the mark of
 * a refused profile in plain preferences: only a hash, which says nothing.
 * Logs carry [HappRoutingProfile.summary] and file names, never an entry or a URL.
 */
object XrayRouting {
    private const val TAG = "WireGuard/XrayRouting"

    /** The subscription response header the profile comes in. */
    const val HEADER = "routing"

    /**
     * How long a connect waits for geo files that are missing. They come from
     * the panel's CDN (jsdelivr on 2026-12-11), which a whitelisted network may
     * not reach at all; past this the connect goes on with the files on disk,
     * the profile without the entries that need the others.
     */
    const val CONNECT_WAIT_MS = 20_000L
    private const val WAIT_SLICE_MS = 250L

    private const val PREFS = "xray_routing"
    private const val KEY_REFUSED = "refused"

    // ---- the header -------------------------------------------------------

    /** What a fetch did to the stored profile, for the log line. */
    enum class Change {
        /** No header, and none was stored. */
        NONE,

        /** A profile, new or changed. */
        SET,

        /** The same profile as stored. */
        SAME,

        /** `happ://routing/off`: the panel turned routing off. */
        OFF,

        /** No header any more: the stored profile is dropped. */
        DROPPED,

        /** A header that is no profile: the stored one, if any, is kept. */
        UNREADABLE,
    }

    /** The profile JSON to keep after a fetch ([HappRoutingProfile.toJson]; null: none), and why. */
    class AfterFetch(val profileJson: String?, val change: Change)

    /**
     * The profile to keep after a successful fetch whose `routing` header was
     * [header], the stored one being [previousJson]:
     *  - a profile: it ([Change.SET], or [Change.SAME]);
     *  - `happ://routing/off`: none (Happ's own link to turn routing off);
     *  - no header: none. Happ itself keeps a profile once added — it sits in
     *    the user's list of profiles there — but this app has no such list, and
     *    the panel is the source of truth: a provider that stops sending the
     *    header (or sends it to another app only) means no rules, and rules
     *    nobody sends any more must not go on steering the traffic;
     *  - a header that is no profile (broken base64, not JSON, past the caps):
     *    the stored one stays. A typo on the panel's side must not switch the
     *    routing off under the user, nor on: what was applied before is.
     * Only a fetch that gave a usable body gets here; a failed one changes nothing.
     * An answer from the panel's spare address ([fromSpare], [SubscriptionFallback])
     * without the header keeps the stored profile: a static copy on another
     * host may send no headers at all, and saying nothing there is no word
     * from the panel.
     */
    fun afterFetch(header: String?, previousJson: String?, fromSpare: Boolean = false): AfterFetch {
        val previous = previousJson?.let(HappRoutingProfile::fromJson)?.toJson()
        if (header.isNullOrBlank()) {
            if (fromSpare) return AfterFetch(previous, if (previous == null) Change.NONE else Change.SAME)
            return AfterFetch(null, if (previous == null) Change.NONE else Change.DROPPED)
        }
        if (HappRoutingProfile.headerTurnsOff(header)) return AfterFetch(null, Change.OFF)
        val profile = HappRoutingProfile.fromHeader(header) ?: return AfterFetch(previous, Change.UNREADABLE)
        val json = profile.toJson()
        return AfterFetch(json, if (json == previous) Change.SAME else Change.SET)
    }

    /** The log line for [after]: the change, and the profile's [HappRoutingProfile.summary]. */
    fun describe(after: AfterFetch): String {
        val summary = after.profileJson?.let(HappRoutingProfile::fromJson)?.summary()
        return when (after.change) {
            Change.NONE -> "no routing profile"
            Change.SET -> "routing profile $summary"
            Change.SAME -> "routing profile unchanged ($summary)"
            Change.OFF -> "the panel turned routing off; the saved profile is dropped"
            Change.DROPPED -> "no routing header any more; the saved profile is dropped"
            Change.UNREADABLE -> "the routing header is not a Happ profile; " +
                (if (summary != null) "keeping the saved one ($summary)" else "none saved")
        }
    }

    // ---- a refused profile ----------------------------------------------

    /**
     * The identity of [profile] as served by the subscription [urlKey]
     * ([XraySubscription.urlKey]): what a refusal is remembered under. The
     * profile's whole JSON is in it, so a new LastUpdated, new URLs or new
     * entries make a new key, and the next connect tries the profile again.
     */
    fun key(urlKey: String, profile: HappRoutingProfile, fakeDnsOverride: Boolean? = null): String {
        // A debug xrayfakedns that differs from the profile makes another
        // config: its refusal is not the profile's. Without one, the key is
        // what it was before the override existed.
        val extra = if (fakeDnsOverride != null && fakeDnsOverride != profile.fakeDns) "\nfakedns=$fakeDnsOverride" else ""
        return MessageDigest.getInstance("SHA-256").digest((urlKey + "\n" + profile.toJson() + extra).toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }

    fun isRefused(context: Context, key: String): Boolean = prefs(context).getString(KEY_REFUSED, null) == key

    /**
     * Xray refused the config with the profile [key] and ran without it
     * (XrayLaunch's fallback): later connects skip the profile until it
     * changes. One key only: a newer profile replaces the mark either way.
     */
    fun noteRefused(context: Context, key: String) {
        if (isRefused(context, key)) return
        prefs(context).edit { putString(KEY_REFUSED, key) }
        Log.w(TAG, "the routing profile is marked refused: connects go without it until the panel changes it")
        bump()
    }

    private fun prefs(context: Context) = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    // ---- the geo files --------------------------------------------------

    // One thread: XrayGeoFiles.sync must not run twice at once on the directory.
    private val executor = Executors.newSingleThreadExecutor { r -> Thread(r, "xray-geo-sync").apply { isDaemon = true } }
    private val lock = Any()
    private var inFlight: Future<*>? = null
    private var inFlightJson: String? = null

    private val changesFlow = MutableStateFlow(0L)

    /**
     * Bumped when a sync starts or ends, when a profile is marked refused, and
     * when a fetch after a connect saved a new copy of the subscription
     * ([noteSubscriptionSaved]): the screen reads its server list and [statusOf] again.
     */
    val changes: StateFlow<Long> get() = changesFlow

    private fun bump() {
        changesFlow.update { it + 1 }
    }

    /** A new copy of the subscription was saved in the background ([XrayConnect.refreshAfterConnect]). */
    fun noteSubscriptionSaved() = bump()

    /**
     * The geo codes a cut must hold for [profile] applied to the configs of
     * the subscription [body]: the profile's ([HappRoutingProfile.geoCodes])
     * and the configs' own ([HappRouting.subscriptionGeoCodes]), by file. The
     * same at the background sync and at connect, so neither undoes the other's cut.
     */
    fun wantedCodes(profile: HappRoutingProfile, body: String?): Map<String, Set<String>> =
        HappRouting.mergeCodes(listOfNotNull(profile.geoCodes(), body?.let(HappRouting::subscriptionGeoCodes)))

    /**
     * Starts [XrayGeoFiles.sync] for [profile] (and the codes of the
     * subscription [body], [wantedCodes]) on the sync thread, or returns the
     * one already under way for the same. Never blocks; downloads only what
     * [XrayGeoFiles.plan] says is due and cuts only what [XrayGeoFiles.work]
     * says, so a call with everything in place costs a read of the state file.
     * Runs over whatever network the app has: before a connect, the physical one.
     */
    fun syncInBackground(context: Context, profile: HappRoutingProfile, body: String? = null): Future<*> {
        val appContext = context.applicationContext
        val wanted = wantedCodes(profile, body)
        val json = profile.toJson() + "\n" + wanted
        synchronized(lock) {
            inFlight?.let { if (!it.isDone && inFlightJson == json) return it }
            bump()
            val f = executor.submit {
                try {
                    runSync(appContext, profile, wanted)
                } finally {
                    bump()
                }
            }
            inFlight = f
            inFlightJson = json
            return f
        }
    }

    private fun runSync(context: Context, profile: HappRoutingProfile, wanted: Map<String, Set<String>>) {
        val started = System.nanoTime()
        try {
            val synced = XrayGeoFiles.sync(XrayGeoFiles.dir(context), profile, System.currentTimeMillis(), wanted)
            synced.derived?.let(::logDerived)
            if (synced.results.isEmpty()) return
            // File names, plans and XrayGeoFiles.Result details: never a URL.
            val results = synced.results.entries.joinToString { (file, r) -> "$file ${synced.plans[file]}: ${r.detail}" }
            val missing = profile.geoFiles() - synced.present
            Log.i(TAG, "geo files: $results in ${(System.nanoTime() - started) / 1_000_000} ms" +
                (if (missing.isNotEmpty()) "; still missing ${missing.joinToString()}" else ""))
        } catch (e: Exception) {
            Log.w(TAG, "geo files: the sync failed: ${e.javaClass.simpleName}")
        }
    }

    /**
     * The geo files [profile] reads that are on disk, for a connect: at once
     * when all are there (no network at all; a due refresh runs in the
     * background), else after waiting for a sync up to [boundMs] or until
     * [aborted] (a disconnect queued behind the connect). Files no URL can
     * bring (an `ext:` file, a profile without `Geoipurl`) are not waited for.
     * Blocking: call it on Dispatchers.IO.
     */
    fun presentAfterWait(
        context: Context,
        profile: HappRoutingProfile,
        boundMs: Long,
        aborted: () -> Boolean,
        body: String? = null,
    ): Set<String> {
        val dir = XrayGeoFiles.dir(context)
        val needed = profile.geoFiles()
        val present = XrayGeoFiles.present(dir, needed)
        val fetchable = (needed - present).filter { XrayGeoFiles.urlFor(profile, it) != null }
        if (fetchable.isEmpty()) return present
        Log.i(TAG, "geo files: ${fetchable.joinToString()} not on disk yet; waiting up to ${boundMs / 1000} s")
        val started = System.currentTimeMillis()
        val outcome = awaitBounded(syncInBackground(context, profile, body), boundMs, WAIT_SLICE_MS, aborted)
        val now = XrayGeoFiles.present(dir, needed)
        Log.i(TAG, "geo files: $outcome after ${System.currentTimeMillis() - started} ms, " +
            "${now.size}/${needed.size} on disk")
        return now
    }

    /**
     * The files Xray loads made right for [profile] and the subscription
     * [body] ([XrayGeoFiles.derive]: cut with UseChunkFiles, whole without),
     * and which codes they have, for [HappRouting.applyWithFiles]. Blocking (a
     * cut reads the whole original); call it on Dispatchers.IO after
     * [presentAfterWait]. Empty — nothing known, every entry kept — when it fails.
     */
    fun geoCodes(context: Context, profile: HappRoutingProfile, body: String?): Map<String, XrayGeoFiles.Codes> = try {
        val d = XrayGeoFiles.derive(XrayGeoFiles.dir(context), wantedCodes(profile, body), profile.useChunkFiles)
        logDerived(d)
        d.codes
    } catch (e: Exception) {
        Log.w(TAG, "geo files: the codes could not be checked: ${e.javaClass.simpleName}")
        emptyMap()
    }

    // File names, codes and sizes: no URL, no entry of the panel's beyond a code.
    private fun logDerived(d: XrayGeoFiles.Derived) {
        d.notes.forEach { Log.i(TAG, "geo files: $it") }
        for ((file, c) in d.codes) {
            val missing = c.missing
            if (missing.isNotEmpty()) Log.w(TAG, "geo files: $file has no ${missing.sorted().joinToString()}")
        }
    }

    /** How [awaitBounded] ended. */
    enum class Wait { DONE, TIMED_OUT, ABORTED }

    /**
     * Waits for [future] up to [boundMs], looking at [aborted] every [sliceMs].
     * The future is not cancelled: a download cut off here goes on and serves
     * the next connect.
     */
    internal fun awaitBounded(future: Future<*>, boundMs: Long, sliceMs: Long, aborted: () -> Boolean): Wait {
        val deadline = System.nanoTime() + boundMs * 1_000_000
        while (true) {
            if (aborted()) return Wait.ABORTED
            val left = (deadline - System.nanoTime()) / 1_000_000
            if (left <= 0) return Wait.TIMED_OUT
            try {
                future.get(minOf(left, sliceMs), TimeUnit.MILLISECONDS)
                return Wait.DONE
            } catch (_: TimeoutException) {
            } catch (_: ExecutionException) {
                return Wait.DONE
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return Wait.ABORTED
            }
        }
    }
}
