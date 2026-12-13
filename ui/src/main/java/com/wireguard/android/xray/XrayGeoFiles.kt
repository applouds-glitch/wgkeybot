/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import android.content.Context
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * The geo files a [HappRoutingProfile] reads (`geoip.dat`, `geosite.dat`):
 * when to download them, and the download.
 *
 * They live in `<filesDir>/xray`, the asset directory native hands Xray
 * (`platform.AssetLocation`), and come from the profile's `Geoipurl` /
 * `Geositeurl` only. Happ falls back to its own default URLs (Loyalsoldier's
 * releases) for a profile without them; we do not fetch from a source the
 * provider did not name, and the entries that need a missing file are left out
 * instead ([HappRouting.applyWithFiles]).
 *
 * The downloads run before the VPN is up, over the physical network. The URLs
 * seen live (2026-12-11) are on cdn.jsdelivr.net, which serves GitHub content;
 * under the mobile operators' whitelists GitHub's TLS is reset (CLAUDE.md,
 * RTK whitelist check 2026-11-09/11), and jsdelivr may well fare the same. So a
 * failed download must never stop a connect: the profile is applied without
 * the entries that need the file.
 *
 * `UseChunkFiles` (Happ docs, Russian page): Happ cuts the sections the
 * profile uses out of the downloaded files and hands the core the cut copies,
 * so that the core does not die at start under iOS's 50 MB memory limit; it
 * cuts again after a download and after the rules change. Done here the same
 * way (2026-12-11, the user's call), in pure Kotlin ([GeoDat]):
 *  - the downloads land under [originalName] (`geoip.full.dat`,
 *    `geosite.full.dat`), names Xray never opens;
 *  - [GEOIP]/[GEOSITE], the names Xray loads, are the cut — exactly the codes
 *    wanted ([XrayRouting.wantedCodes]: the profile's and the subscription
 *    configs' own) — with `UseChunkFiles`, or a hard link to the original
 *    (a copy where a link cannot be made) without it;
 *  - [work] decides from the record in [State.loaded] whether the loaded
 *    file is still right; every write goes to a temporary file renamed over
 *    the loaded name, so Xray never opens half a file;
 *  - an original that cannot be read as a geo list leaves the full file
 *    loaded (a warning in the notes), as if the profile had no UseChunkFiles.
 * The same pass learns which wanted codes the file has ([Codes]): the
 * profile's entries for a code the file lacks are left out
 * ([HappRouting.applyWithFiles]) in both modes, where Xray would refuse the
 * whole config for one unknown code. An install from before keeps its full
 * files under the loaded names until [adoptLegacy] links them to the
 * original names.
 *
 * Nothing here logs: the caller logs the results ([Result.detail] is safe:
 * class names, statuses, sizes, never a URL or a body).
 */
object XrayGeoFiles {
    /** The asset directory under filesDir, as native reads it. */
    const val DIR = "xray"
    const val GEOIP = "geoip.dat"
    const val GEOSITE = "geosite.dat"

    /** Where the URL and LastUpdated each file came from are kept. */
    const val STATE_FILE = "geo_state.json"

    /** The files with an original kept beside the one Xray loads (the ones a profile can name a URL for). */
    val CUTTABLE = setOf(GEOIP, GEOSITE)

    /** Where the download of [file] is kept: `geoip.full.dat` for `geoip.dat`; an `ext:` file is its own original. */
    fun originalName(file: String): String = if (file in CUTTABLE) file.removeSuffix(".dat") + ".full.dat" else file

    /** jsdelivr serves GitHub files up to 20 MB; the cap leaves room above that. */
    const val MAX_BYTES = 64L * 1024 * 1024
    const val CONNECT_TIMEOUT_MS = 5_000
    const val READ_TIMEOUT_MS = 20_000
    const val ATTEMPTS = 2

    /** Happ stops a geo download that has not finished in 3 minutes (its docs); so do we, per attempt. */
    const val DEADLINE_MS = 180_000L

    /** Happ: "geo files update at most once a week, even if the profile updates more often." */
    const val MIN_REFRESH_MS = 7L * 24 * 60 * 60 * 1000

    fun dir(context: Context): File = File(context.filesDir, DIR)

    // ---- the policy ------------------------------------------------------

    /** Where an on-disk file came from. */
    data class Source(val url: String, val lastUpdated: Long?, val downloadedAtMs: Long)

    /** How the file Xray loads was made from its original. */
    enum class Mode(val word: String) {
        /** The original itself (a hard link, or a copy). */
        FULL("full"),

        /** The original's entries for [Loaded.wanted] only ([GeoDat.cut]). */
        CUT("cut"),
    }

    /**
     * The record of a loaded file: made in [mode] from the original [original]
     * ([originalId]); of the codes [wanted], the original has [found] — null
     * when the original could not be read as a geo list (then [mode] is FULL,
     * and nothing is tried again until the original changes).
     */
    data class Loaded(val mode: Mode, val original: String, val wanted: Set<String>, val found: Set<String>?)

    /**
     * The [Source] of each file downloaded so far, by file name, and the
     * [Loaded] record of each file Xray loads.
     */
    data class State(val files: Map<String, Source> = emptyMap(), val loaded: Map<String, Loaded> = emptyMap()) {
        fun with(file: String, source: Source) = copy(files = files + (file to source))

        fun withLoaded(file: String, record: Loaded) = copy(loaded = loaded + (file to record))

        fun toJson(): String {
            val o = JSONObject()
            files.forEach { (name, s) ->
                val e = JSONObject().put("url", s.url).put("downloaded_at", s.downloadedAtMs)
                s.lastUpdated?.let { e.put("last_updated", it) }
                o.put(name, e)
            }
            val l = JSONObject()
            loaded.forEach { (name, r) ->
                val e = JSONObject().put("mode", r.mode.word).put("original", r.original)
                    .put("wanted", JSONArray(r.wanted.sorted()))
                r.found?.let { e.put("found", JSONArray(it.sorted())) }
                l.put(name, e)
            }
            return JSONObject().put("files", o).put("loaded", l).toString()
        }

        companion object {
            /** The state in [text], or an empty one for anything unreadable: every file is then downloaded again. */
            fun fromJson(text: String?): State {
                if (text == null) return State()
                return try {
                    val files = JSONObject(text).optJSONObject("files") ?: return State()
                    val out = linkedMapOf<String, Source>()
                    for (name in files.keys()) {
                        val e = files.optJSONObject(name) ?: continue
                        val url = e.optString("url").takeIf { it.isNotEmpty() } ?: continue
                        val last = if (e.has("last_updated")) e.optLong("last_updated", -1).takeIf { it >= 0 } else null
                        out[name] = Source(url, last, e.optLong("downloaded_at", 0))
                    }
                    State(out, loadedFromJson(JSONObject(text).optJSONObject("loaded")))
                } catch (_: JSONException) {
                    State()
                }
            }

            // A record that cannot be read is no record: the file is made again.
            private fun loadedFromJson(o: JSONObject?): Map<String, Loaded> {
                o ?: return emptyMap()
                val out = linkedMapOf<String, Loaded>()
                for (name in o.keys()) {
                    val e = o.optJSONObject(name) ?: continue
                    val mode = Mode.entries.firstOrNull { it.word == e.optString("mode") } ?: continue
                    val original = e.optString("original").takeIf { it.isNotEmpty() } ?: continue
                    val wanted = strings(e.optJSONArray("wanted")) ?: continue
                    val found = if (e.has("found")) strings(e.optJSONArray("found")) ?: continue else null
                    if (mode == Mode.CUT && found == null) continue
                    out[name] = Loaded(mode, original, wanted, found)
                }
                return out
            }

            private fun strings(a: JSONArray?): Set<String>? {
                a ?: return null
                val out = linkedSetOf<String>()
                for (i in 0 until a.length()) out.add(a.opt(i) as? String ?: return null)
                return out
            }
        }
    }

    /**
     * What is known of the codes of one geo file: of those [asked], the file
     * has [found]; null [found]: nothing is known (it could not be read).
     */
    data class Codes(val asked: Set<String>, val found: Set<String>?) {
        /** Known to be absent: asked, and not found. A code never asked about is not. */
        fun lacks(code: String): Boolean = found != null && code in asked && code !in found

        /** The codes known to be absent. */
        val missing: Set<String> get() = found?.let { asked - it } ?: emptySet()
    }

    /** What to do about one file. */
    sealed class Plan {
        /** The file on disk is the one the profile names, and not due. */
        object Keep : Plan() {
            override fun toString() = "Keep"
        }

        /** Download [url]. */
        data class Download(val url: String, val reason: Reason) : Plan() {
            override fun toString() = "Download($reason)"
        }

        /** Not on disk, and the profile names no URL for it: its entries must go. */
        object Unavailable : Plan() {
            override fun toString() = "Unavailable"
        }
    }

    enum class Reason {
        /** Not on disk. */
        MISSING,

        /** On disk, but from another URL, or from nowhere we recorded. */
        URL_CHANGED,

        /** The profile's LastUpdated is newer than the one the file came with (or that had none). */
        NEWER,
    }

    /** The URL [profile] names for [file], if any. */
    fun urlFor(profile: HappRoutingProfile, file: String): String? = when (file) {
        GEOIP -> profile.geoipUrl
        GEOSITE -> profile.geositeUrl
        else -> null
    }

    /**
     * What to do about each geo file [profile] reads, given which of them are
     * [present] on disk, the [state] they came with, and the time [nowMs]:
     *  - missing: download it if the profile names a URL, else [Plan.Unavailable];
     *  - on disk with no URL in the profile: keep it (nothing says replace it);
     *  - another URL than recorded, or none recorded: download;
     *  - the profile's LastUpdated newer than recorded, or recorded none
     *    (Happ: "if the new date is later, or the old date is missing"):
     *    download, but not within [MIN_REFRESH_MS] of the last download
     *    (Happ's once-a-week). A clock behind the last download counts as due.
     *  - else keep it.
     * `ext:` files are no profile's to name a URL for: present is kept, absent
     * is unavailable.
     */
    fun plan(profile: HappRoutingProfile, state: State, present: Set<String>, nowMs: Long): Map<String, Plan> {
        val out = linkedMapOf<String, Plan>()
        for (file in profile.geoFiles()) {
            val url = urlFor(profile, file)
            val source = state.files[file]
            out[file] = when {
                file !in present -> if (url != null) Plan.Download(url, Reason.MISSING) else Plan.Unavailable
                url == null -> Plan.Keep
                source == null || source.url != url -> Plan.Download(url, Reason.URL_CHANGED)
                profile.lastUpdated != null && (source.lastUpdated == null || profile.lastUpdated > source.lastUpdated) -> {
                    val age = nowMs - source.downloadedAtMs
                    if (age in 0 until MIN_REFRESH_MS) Plan.Keep else Plan.Download(url, Reason.NEWER)
                }
                else -> Plan.Keep
            }
        }
        return out
    }

    // ---- the IO ----------------------------------------------------------

    /** A download's outcome: never an exception. */
    sealed class Result {
        abstract val detail: String

        data class Ok(val bytes: Long) : Result() {
            override val detail get() = "$bytes bytes"
        }

        /** [detail] is safe to log: no URL, no body. */
        data class Failed(override val detail: String) : Result()
    }

    /** Opens a connection; the tests stand in for the network here. */
    fun interface Opener {
        fun open(url: URL): HttpURLConnection
    }

    private val NETWORK = Opener { it.openConnection() as HttpURLConnection }

    /**
     * [url] into [target], up to [attempts] times: https only (a redirect to
     * anything else is refused), [CONNECT_TIMEOUT_MS] / [READ_TIMEOUT_MS],
     * [DEADLINE_MS] per attempt, at most [maxBytes]. Written to a temporary
     * file in the target's directory, synced, then renamed over the target, so
     * Xray never reads half a file and a failure leaves the old one in place.
     * The body must look like a geo file (a protobuf list: first byte 0x0A), so
     * an HTML error page is not kept under the final name.
     */
    fun download(
        url: String,
        target: File,
        maxBytes: Long = MAX_BYTES,
        attempts: Int = ATTEMPTS,
        opener: Opener = NETWORK,
    ): Result {
        if (!HappRoutingProfile.isHttpsUrl(url)) return Result.Failed("not an https URL")
        var last = Result.Failed("no attempt")
        for (i in 1..attempts.coerceAtLeast(1)) {
            when (val r = attempt(url, target, maxBytes, opener)) {
                is Result.Ok -> return r
                is Result.Failed -> last = r
            }
            if (!retryable(last.detail)) break
        }
        return last
    }

    // A refusal the next attempt would meet again is not worth the wait.
    private fun retryable(detail: String) = !detail.startsWith("HTTP 4") && !detail.startsWith("not ") &&
        !detail.startsWith("larger") && !detail.startsWith("redirected")

    private fun attempt(url: String, target: File, maxBytes: Long, opener: Opener): Result {
        val dir = target.absoluteFile.parentFile ?: return Result.Failed("no directory")
        if (!dir.isDirectory && !dir.mkdirs()) return Result.Failed("the directory cannot be made")
        val started = System.nanoTime()
        fun ms() = (System.nanoTime() - started) / 1_000_000
        var tmp: File? = null
        val conn = try {
            opener.open(URL(url))
        } catch (e: Exception) {
            return Result.Failed("${e.javaClass.simpleName} opening")
        }
        try {
            conn.connectTimeout = CONNECT_TIMEOUT_MS
            conn.readTimeout = READ_TIMEOUT_MS
            conn.instanceFollowRedirects = true
            conn.useCaches = false
            val code = conn.responseCode
            if (!conn.url.protocol.equals("https", ignoreCase = true)) return Result.Failed("redirected off https")
            if (code !in 200..299) return Result.Failed("HTTP $code")
            if (conn.contentLengthLong > maxBytes) return Result.Failed("larger than ${maxBytes / (1024 * 1024)} MiB")
            val part = File.createTempFile("$DIR-", PART_SUFFIX, dir)
            tmp = part
            val n = conn.inputStream.use { input ->
                FileOutputStream(part).use { out ->
                    val n = copyCapped(input, out, maxBytes, started + DEADLINE_MS * 1_000_000)
                    if (n > 0) {
                        out.flush()
                        out.fd.sync()
                    }
                    n
                }
            }
            if (n < 0) return Result.Failed(if (n == OVER_CAP) "larger than ${maxBytes / (1024 * 1024)} MiB" else "past the ${DEADLINE_MS / 1000} s deadline")
            if (n == 0L || !looksLikeGeoFile(part)) return Result.Failed("not a geo file ($n bytes)")
            if (!part.renameTo(target)) return Result.Failed("the rename failed")
            tmp = null
            return Result.Ok(n)
        } catch (e: Exception) {
            // Exception messages are not passed on: an UnknownHostException or
            // an SSL error can carry the host.
            return Result.Failed("${e.javaClass.simpleName} after ${ms()} ms")
        } finally {
            tmp?.delete()
            conn.disconnect()
        }
    }

    private const val PART_SUFFIX = ".part"
    private const val OVER_CAP = -1L
    private const val PAST_DEADLINE = -2L

    /** [input] into [out]: the byte count, [OVER_CAP] past [cap], [PAST_DEADLINE] after [deadlineNanos]. */
    internal fun copyCapped(input: InputStream, out: java.io.OutputStream, cap: Long, deadlineNanos: Long): Long {
        val buf = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) return total
            total += n
            if (total > cap) return OVER_CAP
            if (System.nanoTime() - deadlineNanos > 0) return PAST_DEADLINE
            out.write(buf, 0, n)
        }
    }

    /** GeoIPList/GeoSiteList: field 1, length-delimited — tag byte 0x0A. */
    private fun looksLikeGeoFile(f: File): Boolean = f.inputStream().use { it.read() == 0x0A }

    // ---- the files together ----------------------------------------------

    /** What [sync] did: the state to keep, which files are now on disk, and what [derive] made of them. */
    class Synced(
        val state: State,
        val present: Set<String>,
        val results: Map<String, Result>,
        val plans: Map<String, Plan>,
        val derived: Derived? = null,
    )

    private fun nonEmpty(f: File) = f.isFile && f.length() > 0

    /**
     * Which of [files] can be had in [dir]: the original or the file Xray
     * loads is there (an install from before 2026-12-11 has only the latter,
     * until [adoptLegacy]).
     */
    fun present(dir: File, files: Set<String>): Set<String> =
        files.filterTo(linkedSetOf()) { nonEmpty(File(dir, originalName(it))) || nonEmpty(File(dir, it)) }

    /** Which of [files] have their original (the download) in [dir]: what [plan] decides downloads by. */
    fun presentOriginals(dir: File, files: Set<String>): Set<String> =
        files.filterTo(linkedSetOf()) { nonEmpty(File(dir, originalName(it))) }

    // The sync thread and a connect both write the loaded files and the
    // state: one at a time. Downloads run outside it.
    private val lock = Any()

    /**
     * [plan] carried out in [dir]: each file due is downloaded to its
     * [originalName], the state updated for each one that arrived, and the
     * files Xray loads made again where [work] says so ([derive], for the
     * codes [wanted] and the profile's UseChunkFiles). Blocking; run it off the
     * main thread, and not twice at once for the same directory. The caller
     * then applies the profile with [Synced.present] ([HappRouting.applyWithFiles]).
     */
    fun sync(
        dir: File,
        profile: HappRoutingProfile,
        nowMs: Long,
        wanted: Map<String, Set<String>> = profile.geoCodes(),
        fetch: (url: String, target: File) -> Result = { u, t -> download(u, t) },
    ): Synced {
        synchronized(lock) {
            // Leftovers of a write the process died in: never read, only space.
            dir.listFiles { f -> f.name.startsWith("$DIR-") && f.name.endsWith(PART_SUFFIX) }?.forEach { it.delete() }
            adoptLegacy(dir)
        }
        val plans = plan(profile, readState(dir), presentOriginals(dir, profile.geoFiles()), nowMs)
        val results = linkedMapOf<String, Result>()
        val arrived = linkedMapOf<String, Source>()
        for ((file, p) in plans) {
            if (p !is Plan.Download) continue
            val r = fetch(p.url, File(dir, originalName(file)))
            results[file] = r
            if (r is Result.Ok) arrived[file] = Source(p.url, profile.lastUpdated, nowMs)
        }
        val derived = synchronized(lock) {
            val before = readState(dir)
            var state = before
            arrived.forEach { (file, source) -> state = state.with(file, source) }
            val d = deriveLocked(dir, state, wanted, profile.useChunkFiles)
            if (d.state != before) writeState(dir, d.state)
            d
        }
        return Synced(derived.state, present(dir, profile.geoFiles()), results, plans, derived)
    }

    // ---- the files Xray loads ----------------------------------------------

    /** What to do about a loaded file ([work]). */
    enum class Work {
        /** It is what is asked for, and its codes are known. */
        NONE,

        /** Cut it again from the original. */
        CUT,

        /** Make it the original again; its codes are known from the record. */
        LINK,

        /** It is the original; read which codes it has. */
        SCAN,

        /** Make it the original again, and read its codes. */
        LINK_AND_SCAN,
    }

    /**
     * The re-cut policy for one loaded file, given its [record], whether it
     * is on disk ([loadedPresent]), the identity of its original now
     * ([originalId]: size and mtime, so a new download is a new one), whether
     * the profile asks for the cut ([chunk]) and the codes [wanted]:
     *  - cut asked: nothing to do when the record is a cut of this original for
     *    exactly these codes and the file is there; else cut. Not when this
     *    original could not be read before (record without `found`): it is
     *    loaded whole, and tried again only once it changes;
     *  - whole asked (or the cut impossible): the file must be this original
     *    (else LINK), and its codes known — from a record of this original whose
     *    codes cover [wanted], cut or whole — or read (SCAN).
     */
    fun work(record: Loaded?, loadedPresent: Boolean, originalId: String, chunk: Boolean, wanted: Set<String>): Work {
        val same = record != null && record.original == originalId
        val unreadable = same && record!!.found == null
        if (chunk && !unreadable) {
            return if (same && loadedPresent && record!!.mode == Mode.CUT && record.wanted == wanted) Work.NONE else Work.CUT
        }
        val linked = same && loadedPresent && record!!.mode == Mode.FULL
        val known = unreadable || (same && record!!.wanted.containsAll(wanted))
        return when {
            linked && known -> Work.NONE
            linked -> Work.SCAN
            known -> Work.LINK
            else -> Work.LINK_AND_SCAN
        }
    }

    /**
     * What [derive] found and did: the state with the new records, the
     * [Codes] of each file asked about (none for a file not on disk), and
     * lines for the log (file names, codes, sizes, problems; never a URL).
     */
    class Derived(val state: State, val codes: Map<String, Codes>, val notes: List<String>)

    /**
     * The files Xray loads made right for the codes [wanted] (by file) in
     * [dir] — cut with [chunk], whole without ([work]) — and what is known of
     * their codes. An `ext:` file is read where it is, never changed. Blocking
     * (a cut reads the whole original: some 100 ms for 20 MB); safe beside a
     * running [sync]. Never throws for a file's content.
     */
    fun derive(dir: File, wanted: Map<String, Set<String>>, chunk: Boolean): Derived = synchronized(lock) {
        adoptLegacy(dir)
        val before = readState(dir)
        val d = deriveLocked(dir, before, wanted, chunk)
        if (d.state != before) writeState(dir, d.state)
        d
    }

    private fun deriveLocked(dir: File, initial: State, wanted: Map<String, Set<String>>, chunk: Boolean): Derived {
        var state = initial
        val codes = linkedMapOf<String, Codes>()
        val notes = mutableListOf<String>()
        for ((file, asked) in wanted) {
            if (file !in CUTTABLE) {
                File(dir, file).takeIf { it.isFile }?.let { codes[file] = scanCodes(it, asked, file, notes) }
                continue
            }
            val original = File(dir, originalName(file))
            val loaded = File(dir, file)
            if (!nonEmpty(original)) {
                // A cut whose original is gone (deleted by hand): what it holds is what Xray gets.
                if (loaded.isFile) codes[file] = scanCodes(loaded, asked, file, notes)
                continue
            }
            val id = idOf(original)
            val record = state.loaded[file]
            val started = System.nanoTime()
            fun ms() = (System.nanoTime() - started) / 1_000_000
            when (val w = work(record, loaded.isFile, id, chunk, asked)) {
                Work.NONE -> codes[file] = Codes(asked, record!!.found?.intersect(asked))
                Work.CUT -> when (val o = cutInto(dir, original, loaded, asked)) {
                    is GeoDat.Outcome.Ok -> {
                        state = state.withLoaded(file, Loaded(Mode.CUT, id, asked, o.found))
                        codes[file] = Codes(asked, o.found)
                        notes += "$file: cut to ${o.found.size} of ${asked.size} code(s), ${o.written} of " +
                            "${original.length()} bytes, ${o.entries} entries read, in ${ms()} ms"
                    }
                    is GeoDat.Outcome.Failed -> {
                        codes[file] = Codes(asked, null)
                        notes += "$file: not cut (${o.detail})"
                        if (placeNoted(dir, original, loaded, file, notes))
                            state = state.withLoaded(file, Loaded(Mode.FULL, id, asked, null))
                    }
                }
                Work.LINK -> {
                    codes[file] = Codes(asked, record!!.found?.intersect(asked))
                    if (placeNoted(dir, original, loaded, file, notes)) state = state.withLoaded(file, record.copy(mode = Mode.FULL))
                }
                Work.SCAN, Work.LINK_AND_SCAN -> {
                    val c = scanCodes(original, asked, file, notes)
                    codes[file] = c
                    if (w == Work.SCAN || placeNoted(dir, original, loaded, file, notes))
                        state = state.withLoaded(file, Loaded(Mode.FULL, id, asked, c.found))
                }
            }
        }
        return Derived(state, codes, notes)
    }

    /** [place], with a line for the log either way. */
    private fun placeNoted(dir: File, original: File, loaded: File, name: String, notes: MutableList<String>): Boolean {
        val ok = place(dir, original, loaded)
        notes += if (ok) "$name: the full file is loaded (${original.length()} bytes)" else "$name: the full file could not be put in place"
        return ok
    }

    /** The identity of an original: a new download is a new file, so a new size or mtime. */
    internal fun idOf(f: File): String = "${f.length()}:${f.lastModified()}"

    private fun scanCodes(f: File, asked: Set<String>, name: String, notes: MutableList<String>): Codes {
        val o = try {
            FileInputStream(f).use { GeoDat.scan(it, f.length(), asked) }
        } catch (e: IOException) {
            GeoDat.Outcome.Failed(e.javaClass.simpleName)
        }
        return when (o) {
            is GeoDat.Outcome.Ok -> Codes(asked, o.found)
            is GeoDat.Outcome.Failed -> {
                notes += "$name: not readable as a geo list (${o.detail}); its codes are not checked"
                Codes(asked, null)
            }
        }
    }

    /** [original]'s entries for [asked] into [loaded], through a temporary file; the outcome of the cut. */
    private fun cutInto(dir: File, original: File, loaded: File, asked: Set<String>): GeoDat.Outcome {
        var tmp: File? = null
        return try {
            val part = File.createTempFile("$DIR-", PART_SUFFIX, dir)
            tmp = part
            val o = FileInputStream(original).use { input ->
                FileOutputStream(part).use { fos ->
                    val out = BufferedOutputStream(fos, 64 * 1024)
                    val o = GeoDat.cut(input, original.length(), asked, out)
                    out.flush()
                    fos.fd.sync()
                    o
                }
            }
            when {
                o !is GeoDat.Outcome.Ok -> o
                !part.renameTo(loaded) -> GeoDat.Outcome.Failed("the rename failed")
                else -> o
            }
        } catch (e: IOException) {
            GeoDat.Outcome.Failed(e.javaClass.simpleName)
        } finally {
            tmp?.delete()
        }
    }

    /**
     * Hard-links [from] to [to] and says whether it did; false where links are
     * not to be had (the JVM tests' stub of Os.link, a file system without).
     * Checked afterwards: only a name that is really there counts.
     */
    @Volatile
    internal var linker: (from: File, to: File) -> Boolean = { from, to ->
        try {
            android.system.Os.link(from.path, to.path)
            to.isFile && to.length() == from.length()
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * [to] made the same file as [from]: a hard link (no second copy of 20 MB)
     * or a copy, under a temporary name renamed over [to], so [to] is whole at
     * every moment. Never writes through an existing name: a loaded file may
     * be a link to the original, and writing into it would change both.
     */
    private fun place(dir: File, from: File, to: File): Boolean {
        var tmp: File? = null
        return try {
            val part = File.createTempFile("$DIR-", PART_SUFFIX, dir)
            tmp = part
            part.delete()
            if (!linker(from, part)) {
                // Only the name: a link that half-happened must not be written through.
                part.delete()
                FileInputStream(from).use { input ->
                    FileOutputStream(part).use { out ->
                        input.copyTo(out, 64 * 1024)
                        out.flush()
                        out.fd.sync()
                    }
                }
            }
            part.renameTo(to)
        } catch (_: IOException) {
            false
        } finally {
            tmp?.delete()
        }
    }

    /**
     * An install from before the cut (2026-12-11) has its downloads under the
     * names Xray loads, and no original: each one becomes the original
     * ([place]: a link, so no copy and no moment without the loaded file), and
     * the loaded file is recorded as whole. Not a file recorded as a cut: that
     * is no original, and its original will be downloaded again ([plan]: missing).
     */
    internal fun adoptLegacy(dir: File) {
        val before = readState(dir)
        var state = before
        for (file in CUTTABLE) {
            val original = File(dir, originalName(file))
            val loaded = File(dir, file)
            if (nonEmpty(original) || !nonEmpty(loaded)) continue
            if (state.loaded[file]?.mode == Mode.CUT) continue
            if (place(dir, loaded, original))
                state = state.withLoaded(file, Loaded(Mode.FULL, idOf(original), emptySet(), emptySet()))
        }
        if (state != before) writeState(dir, state)
    }

    fun readState(dir: File): State {
        val f = File(dir, STATE_FILE)
        if (!f.isFile) return State()
        return try {
            State.fromJson(f.readText())
        } catch (_: IOException) {
            State()
        }
    }

    /** [state] into [dir], through a temporary file and a rename. False if it could not be written. */
    fun writeState(dir: File, state: State): Boolean {
        return try {
            if (!dir.isDirectory && !dir.mkdirs()) return false
            val tmp = File.createTempFile("$DIR-state-", ".part", dir)
            try {
                FileOutputStream(tmp).use { out ->
                    out.write(state.toJson().toByteArray(Charsets.UTF_8))
                    out.flush()
                    out.fd.sync()
                }
                tmp.renameTo(File(dir, STATE_FILE))
            } finally {
                tmp.delete()
            }
        } catch (_: IOException) {
            false
        }
    }
}
