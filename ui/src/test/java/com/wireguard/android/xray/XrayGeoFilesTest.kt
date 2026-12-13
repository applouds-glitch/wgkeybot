/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.xray.XrayGeoFiles.Plan
import com.wireguard.android.xray.XrayGeoFiles.Reason
import com.wireguard.android.xray.XrayGeoFiles.Result
import com.wireguard.android.xray.XrayGeoFiles.Source
import com.wireguard.android.xray.XrayGeoFiles.State
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.nio.file.Files

class XrayGeoFilesTest {
    private val ipUrl = "https://cdn.panel.example/geo/geoip.dat"
    private val siteUrl = "https://cdn.panel.example/geo/geosite.dat"
    private val day = 24L * 60 * 60 * 1000
    private val now = 1_765_400_000_000L

    private val profile = HappRoutingProfile.fromJson(
        """
        {"Name": "Bypass RU", "Geoipurl": "$ipUrl", "Geositeurl": "$siteUrl", "LastUpdated": 200,
         "DirectSites": ["geosite:category-ru"], "DirectIp": ["geoip:private"]}
        """,
    )!!

    private lateinit var dir: File

    @Before
    fun setUp() {
        dir = Files.createTempDirectory("geo").toFile()
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun fresh(url: String, last: Long? = 200, at: Long = now - day) = Source(url, last, at)

    // ---- the policy ----

    @Test
    fun `the download policy`() {
        val both = setOf("geoip.dat", "geosite.dat")
        val upToDate = State(mapOf("geoip.dat" to fresh(ipUrl), "geosite.dat" to fresh(siteUrl)))
        fun plan(p: HappRoutingProfile = profile, state: State = upToDate, present: Set<String> = both, at: Long = now) =
            XrayGeoFiles.plan(p, state, present, at)

        // All there, same URL, same LastUpdated.
        assertEquals(mapOf("geosite.dat" to Plan.Keep, "geoip.dat" to Plan.Keep), plan())
        // Missing.
        assertEquals(Plan.Download(ipUrl, Reason.MISSING), plan(present = setOf("geosite.dat"))["geoip.dat"])
        // Missing with no URL: unavailable.
        val noUrl = profile.copy(geoipUrl = null)
        assertEquals(Plan.Unavailable, plan(p = noUrl, present = setOf("geosite.dat"))["geoip.dat"])
        // Present with no URL: kept.
        assertEquals(Plan.Keep, plan(p = noUrl)["geoip.dat"])
        // Another URL.
        val moved = profile.copy(geositeUrl = "https://cdn.panel.example/v2/geosite.dat")
        assertEquals(Plan.Download("https://cdn.panel.example/v2/geosite.dat", Reason.URL_CHANGED), plan(p = moved)["geosite.dat"])
        // On disk with no record of where from.
        assertEquals(Plan.Download(ipUrl, Reason.URL_CHANGED), plan(state = State(mapOf("geosite.dat" to fresh(siteUrl))))["geoip.dat"])
        // Newer LastUpdated, last download more than a week ago.
        val old = State(mapOf("geoip.dat" to fresh(ipUrl, at = now - 8 * day), "geosite.dat" to fresh(siteUrl, at = now - 8 * day)))
        val newer = profile.copy(lastUpdated = 300)
        assertEquals(Plan.Download(ipUrl, Reason.NEWER), plan(p = newer, state = old)["geoip.dat"])
        // Newer, but downloaded a day ago: Happ's once-a-week.
        assertEquals(Plan.Keep, plan(p = newer)["geoip.dat"])
        // Exactly a week: due.
        val week = State(mapOf("geoip.dat" to fresh(ipUrl, at = now - 7 * day)))
        assertEquals(Plan.Download(ipUrl, Reason.NEWER), plan(p = newer, state = week)["geoip.dat"])
        // A clock behind the last download: due.
        assertEquals(Plan.Download(ipUrl, Reason.NEWER), plan(p = newer, state = old, at = now - 30 * day)["geoip.dat"])
        // Older or equal LastUpdated, however long ago: kept.
        assertEquals(Plan.Keep, plan(p = profile.copy(lastUpdated = 100), state = old)["geoip.dat"])
        assertEquals(Plan.Keep, plan(state = old)["geoip.dat"])
        // The profile has none: kept.
        assertEquals(Plan.Keep, plan(p = profile.copy(lastUpdated = null), state = old)["geoip.dat"])
        // The file came with none, the profile has one: due ("or the old date is missing").
        val undated = State(mapOf("geoip.dat" to fresh(ipUrl, last = null, at = now - 8 * day)))
        assertEquals(Plan.Download(ipUrl, Reason.NEWER), plan(state = undated)["geoip.dat"])
        // Only the files the profile reads are planned; an ext: file cannot be downloaded.
        val onlyIp = profile.copy(directSites = emptyList())
        assertEquals(setOf("geoip.dat"), plan(p = onlyIp).keys)
        val ext = profile.copy(directSites = listOf("ext:extra.dat:tg"), directIp = emptyList())
        assertEquals(mapOf("extra.dat" to Plan.Unavailable), plan(p = ext))
        assertEquals(mapOf("extra.dat" to Plan.Keep), plan(p = ext, present = setOf("extra.dat")))
    }

    @Test
    fun `plans print no URL`() {
        assertFalse(Plan.Download(ipUrl, Reason.MISSING).toString().contains("panel.example"))
    }

    @Test
    fun `the state round-trips, and garbage is an empty state`() {
        val s = State(mapOf("geoip.dat" to fresh(ipUrl), "geosite.dat" to fresh(siteUrl, last = null)))
        assertEquals(s, State.fromJson(s.toJson()))
        for (bad in listOf(null, "", "{", "[]", """{"files": 3}""", """{"files": {"geoip.dat": {"url": ""}}}"""))
            assertEquals(bad, State(), State.fromJson(bad))
        assertTrue(XrayGeoFiles.writeState(dir, s))
        assertEquals(s, XrayGeoFiles.readState(dir))
        assertEquals(listOf(XrayGeoFiles.STATE_FILE), dir.list()!!.toList())
    }

    // ---- the download ----

    private val geoBytes = byteArrayOf(0x0A, 0x05, 0x0A, 0x02, 'r'.code.toByte(), 'u'.code.toByte(), 0x12) + ByteArray(1000) { it.toByte() }

    private class FakeConn(
        url: URL,
        private val code: Int = 200,
        private val body: ByteArray = ByteArray(0),
        private val length: Long = body.size.toLong(),
        private val finalUrl: URL = url,
        private val fail: IOException? = null,
        private val failMidway: Boolean = false,
    ) : HttpURLConnection(url) {
        override fun connect() {}
        override fun disconnect() {}
        override fun usingProxy() = false
        override fun getResponseCode(): Int {
            fail?.let { throw it }
            return code
        }
        override fun getContentLengthLong() = length
        override fun getURL(): URL = finalUrl
        override fun getInputStream(): InputStream {
            if (!failMidway) return ByteArrayInputStream(body)
            return object : InputStream() {
                var n = 0
                override fun read(): Int = if (n++ < 100) 0x0A else throw SocketTimeoutException("x")
            }
        }
    }

    /** An opener that answers with [conns] in turn and counts the calls. */
    private class Script(vararg conns: (URL) -> HttpURLConnection) : XrayGeoFiles.Opener {
        private val queue = conns.toMutableList()
        var calls = 0
        override fun open(url: URL): HttpURLConnection {
            calls++
            return queue.removeAt(0)(url)
        }
    }

    private val target get() = File(dir, XrayGeoFiles.GEOIP)

    private fun leftovers() = dir.list()!!.filter { it.endsWith(".part") }

    @Test
    fun `a good download lands under the final name`() {
        val s = Script({ FakeConn(it, body = geoBytes) })
        assertEquals(Result.Ok(geoBytes.size.toLong()), XrayGeoFiles.download(ipUrl, target, opener = s))
        assertArrayEquals(geoBytes, target.readBytes())
        assertEquals(1, s.calls)
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test
    fun `a dropped connection is tried once more`() {
        val s = Script({ FakeConn(it, fail = SocketTimeoutException("connect timed out to cdn.panel.example")) }, { FakeConn(it, body = geoBytes) })
        assertEquals(Result.Ok(geoBytes.size.toLong()), XrayGeoFiles.download(ipUrl, target, opener = s))
        assertEquals(2, s.calls)
    }

    @Test
    fun `two failures leave the old file and no partial one`() {
        target.writeBytes(byteArrayOf(0x0A, 1, 2))
        val s = Script({ FakeConn(it, body = geoBytes, failMidway = true) }, { FakeConn(it, fail = IOException("reset by cdn.panel.example")) })
        val r = XrayGeoFiles.download(ipUrl, target, opener = s)
        assertTrue(r is Result.Failed)
        assertEquals(2, s.calls)
        // Never the host, never the message.
        assertFalse(r.detail, r.detail.contains("panel.example"))
        assertArrayEquals(byteArrayOf(0x0A, 1, 2), target.readBytes())
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test
    fun `refusals that would repeat are not retried`() {
        val cases = listOf<Pair<(URL) -> HttpURLConnection, String>>(
            { u: URL -> FakeConn(u, code = 404) } to "HTTP 404",
            { u: URL -> FakeConn(u, body = geoBytes, length = XrayGeoFiles.MAX_BYTES + 1) } to "larger",
            { u: URL -> FakeConn(u, body = "<html>blocked</html>".toByteArray()) } to "not a geo file",
            { u: URL -> FakeConn(u, body = ByteArray(0)) } to "not a geo file",
            { u: URL -> FakeConn(u, body = geoBytes, finalUrl = URL("http://cdn.panel.example/geoip.dat")) } to "redirected",
        )
        for ((conn, expected) in cases) {
            val s = Script(conn, conn)
            val r = XrayGeoFiles.download(ipUrl, target, opener = s)
            assertTrue("$expected: $r", r is Result.Failed && r.detail.startsWith(expected))
            assertEquals(expected, 1, s.calls)
            assertFalse(expected, target.exists())
            assertEquals(expected, emptyList<String>(), leftovers())
        }
    }

    @Test
    fun `a 5xx is retried`() {
        val s = Script({ FakeConn(it, code = 503) }, { FakeConn(it, body = geoBytes) })
        assertTrue(XrayGeoFiles.download(ipUrl, target, opener = s) is Result.Ok)
        assertEquals(2, s.calls)
    }

    @Test
    fun `a body past the cap without a length is cut off`() {
        val s = Script({ FakeConn(it, body = geoBytes, length = -1) })
        val r = XrayGeoFiles.download(ipUrl, target, maxBytes = 100, opener = s)
        assertTrue(r.toString(), r is Result.Failed && r.detail.startsWith("larger"))
        assertFalse(target.exists())
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test
    fun `only https is fetched`() {
        val s = Script()
        val r = XrayGeoFiles.download("http://cdn.panel.example/geoip.dat", target, opener = s)
        assertTrue(r is Result.Failed)
        assertEquals(0, s.calls)
    }

    @Test
    fun `copyCapped counts, caps and keeps the deadline`() {
        val out = java.io.ByteArrayOutputStream()
        assertEquals(1007L, XrayGeoFiles.copyCapped(ByteArrayInputStream(geoBytes), out, 2000, System.nanoTime() + 1_000_000_000))
        assertArrayEquals(geoBytes, out.toByteArray())
        assertTrue(XrayGeoFiles.copyCapped(ByteArrayInputStream(geoBytes), java.io.ByteArrayOutputStream(), 10, System.nanoTime() + 1_000_000_000) < 0)
        assertTrue(XrayGeoFiles.copyCapped(ByteArrayInputStream(geoBytes), java.io.ByteArrayOutputStream(), 2000, System.nanoTime() - 1) < 0)
    }

    // ---- the files together ----

    @Test
    fun `sync downloads what is due and records where it came from`() {
        File(dir, "xray-123.part").writeText("left by a crash")
        val fetched = mutableListOf<String>()
        val first = XrayGeoFiles.sync(dir, profile, now) { url, file ->
            fetched += url
            if (url == ipUrl) {
                file.writeBytes(geoBytes)
                Result.Ok(geoBytes.size.toLong())
            } else {
                Result.Failed("SSLException after 20 ms")
            }
        }
        assertEquals(listOf(siteUrl, ipUrl), fetched)
        assertEquals(setOf("geoip.dat"), first.present)
        assertEquals(mapOf("geoip.dat" to Source(ipUrl, 200, now)), first.state.files)
        assertEquals(first.state, XrayGeoFiles.readState(dir))
        // Downloaded under the original's name; geoBytes is no list Xray could
        // step through (a zero tag after the first entry), so the file Xray
        // loads is the whole download, and its codes are unknown.
        assertArrayEquals(geoBytes, File(dir, "geoip.full.dat").readBytes())
        assertArrayEquals(geoBytes, File(dir, "geoip.dat").readBytes())
        assertEquals(XrayGeoFiles.Loaded(XrayGeoFiles.Mode.FULL, XrayGeoFiles.idOf(File(dir, "geoip.full.dat")), setOf("PRIVATE"), null),
            first.state.loaded["geoip.dat"])
        assertEquals(emptyList<String>(), leftovers())

        // The next sync asks only for the one that failed.
        fetched.clear()
        val second = XrayGeoFiles.sync(dir, profile, now + 1000) { url, file ->
            fetched += url
            file.writeBytes(geoBytes)
            Result.Ok(geoBytes.size.toLong())
        }
        assertEquals(listOf(siteUrl), fetched)
        assertEquals(setOf("geoip.dat", "geosite.dat"), second.present)
        assertEquals(Source(ipUrl, 200, now), second.state.files["geoip.dat"])

        // Nothing due: nothing fetched, the state untouched.
        val third = XrayGeoFiles.sync(dir, profile, now + 2000) { _, _ -> throw AssertionError("nothing is due") }
        assertTrue(third.results.isEmpty())
        assertEquals(second.state, third.state)
        assertEquals(emptyList<String>(), third.derived!!.notes)
    }

    // ---- the cut (UseChunkFiles) ----

    private val ru = GeoProto.site("CATEGORY-RU", GeoProto.domain(2, "ru"), GeoProto.domain(3, "gosuslugi.example"))
    private val google = GeoProto.site("GOOGLE", GeoProto.domain(2, "google.example", "cn"))
    private val ads = GeoProto.site("CATEGORY-ADS-ALL", GeoProto.domain(3, "ads.example"))
    private val sites = GeoProto.list(ru, google, ads)
    private val priv = GeoProto.ip("PRIVATE", byteArrayOf(10, 0, 0, 0) to 8)
    private val ruIp = GeoProto.ip("RU", byteArrayOf(5, 0, 0, 0) to 8)
    private val ips = GeoProto.list(ruIp, priv)

    private val originalLinker = XrayGeoFiles.linker

    @After
    fun restoreLinker() {
        XrayGeoFiles.linker = originalLinker
    }

    /** Real hard links, as Os.link makes them on the phone. */
    private fun useHardLinks() {
        XrayGeoFiles.linker = { from, to ->
            Files.createLink(to.toPath(), from.toPath())
            true
        }
    }

    private fun original(name: String) = File(dir, XrayGeoFiles.originalName(name))
    private fun loaded(name: String) = File(dir, name)

    private fun putOriginal(name: String, bytes: ByteArray, mtime: Long = now) {
        original(name).writeBytes(bytes)
        original(name).setLastModified(mtime)
    }

    @Test
    fun `the re-cut policy`() {
        val w = setOf("CATEGORY-RU", "GOOGLE")
        fun cut(wanted: Set<String> = w, original: String = "10:1", found: Set<String>? = w) = XrayGeoFiles.Loaded(XrayGeoFiles.Mode.CUT, original, wanted, found)
        fun full(wanted: Set<String> = w, original: String = "10:1", found: Set<String>? = w) = XrayGeoFiles.Loaded(XrayGeoFiles.Mode.FULL, original, wanted, found)
        fun work(r: XrayGeoFiles.Loaded?, present: Boolean = true, id: String = "10:1", chunk: Boolean = true, wanted: Set<String> = w) =
            XrayGeoFiles.work(r, present, id, chunk, wanted)
        val W = XrayGeoFiles.Work.entries.associateBy { it.name }

        // Cut asked.
        assertEquals(W["NONE"], work(cut()))
        assertEquals(W["CUT"], work(null))
        assertEquals(W["CUT"], work(cut(), present = false))
        assertEquals(W["CUT"], work(cut(), id = "11:2"))                       // a new download
        assertEquals(W["CUT"], work(cut(), wanted = setOf("GOOGLE")))         // fewer codes: exactly the wanted ones
        assertEquals(W["CUT"], work(cut(), wanted = w + "ADS"))               // more codes
        assertEquals(W["CUT"], work(full()))                                  // the full file was loaded
        // This original could not be read: loaded whole, not tried again until it changes.
        assertEquals(W["NONE"], work(full(found = null)))
        assertEquals(W["LINK"], work(full(found = null), present = false))
        assertEquals(W["CUT"], work(full(found = null), id = "11:2"))

        // Whole asked.
        assertEquals(W["NONE"], work(full(), chunk = false))
        assertEquals(W["NONE"], work(full(), chunk = false, wanted = setOf("GOOGLE")))          // codes known from more
        assertEquals(W["SCAN"], work(full(), chunk = false, wanted = w + "ADS"))
        assertEquals(W["LINK"], work(cut(), chunk = false))                                     // a cut knows its codes
        assertEquals(W["LINK_AND_SCAN"], work(cut(), chunk = false, wanted = w + "ADS"))
        assertEquals(W["LINK_AND_SCAN"], work(full(), chunk = false, id = "11:2"))
        assertEquals(W["LINK_AND_SCAN"], work(null, chunk = false))
        assertEquals(W["LINK"], work(full(), chunk = false, present = false))
        assertEquals(W["NONE"], work(full(found = null), chunk = false, wanted = w + "ADS"))
    }

    @Test
    fun `loaded records round-trip, and a broken one is dropped`() {
        val s = State(
            mapOf("geoip.dat" to fresh(ipUrl)),
            mapOf(
                "geosite.dat" to XrayGeoFiles.Loaded(XrayGeoFiles.Mode.CUT, "10:1", setOf("RU", "GOOGLE"), setOf("RU")),
                "geoip.dat" to XrayGeoFiles.Loaded(XrayGeoFiles.Mode.FULL, "20:2", setOf("PRIVATE"), null),
            ),
        )
        assertEquals(s, State.fromJson(s.toJson()))
        val broken = """{"files": {}, "loaded": {"geosite.dat": {"mode": "cut", "original": "1:1", "wanted": ["RU"]},
            "geoip.dat": {"mode": "sliced", "original": "1:1", "wanted": []}, "x.dat": {"mode": "full", "wanted": []}}}"""
        assertEquals(State(), State.fromJson(broken))
        // A state from before the cut reads as one with no records.
        assertEquals(State(mapOf("geoip.dat" to fresh(ipUrl))), State.fromJson("""{"files": {"geoip.dat": {"url": "$ipUrl", "last_updated": 200, "downloaded_at": ${now - day}}}}"""))
    }

    @Test
    fun `the cut holds exactly the wanted codes, and the missing ones are known`() {
        putOriginal("geosite.dat", sites)
        putOriginal("geoip.dat", ips)
        val wanted = mapOf("geosite.dat" to setOf("GOOGLE", "CATEGORY-RU", "CATEGORY-GOV-RU"), "geoip.dat" to setOf("PRIVATE"))
        val d = XrayGeoFiles.derive(dir, wanted, chunk = true)
        assertArrayEquals(GeoProto.list(ru, google), loaded("geosite.dat").readBytes())
        assertArrayEquals(GeoProto.list(priv), loaded("geoip.dat").readBytes())
        assertEquals(setOf("CATEGORY-GOV-RU"), d.codes["geosite.dat"]!!.missing)
        assertTrue(d.codes["geosite.dat"]!!.lacks("CATEGORY-GOV-RU"))
        assertFalse(d.codes["geosite.dat"]!!.lacks("GOOGLE"))
        assertFalse("never asked: not known to lack", d.codes["geosite.dat"]!!.lacks("OTHER"))
        assertEquals(setOf("PRIVATE"), d.codes["geoip.dat"]!!.found)
        // The originals are untouched, the state records the cut.
        assertArrayEquals(sites, original("geosite.dat").readBytes())
        assertEquals(XrayGeoFiles.Mode.CUT, XrayGeoFiles.readState(dir).loaded["geosite.dat"]!!.mode)
        assertEquals(emptyList<String>(), leftovers())

        // The same again: nothing to do, the same answer.
        val again = XrayGeoFiles.derive(dir, wanted, chunk = true)
        assertEquals(emptyList<String>(), again.notes)
        assertEquals(d.codes, again.codes)

        // Another set of codes: cut again.
        XrayGeoFiles.derive(dir, mapOf("geosite.dat" to setOf("CATEGORY-ADS-ALL")), chunk = true)
        assertArrayEquals(GeoProto.list(ads), loaded("geosite.dat").readBytes())

        // A new download (another file under the original's name): cut again from it.
        val newer = GeoProto.list(ads, GeoProto.site("CATEGORY-GOV-RU", GeoProto.domain(2, "gov.example")))
        putOriginal("geosite.dat", newer, mtime = now + 60_000)
        val n = XrayGeoFiles.derive(dir, wanted, chunk = true)
        assertArrayEquals(GeoProto.list(GeoProto.site("CATEGORY-GOV-RU", GeoProto.domain(2, "gov.example"))), loaded("geosite.dat").readBytes())
        assertEquals(setOf("GOOGLE", "CATEGORY-RU"), n.codes["geosite.dat"]!!.missing)
    }

    @Test
    fun `switching between the cut and the full file, with real hard links`() {
        useHardLinks()
        putOriginal("geosite.dat", sites)
        val wanted = mapOf("geosite.dat" to setOf("GOOGLE"))
        XrayGeoFiles.derive(dir, wanted, chunk = true)
        assertArrayEquals(GeoProto.list(google), loaded("geosite.dat").readBytes())

        // UseChunkFiles off: the full file, linked, no second copy; the codes known from the cut's record.
        val full = XrayGeoFiles.derive(dir, wanted, chunk = false)
        assertTrue(Files.isSameFile(loaded("geosite.dat").toPath(), original("geosite.dat").toPath()))
        assertEquals(setOf("GOOGLE"), full.codes["geosite.dat"]!!.found)
        assertEquals(1, full.notes.size)
        // A code the cut was not asked about: read from the full file.
        val more = XrayGeoFiles.derive(dir, mapOf("geosite.dat" to setOf("GOOGLE", "NOPE")), chunk = false)
        assertEquals(setOf("NOPE"), more.codes["geosite.dat"]!!.missing)
        assertTrue(Files.isSameFile(loaded("geosite.dat").toPath(), original("geosite.dat").toPath()))

        // And back: the cut goes in under a new name, the linked original is not written through.
        XrayGeoFiles.derive(dir, wanted, chunk = true)
        assertArrayEquals(GeoProto.list(google), loaded("geosite.dat").readBytes())
        assertArrayEquals(sites, original("geosite.dat").readBytes())
        assertFalse(Files.isSameFile(loaded("geosite.dat").toPath(), original("geosite.dat").toPath()))
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test
    fun `without links the full file is copied`() {
        // The JVM's Os.link is a stub: the fallback is what runs here.
        putOriginal("geosite.dat", sites)
        val d = XrayGeoFiles.derive(dir, mapOf("geosite.dat" to setOf("GOOGLE")), chunk = false)
        assertArrayEquals(sites, loaded("geosite.dat").readBytes())
        assertFalse(Files.isSameFile(loaded("geosite.dat").toPath(), original("geosite.dat").toPath()))
        assertEquals(setOf("GOOGLE"), d.codes["geosite.dat"]!!.found)
    }

    @Test
    fun `an original that is no geo list is loaded whole, its codes unknown, and not cut again`() {
        val broken = sites.copyOf(sites.size - 2)
        putOriginal("geosite.dat", broken)
        val d = XrayGeoFiles.derive(dir, mapOf("geosite.dat" to setOf("GOOGLE")), chunk = true)
        assertArrayEquals(broken, loaded("geosite.dat").readBytes())
        assertEquals(XrayGeoFiles.Codes(setOf("GOOGLE"), null), d.codes["geosite.dat"])
        assertFalse(d.codes["geosite.dat"]!!.lacks("GOOGLE"))
        assertTrue(d.notes.toString(), d.notes.any { it.startsWith("geosite.dat: not cut") })
        assertEquals(emptyList<String>(), XrayGeoFiles.derive(dir, mapOf("geosite.dat" to setOf("GOOGLE", "RU")), chunk = true).notes)
        // A good download replaces it: cut then.
        putOriginal("geosite.dat", sites, mtime = now + 60_000)
        XrayGeoFiles.derive(dir, mapOf("geosite.dat" to setOf("GOOGLE")), chunk = true)
        assertArrayEquals(GeoProto.list(google), loaded("geosite.dat").readBytes())
    }

    @Test
    fun `an install from before the cut keeps its files and gets an original`() {
        useHardLinks()
        // Full files under the loaded names, downloaded by the old code; no original, no record.
        loaded("geosite.dat").writeBytes(sites)
        loaded("geoip.dat").writeBytes(ips)
        XrayGeoFiles.writeState(dir, State(mapOf("geosite.dat" to fresh(siteUrl), "geoip.dat" to fresh(ipUrl))))
        // Present as before, by either name.
        assertEquals(setOf("geoip.dat", "geosite.dat"), XrayGeoFiles.present(dir, setOf("geoip.dat", "geosite.dat")))
        // The sync adopts them: no download, the cut made from the adopted original.
        val synced = XrayGeoFiles.sync(dir, profile, now) { _, _ -> throw AssertionError("nothing to download") }
        assertTrue(synced.results.isEmpty())
        assertArrayEquals(sites, original("geosite.dat").readBytes())
        assertArrayEquals(ips, original("geoip.dat").readBytes())
        assertArrayEquals(GeoProto.list(ru), loaded("geosite.dat").readBytes())
        assertArrayEquals(GeoProto.list(priv), loaded("geoip.dat").readBytes())
        assertEquals(mapOf("geosite.dat" to fresh(siteUrl), "geoip.dat" to fresh(ipUrl)), synced.state.files)
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test
    fun `a cut whose original is gone is read where it is, and the original fetched again`() {
        putOriginal("geosite.dat", sites)
        XrayGeoFiles.derive(dir, mapOf("geosite.dat" to setOf("CATEGORY-RU")), chunk = true)
        original("geosite.dat").delete()
        val d = XrayGeoFiles.derive(dir, mapOf("geosite.dat" to setOf("CATEGORY-RU", "GOOGLE")), chunk = true)
        assertEquals(setOf("GOOGLE"), d.codes["geosite.dat"]!!.missing)
        assertArrayEquals(GeoProto.list(ru), loaded("geosite.dat").readBytes())
        // Not taken for an original from before.
        assertFalse(original("geosite.dat").exists())
        val plans = XrayGeoFiles.plan(profile, XrayGeoFiles.readState(dir), XrayGeoFiles.presentOriginals(dir, profile.geoFiles()), now)
        assertEquals(Plan.Download(siteUrl, Reason.MISSING), plans["geosite.dat"])
    }

    @Test
    fun `an ext file is read in place, never cut`() {
        File(dir, "extra.dat").writeBytes(sites)
        val d = XrayGeoFiles.derive(dir, mapOf("extra.dat" to setOf("GOOGLE", "NOPE")), chunk = true)
        assertEquals(setOf("NOPE"), d.codes["extra.dat"]!!.missing)
        assertArrayEquals(sites, File(dir, "extra.dat").readBytes())
        assertFalse(File(dir, "extra.full.dat").exists())
    }

    @Test
    fun `a download goes to the original and the cut follows`() {
        val s = XrayGeoFiles.sync(dir, profile, now) { url, file ->
            assertTrue(file.name, file.name.endsWith(".full.dat"))
            file.writeBytes(if (url == siteUrl) sites else ips)
            Result.Ok(file.length())
        }
        assertEquals(setOf("geoip.dat", "geosite.dat"), s.present)
        assertArrayEquals(GeoProto.list(ru), loaded("geosite.dat").readBytes())
        assertArrayEquals(GeoProto.list(priv), loaded("geoip.dat").readBytes())
        // The profile without UseChunkFiles: the next sync loads the full files.
        XrayGeoFiles.sync(dir, profile.copy(useChunkFiles = false), now + 1000) { _, _ -> throw AssertionError("nothing is due") }
        assertArrayEquals(sites, loaded("geosite.dat").readBytes())
        assertArrayEquals(ips, loaded("geoip.dat").readBytes())
    }
}
