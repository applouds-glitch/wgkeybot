/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream

/**
 * A tiny protobuf encoder for geosite/geoip lists (geodat.proto), and the
 * files it makes cut and scanned. Made-up codes and domains only.
 */
object GeoProto {
    fun varint(v: Long): ByteArray {
        val out = ByteArrayOutputStream()
        var x = v
        while (true) {
            if (x and 0x7FL.inv() == 0L) {
                out.write(x.toInt())
                return out.toByteArray()
            }
            out.write(((x and 0x7F) or 0x80).toInt())
            x = x ushr 7
        }
    }

    fun field(num: Int, payload: ByteArray): ByteArray = varint((num.toLong() shl 3) or 2) + varint(payload.size.toLong()) + payload
    fun varintField(num: Int, v: Long): ByteArray = varint(num.toLong() shl 3) + varint(v)
    fun str(num: Int, s: String) = field(num, s.toByteArray())

    /** Domain { type = 1; value = 2; attribute = 3 { key = 1 } }. */
    fun domain(type: Int, value: String, vararg attrs: String): ByteArray =
        varintField(1, type.toLong()) + str(2, value) + attrs.fold(ByteArray(0)) { a, k -> a + field(3, str(1, k)) }

    /** GeoSite { code = 1; domain = 2 }. */
    fun site(code: String, vararg domains: ByteArray): ByteArray =
        str(1, code) + domains.fold(ByteArray(0)) { a, d -> a + field(2, d) }

    /** GeoIP { code = 1; cidr = 2 { ip = 1; prefix = 2 } }. */
    fun ip(code: String, vararg cidrs: Pair<ByteArray, Int>): ByteArray =
        str(1, code) + cidrs.fold(ByteArray(0)) { a, (ip, p) -> a + field(2, field(1, ip) + varintField(2, p.toLong())) }

    /** A list: each entry as top-level field 1. */
    fun list(vararg entries: ByteArray): ByteArray = entries.fold(ByteArray(0)) { a, e -> a + field(1, e) }
}

class GeoDatTest {
    private val ru = GeoProto.site("CATEGORY-RU", GeoProto.domain(2, "ru"), GeoProto.domain(3, "gosuslugi.example"))
    private val google = GeoProto.site("GOOGLE", GeoProto.domain(2, "google.example", "cn"), GeoProto.domain(2, "gstatic.example"))
    private val ads = GeoProto.site("CATEGORY-ADS-ALL", GeoProto.domain(3, "ads.example"))
    private val file = GeoProto.list(ru, google, ads)

    private fun cut(bytes: ByteArray, wanted: Set<String>, input: InputStream = ByteArrayInputStream(bytes)): Pair<GeoDat.Outcome, ByteArray> {
        val out = ByteArrayOutputStream()
        return GeoDat.cut(input, bytes.size.toLong(), wanted, out) to out.toByteArray()
    }

    @Test
    fun `wanted entries are copied byte for byte, the rest is gone`() {
        val (o, bytes) = cut(file, setOf("GOOGLE", "CATEGORY-RU"))
        assertEquals(GeoDat.Outcome.Ok(setOf("CATEGORY-RU", "GOOGLE"), 3, bytes.size.toLong()), o)
        // File order, each entry with its own header: the attributes (google@cn) stay.
        assertArrayEquals(GeoProto.list(ru, google), bytes)
    }

    @Test
    fun `missing codes are simply not found`() {
        val (o, bytes) = cut(file, setOf("CATEGORY-GOV-RU", "ADS"))
        assertEquals(GeoDat.Outcome.Ok(emptySet(), 3, 0), o)
        assertEquals(0, bytes.size)
        // Scan without writing: the same answer.
        assertEquals(
            GeoDat.Outcome.Ok(setOf("CATEGORY-ADS-ALL"), 3, 0),
            GeoDat.scan(ByteArrayInputStream(file), file.size.toLong(), setOf("CATEGORY-ADS-ALL", "NOPE")),
        )
    }

    @Test
    fun `codes match as Xray matches them - byte for byte, the rule upper-cased by the caller`() {
        val lower = GeoProto.list(GeoProto.site("private", GeoProto.domain(2, "lan")))
        // Xray looks up "PRIVATE" (ToUpper of geosite:private): a lower-case entry is not found there.
        assertEquals(GeoDat.Outcome.Ok(emptySet(), 1, 0), GeoDat.scan(ByteArrayInputStream(lower), lower.size.toLong(), setOf("PRIVATE")))
        assertEquals(setOf("private"), (GeoDat.scan(ByteArrayInputStream(lower), lower.size.toLong(), setOf("private")) as GeoDat.Outcome.Ok).found)
    }

    @Test
    fun `only the first entry of a code is kept, as Xray reads only that one`() {
        val second = GeoProto.site("GOOGLE", GeoProto.domain(2, "other.example"))
        val dup = GeoProto.list(google, second)
        val (_, bytes) = cut(dup, setOf("GOOGLE"))
        assertArrayEquals(GeoProto.list(google), bytes)
    }

    @Test
    fun `an entry whose code Xray cannot find does not count`() {
        // The code not the entry's first field.
        val late = GeoProto.list(GeoProto.field(2, GeoProto.domain(2, "x.example")) + GeoProto.str(1, "LATE"))
        assertEquals(emptySet<String>(), (GeoDat.scan(ByteArrayInputStream(late), late.size.toLong(), setOf("LATE")) as GeoDat.Outcome.Ok).found)
        // A code of 128 bytes: two bytes of length, which Xray's seek never matches.
        val long = "A".repeat(128)
        val l = GeoProto.list(GeoProto.site(long))
        assertEquals(emptySet<String>(), (GeoDat.scan(ByteArrayInputStream(l), l.size.toLong(), setOf(long)) as GeoDat.Outcome.Ok).found)
        val max = "B".repeat(127)
        val m = GeoProto.list(GeoProto.site(max, GeoProto.domain(2, "b.example")))
        assertEquals(setOf(max), (GeoDat.scan(ByteArrayInputStream(m), m.size.toLong(), setOf(max)) as GeoDat.Outcome.Ok).found)
    }

    @Test
    fun `geoip lists cut the same way`() {
        val ruIp = GeoProto.ip("RU", byteArrayOf(5, 0, 0, 0) to 8, byteArrayOf(77, 88, 0, 0) to 16)
        val priv = GeoProto.ip("PRIVATE", byteArrayOf(10, 0, 0, 0) to 8)
        val v6 = GeoProto.ip("CN", ByteArray(16) { 0x20 } to 32)
        val f = GeoProto.list(ruIp, priv, v6)
        val (o, bytes) = cut(f, setOf("PRIVATE", "CN"))
        assertEquals(setOf("PRIVATE", "CN"), (o as GeoDat.Outcome.Ok).found)
        assertArrayEquals(GeoProto.list(priv, v6), bytes)
    }

    @Test
    fun `an entry larger than the buffer streams through intact`() {
        val big = GeoProto.site("BIG", *Array(20_000) { GeoProto.domain(2, "d$it.example") })
        assertTrue(big.size > 200_000)
        val f = GeoProto.list(ru, big, ads)
        // A stream that hands out a few bytes at a time, as a slow disk might.
        val trickle = object : InputStream() {
            val inner = ByteArrayInputStream(f)
            override fun read() = inner.read()
            override fun read(b: ByteArray, off: Int, len: Int) = inner.read(b, off, minOf(len, 7))
        }
        val (o, bytes) = cut(f, setOf("BIG", "CATEGORY-ADS-ALL"), trickle)
        assertEquals(setOf("BIG", "CATEGORY-ADS-ALL"), (o as GeoDat.Outcome.Ok).found)
        assertArrayEquals(GeoProto.list(big, ads), bytes)
    }

    @Test
    fun `broken input fails safe, never throws`() {
        val failures = mapOf(
            "truncated inside an entry" to file.copyOf(file.size - 3),
            "truncated inside the code" to file.copyOf(6),
            "a length past the end" to GeoProto.varint(0x0A) + GeoProto.varint(1_000_000) + byteArrayOf(0x0A, 0x01, 'A'.code.toByte()),
            "a varint past 64 bits" to byteArrayOf(0x0A) + ByteArray(10) { 0xFF.toByte() } + byteArrayOf(0x01),
            "a varint top-level field" to GeoProto.varintField(1, 5) + GeoProto.field(1, ru),
            "a fixed64 top-level field" to byteArrayOf(0x09) + ByteArray(8) + GeoProto.field(1, ru),
            "a group" to byteArrayOf(0x0B, 0x0C),
            "field number zero" to byteArrayOf(0x02, 0x01, 0x00),
            "a two-byte tag" to GeoProto.field(16, byteArrayOf(1)) + GeoProto.field(1, ru),
            "an empty entry" to GeoProto.list(ru) + byteArrayOf(0x0A, 0x00),
            "an HTML page" to "<html>blocked</html>".toByteArray(),
        )
        for ((what, bytes) in failures) {
            val out = ByteArrayOutputStream()
            val o = GeoDat.cut(ByteArrayInputStream(bytes), bytes.size.toLong(), setOf("CATEGORY-RU", "A"), out)
            assertTrue("$what: $o", o is GeoDat.Outcome.Failed)
        }
        // An I/O error midway.
        val failing = object : InputStream() {
            var n = 0
            override fun read(): Int = if (n++ < 10) file[n - 1].toInt() and 0xFF else throw IOException("disk")
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (n >= 10) throw IOException("disk")
                b[off] = file[n++]
                return 1
            }
        }
        val o = GeoDat.cut(failing, file.size.toLong(), setOf("GOOGLE"), ByteArrayOutputStream())
        assertTrue(o.toString(), o is GeoDat.Outcome.Failed && o.detail.startsWith("IOException"))
    }

    @Test
    fun `an empty file and other top-level fields`() {
        assertEquals(GeoDat.Outcome.Ok(emptySet(), 0, 0), GeoDat.scan(ByteArrayInputStream(ByteArray(0)), 0, setOf("RU")))
        // A length-delimited field other than 1 is stepped over (Xray's seek does too) and not copied.
        val other = GeoProto.field(2, byteArrayOf(1, 2, 3)) + GeoProto.field(1, ads)
        val (o, bytes) = cut(other, setOf("CATEGORY-ADS-ALL"))
        assertEquals(GeoDat.Outcome.Ok(setOf("CATEGORY-ADS-ALL"), 1, bytes.size.toLong()), o)
        assertArrayEquals(GeoProto.list(ads), bytes)
    }
}
