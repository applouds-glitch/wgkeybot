/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/**
 * Xray's geo files read and cut without a protobuf library: which codes a
 * `geoip.dat` / `geosite.dat` holds, and a copy with only some of them
 * (Happ's `UseChunkFiles`, see [XrayGeoFiles]).
 *
 * The format (Xray-core common/geodata/geodat.proto, checked against the
 * module the app links, 2026-12-11): `GeoSiteList { repeated GeoSite entry = 1; }`,
 * `GeoSite { string code = 1; repeated Domain domain = 2; }`, and the same
 * shape for `GeoIPList`/`GeoIP` (`repeated CIDR cidr = 2; bool reverse_match = 3`).
 * Only the top level and each entry's code are read; a kept entry is copied
 * byte for byte, so Xray decodes exactly what it would have found in the full
 * file — domains, attributes (`geosite:google@cn` is filtered by Xray after it
 * loads the GOOGLE entry, so the whole entry is kept) and all.
 *
 * Codes are matched the way Xray's loader matches them (geodat_loader.go
 * `seek`): the rule's code upper-cased (rule_parser.go) against the entry's
 * code bytes as they are, which must be the entry's first field with a
 * one-byte length. An entry Xray could not find (code elsewhere, 128 bytes or
 * longer, another case) does not count as present. Xray stops at the first
 * entry of a code, so only that one is kept.
 *
 * Streaming: memory is one 64 KiB buffer and the codes, whatever the size of
 * an entry. Never throws for the file's content: a varint past 64 bits, a
 * length past the end, a wire type Xray's own reader cannot step over, or an
 * I/O error is a [Outcome.Failed], and the caller keeps the full file.
 */
object GeoDat {
    /** The longest code Xray's `seek` can match: its length must fit one byte of varint. */
    const val MAX_CODE_BYTES = 127

    /** No entry is larger than the download cap ([XrayGeoFiles.MAX_BYTES]). */
    const val MAX_ENTRY_BYTES = XrayGeoFiles.MAX_BYTES

    /** What a pass over a file came to. */
    sealed class Outcome {
        /** [found]: the wanted codes the file has; [entries] read, [written] bytes copied out. */
        data class Ok(val found: Set<String>, val entries: Int, val written: Long) : Outcome()

        /** [detail] names the problem and its offset, never file content. */
        data class Failed(val detail: String) : Outcome()
    }

    private class Malformed(message: String) : Exception(message)

    /**
     * Reads [input] ([size] bytes, the file's length) and, when [out] is
     * given, writes the entries whose code is in [wanted] to it, in file order,
     * each byte-identical to the original (field header included). The output
     * is a valid list of the same type; with nothing wanted found it is empty.
     */
    fun cut(input: InputStream, size: Long, wanted: Set<String>, out: OutputStream?): Outcome {
        val r = Reader(input)
        val found = linkedSetOf<String>()
        var entries = 0
        var written = 0L
        val header = ByteArrayOutputStream(16)
        val prefix = ByteArrayOutputStream(2 + MAX_CODE_BYTES)
        return try {
            while (!r.atEnd()) {
                val at = r.offset
                header.reset()
                val tag = r.varint(header)
                // Xray reads the tag as one byte and every field as length-delimited
                // (seek); anything else would derail it, so the file is not one to cut.
                if (header.size() != 1 || (tag and 7L) != 2L || (tag ushr 3) == 0L)
                    throw Malformed("a top-level field Xray cannot step over at $at")
                val len = r.varint(header)
                if (len < 0 || len > size - r.offset) throw Malformed("an entry at $at runs past the end")
                // Xray's seek refuses a zero length ("invalid body length") on its way past.
                if (len == 0L) throw Malformed("an empty field at $at")
                if (len > MAX_ENTRY_BYTES) throw Malformed("an entry at $at is larger than the cap")
                if (tag ushr 3 != 1L) {
                    r.copy(len, null)
                    continue
                }
                entries++
                prefix.reset()
                var used = 0L
                var code: String? = null
                if (len >= 2) {
                    val b0 = r.byte()
                    prefix.write(b0)
                    used++
                    if (b0 == 0x0A) {
                        val codeLen = r.byte()
                        prefix.write(codeLen)
                        used++
                        if (codeLen <= MAX_CODE_BYTES && codeLen <= len - used) {
                            val bytes = ByteArray(codeLen)
                            r.readFully(bytes)
                            prefix.write(bytes)
                            used += codeLen
                            code = String(bytes, Charsets.UTF_8)
                        }
                    }
                }
                if (code != null && code in wanted && code !in found) {
                    found.add(code)
                    if (out != null) {
                        header.writeTo(out)
                        prefix.writeTo(out)
                        r.copy(len - used, out)
                        written += header.size() + len
                    } else {
                        r.copy(len - used, null)
                    }
                } else {
                    r.copy(len - used, null)
                }
            }
            Outcome.Ok(found, entries, written)
        } catch (e: Malformed) {
            Outcome.Failed(e.message ?: "malformed")
        } catch (e: IOException) {
            Outcome.Failed("${e.javaClass.simpleName} at ${r.offset}")
        }
    }

    /** [cut] without writing: which of [wanted] the file has. */
    fun scan(input: InputStream, size: Long, wanted: Set<String>): Outcome = cut(input, size, wanted, null)

    /** A buffered reader that counts what it consumed; past the end it throws [Malformed]. */
    private class Reader(private val input: InputStream) {
        private val buf = ByteArray(64 * 1024)
        private var pos = 0
        private var lim = 0
        var offset = 0L
            private set

        private fun fill(): Boolean {
            if (pos < lim) return true
            var n: Int
            do {
                n = input.read(buf, 0, buf.size)
            } while (n == 0)
            if (n < 0) return false
            pos = 0
            lim = n
            return true
        }

        fun atEnd(): Boolean = !fill()

        fun byte(): Int {
            if (!fill()) throw Malformed("the file ends inside an entry at $offset")
            offset++
            return buf[pos++].toInt() and 0xFF
        }

        /** A base-128 varint, at most 10 bytes and 64 bits; its bytes also go to [raw]. */
        fun varint(raw: ByteArrayOutputStream): Long {
            var x = 0L
            for (i in 0 until 10) {
                val b = byte()
                raw.write(b)
                if (i == 9 && b > 1) break
                x = x or ((b and 0x7F).toLong() shl (7 * i))
                if (b and 0x80 == 0) return x
            }
            throw Malformed("a varint overflows at $offset")
        }

        fun readFully(dst: ByteArray) {
            var off = 0
            while (off < dst.size) {
                if (!fill()) throw Malformed("the file ends inside an entry at $offset")
                val k = minOf(dst.size - off, lim - pos)
                System.arraycopy(buf, pos, dst, off, k)
                pos += k
                off += k
                offset += k
            }
        }

        /** The next [n] bytes to [out], or past them when [out] is null. */
        fun copy(n: Long, out: OutputStream?) {
            var left = n
            while (left > 0) {
                if (!fill()) throw Malformed("the file ends inside an entry at $offset")
                val k = minOf(left, (lim - pos).toLong()).toInt()
                out?.write(buf, pos, k)
                pos += k
                offset += k
                left -= k
            }
        }
    }
}
