/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class XrayResultsTest {
    private val uuid = "3f2b8c1e-7a4d-4e2b-9c1f-0a1b2c3d4e5f"

    @Test
    fun `a prepared config`() {
        val p = XrayPrepared.parse(
            """{"error":"","count":3,"index":1,"remarks":["NL","DE XHTTP","FI"],"config":"{\"outbounds\":[]}"}"""
        )
        assertTrue(p.ok)
        assertEquals(3, p.count)
        assertEquals(1, p.index)
        assertEquals("DE XHTTP", p.remark)
        assertEquals("{\"outbounds\":[]}", p.config)
        // The config does not reach a log line through toString.
        assertFalse(p.toString(), p.toString().contains("outbounds"))
    }

    @Test
    fun `a native error`() {
        val p = XrayPrepared.parse("""{"error":"index 5 out of range (3 configs)","count":3,"index":5,"remarks":[],"config":""}""")
        assertFalse(p.ok)
        assertEquals("index 5 out of range (3 configs)", p.error)
        assertNull(p.remark)
        assertEquals("", p.config)
    }

    @Test
    fun `an error drops whatever config came with it`() {
        val p = XrayPrepared.parse("""{"error":"bad","config":"{\"id\":\"$uuid\"}"}""")
        assertFalse(p.ok)
        assertEquals("", p.config)
    }

    @Test
    fun `nothing, junk, or no config is an error`() {
        for (json in listOf(null, "", "  ", "not json", "[1,2]", """{"error":""}""", """{"error":"","config":""}""")) {
            val p = XrayPrepared.parse(json)
            assertFalse(json.toString(), p.ok)
            assertTrue(json.toString(), p.error.isNotEmpty())
            assertEquals("", p.config)
        }
    }

    @Test
    fun `a native error is redacted again`() {
        val p = XrayPrepared.parse("""{"error":"vless id $uuid rejected","config":""}""")
        assertEquals("vless id <uuid> rejected", p.error)
    }

    @Test
    fun status() {
        val s = XrayStatus.parse(
            """{"running":true,"since_ms":1765400000000,"up_bytes":1200,"down_bytes":34000,"last_error":"dial tcp: i/o timeout","version":"25.12.8"}"""
        )!!
        assertTrue(s.running)
        assertEquals(1765400000000L, s.sinceMs)
        assertEquals(1200L, s.upBytes)
        assertEquals(34000L, s.downBytes)
        assertEquals("dial tcp: i/o timeout", s.lastError)
        assertEquals("25.12.8", s.version)
        assertFalse(XrayStatus.parse("""{"running":false}""")!!.running)
        assertNull(XrayStatus.parse(null))
        assertNull(XrayStatus.parse("{"))
    }

    @Test
    fun `redaction takes out urls, ids and keys`() {
        assertEquals(
            "GET <url> failed: id <uuid>, pbk <key>",
            XrayRedact.redact(
                "GET https://panel.example/sub/abc?x=1 failed: id ${uuid.uppercase()}, pbk Z84J2IelR9ch3k8VtlVhhRhsuP3bmcCUxpQcvYv4z0c"
            ),
        )
        assertEquals("dial tcp 203.0.113.7:443: connection refused", XrayRedact.redact("dial tcp 203.0.113.7:443: connection refused"))
        val long = XrayRedact.redact("x ".repeat(400))
        assertTrue(long.length <= XrayRedact.MAX_LENGTH + 1)
        assertEquals("", XrayRedact.redact(""))
    }
}
