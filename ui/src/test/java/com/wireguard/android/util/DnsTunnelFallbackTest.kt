package com.wireguard.android.util

import org.json.JSONException
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.ConnectException
import java.net.InetAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLHandshakeException

class DnsTunnelFallbackTest {
    @Test
    fun `a request that cannot reach the API is worth the tunnel`() {
        for (e in listOf(
            UnknownHostException("dns"),
            SocketTimeoutException("connect"),
            ConnectException("refused"),
            SSLHandshakeException("reset in TLS"),
            SocketException("Connection reset"),
            IOException("cut mid-body"),
        )) assertTrue(e.javaClass.simpleName, DnsTunnelFallback.worthTunnel(e, ourTunnelUp = false))
    }

    // With our WireGuard tunnel up the app's requests go through it: a refresh
    // that fails then never starts the DNS tunnel (2026-12-03).
    @Test
    fun `nothing is worth the tunnel while ours is up`() {
        for (e in listOf(
            UnknownHostException("key.shadowgate.online"),
            SocketTimeoutException("connect timed out"),
            SocketException("Connection reset"),
            IOException("cut mid-body"),
        )) assertFalse(e.javaClass.simpleName, DnsTunnelFallback.worthTunnel(e, ourTunnelUp = true))
    }

    @Test
    fun `an answer of the API itself is not`() {
        for (e in listOf(
            ApiClient.UnauthorizedException(),
            ApiClient.UpgradeRequiredException(null),
            ApiClient.HttpException(500),
            JSONException("not JSON"),
        )) assertFalse(e.javaClass.simpleName, DnsTunnelFallback.worthTunnel(e, ourTunnelUp = false))
    }

    @Test
    fun `the config names no server, so native takes the built-in one`() {
        val json = JSONObject(DnsTunnelFallback.configJson(listOf("192.0.2.53"), "/data/x/files/t.json", 45_000))
        for (k in listOf("domains", "key", "method")) assertFalse(k, json.has(k))
        assertEquals("192.0.2.53", json.getJSONArray("resolvers").getString(0))
        assertEquals("/data/x/files/t.json", json.getString("ticket_file"))
        assertEquals(45_000, json.getInt("timeout_ms"))
        // No transport: native races UDP and TCP.
        assertFalse(json.has("transport"))
        assertFalse(JSONObject(DnsTunnelFallback.configJson(emptyList(), null, 1)).has("ticket_file"))
    }

    @Test
    fun `link-local and scoped DNS servers are left out`() {
        val servers = listOf(
            InetAddress.getByName("172.20.10.1"),
            InetAddress.getByName("fe80::1"),
            InetAddress.getByName("2001:db8::53"),
            InetAddress.getByName("172.20.10.1"),
            InetAddress.getByName("0.0.0.0"),
        )
        assertEquals(listOf("172.20.10.1", "2001:db8:0:0:0:0:0:53"), DnsTunnelFallback.usableResolvers(servers))
    }

    @Test
    fun `parse reads an answer and a failure`() {
        val ok = DnsTunnelFallback.parse("""{"status":"ok","code":401,"body":"{}","transport":"tcp"}""")
        assertEquals(DnsTunnelFallback.Result.Ok(401, "{}", "tcp"), ok)

        val failed = DnsTunnelFallback.parse("""{"status":"error","reason":"no_session","message":"udp: deadline"}""")
        assertEquals(DnsTunnelFallback.Result.Failed("no_session", "udp: deadline"), failed)

        for (bad in listOf(null, "", "not json", """{"status":"ok"}""")) {
            assertTrue(bad.toString(), DnsTunnelFallback.parse(bad) is DnsTunnelFallback.Result.Failed)
        }
    }

    @Test
    fun `api=dnstun in ab_txt skips the direct request`() {
        assertTrue(DnsTunnelFallback.skipDirect(listOf("streams=10", " api = dnstun ")))
        assertFalse(DnsTunnelFallback.skipDirect(listOf("api=direct", "dnstun", "x=api=dnstun")))
        assertFalse(DnsTunnelFallback.skipDirect(emptyList()))
    }

    @Test
    fun `the tunnel's answer goes by the API's rules`() {
        assertEquals("v", ApiClient.interpret(ApiClient.Raw(200, """{"k":"v"}""")).getString("k"))
        assertThrows(ApiClient.UnauthorizedException::class.java) { ApiClient.interpret(ApiClient.Raw(401, "")) }
        val upgrade = assertThrows(ApiClient.UpgradeRequiredException::class.java) {
            ApiClient.interpret(ApiClient.Raw(426, """{"download_url":"https://example.org/a.apk"}"""))
        }
        assertEquals("https://example.org/a.apk", upgrade.downloadUrl)
        assertNull(assertThrows(ApiClient.UpgradeRequiredException::class.java) {
            ApiClient.interpret(ApiClient.Raw(426, "not json"))
        }.downloadUrl)
        assertEquals(404, assertThrows(ApiClient.HttpException::class.java) {
            ApiClient.interpret(ApiClient.Raw(404, """{"error":"token not found"}"""))
        }.statusCode)
        assertThrows(JSONException::class.java) { ApiClient.interpret(ApiClient.Raw(200, "<html>")) }
    }
}
