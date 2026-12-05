package com.wireguard.android.util

import com.wireguard.android.util.ApiRoute.Override
import com.wireguard.android.util.ApiRoute.Way
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.ConnectException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException

class ApiRouteTest {
    @Test
    fun `the API's address, then the mirror, then the DNS tunnel`() {
        assertEquals(listOf(Way.PRIMARY, Way.MIRROR, Way.DNS_TUNNEL), ApiRoute.ways(false, null, false))
        // With our tunnel up the DNS tunnel is still listed: ApiClient asks
        // again before it and skips it then.
        assertEquals(listOf(Way.PRIMARY, Way.MIRROR, Way.DNS_TUNNEL), ApiRoute.ways(false, null, true))
    }

    @Test
    fun `a marked API address puts the mirror first`() {
        assertEquals(listOf(Way.MIRROR, Way.PRIMARY, Way.DNS_TUNNEL), ApiRoute.ways(true, null, false))
        assertEquals(listOf(Way.MIRROR, Way.PRIMARY, Way.DNS_TUNNEL), ApiRoute.ways(true, null, true))
    }

    @Test
    fun `debug overrides take direct ways out`() {
        assertEquals(listOf(Way.MIRROR, Way.DNS_TUNNEL), ApiRoute.ways(false, Override.MIRROR, false))
        assertEquals(listOf(Way.MIRROR, Way.DNS_TUNNEL), ApiRoute.ways(true, Override.MIRROR, true))
        assertEquals(listOf(Way.DNS_TUNNEL), ApiRoute.ways(false, Override.DNSTUN, false))
        // Not with our tunnel up: the DNS tunnel is never asked then, and the
        // request would have no way at all.
        assertEquals(listOf(Way.PRIMARY, Way.MIRROR, Way.DNS_TUNNEL), ApiRoute.ways(false, Override.DNSTUN, true))
    }

    // The real mirror is masked in the native library: the tests use a stand-in.
    private val mirror = "mirror.example"

    @Test
    fun `the DNS tunnel asks the API's own address`() {
        assertEquals("https://key.shadowgate.online/api/v1/config", ApiRoute.url(Way.PRIMARY, "/api/v1/config", mirror))
        assertEquals("https://mirror.example/api/v1/config", ApiRoute.url(Way.MIRROR, "/api/v1/config", mirror))
        assertEquals("https://key.shadowgate.online/api/v1/config", ApiRoute.url(Way.DNS_TUNNEL, "/api/v1/config", null))
    }

    @Test
    fun `without a mirror its way drops out`() {
        assertEquals(listOf(Way.PRIMARY, Way.DNS_TUNNEL), ApiRoute.ways(true, null, false, hasMirror = false))
        assertEquals(listOf(Way.DNS_TUNNEL), ApiRoute.ways(false, Override.MIRROR, false, hasMirror = false))
    }

    @Test
    fun `the mirror's host never reaches a message`() {
        assertEquals(
            "Unable to resolve host \"<mirror>\": No address associated with hostname",
            ApiRoute.redactedHost("Unable to resolve host \"Mirror.Example\": No address associated with hostname", mirror),
        )
        assertNull(ApiRoute.redactedHost(null, mirror))
        for ((e, kind) in listOf(
            UnknownHostException("Unable to resolve host \"mirror.example\"") to UnknownHostException::class.java,
            SocketTimeoutException("failed to connect to mirror.example/192.0.2.1 (port 443) after 3000ms") to SocketTimeoutException::class.java,
            ConnectException("failed to connect to mirror.example") to ConnectException::class.java,
            SSLHandshakeException("Hostname mirror.example not verified") to SSLException::class.java,
            SocketException("Connection reset by mirror.example") to IOException::class.java,
        )) {
            val clean = ApiClient.withoutHost(e, mirror)
            assertTrue(e.javaClass.simpleName, kind.isInstance(clean))
            assertFalse(clean.message, clean.message!!.contains(mirror, ignoreCase = true))
            assertTrue(clean.message, clean.message!!.contains(ApiRoute.MIRROR_STAND_IN))
        }
    }

    @Test
    fun `a mark puts the mirror first for a day`() {
        val now = 1_765_000_000_000L
        assertFalse(ApiRoute.mirrorFirst(null, now))
        assertTrue(ApiRoute.mirrorFirst(now, now))
        assertTrue(ApiRoute.mirrorFirst(now - ApiRoute.MIRROR_FIRST_MS + 1, now))
        assertFalse(ApiRoute.mirrorFirst(now - ApiRoute.MIRROR_FIRST_MS, now))
        // The clock moved back past the mark.
        assertFalse(ApiRoute.mirrorFirst(now + 60_000, now))
        assertFalse(ApiRoute.mirrorFirst(0, now))
    }

    // The file is native's too (api_route.go): the same keys both ways.
    @Test
    fun `the mark round-trips and reads native's file`() {
        assertEquals(1_765_000_000_123L, ApiRoute.parseMark(ApiRoute.markJson(1_765_000_000_123L)))
        assertEquals(1_765_000_000_123L, ApiRoute.parseMark("""{"v":1,"primary_failed_ms":1765000000123}"""))
        for (bad in listOf(null, "", "not json", """{"v":2,"primary_failed_ms":1}""", """{"v":1}""", """{"v":1,"primary_failed_ms":-5}""")) {
            assertNull(bad.toString(), ApiRoute.parseMark(bad))
        }
    }

    @Test
    fun `api= in ab_txt`() {
        assertEquals(Override.DNSTUN, ApiRoute.override(listOf("streams=10", " api = dnstun ")))
        assertEquals(Override.MIRROR, ApiRoute.override(listOf("api=mirror")))
        assertNull(ApiRoute.override(listOf("api=direct", "dnstun", "x=api=dnstun", "mirror")))
        assertNull(ApiRoute.override(emptyList()))
    }
}
