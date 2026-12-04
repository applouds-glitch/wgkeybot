package com.wireguard.android.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class CallDeadlineTest {
    @Test
    fun `an answer in time is the call's`() {
        var abandoned = false
        assertEquals("ok", CallDeadline.within(1_000, { abandoned = true }) { "ok" })
        assertFalse(abandoned)
    }

    // The call's own failure goes to the caller unchanged: its kind picks the
    // message the user sees and whether the DNS tunnel is worth it.
    @Test
    fun `the call's own failure comes through as it is`() {
        val reset = IOException("reset")
        val thrown = assertThrows(IOException::class.java) {
            CallDeadline.within<String>(1_000, {}) { throw reset }
        }
        assertSame(reset, thrown)
    }

    // A whitelist drops the SYN or the TLS reply, and the system resolver may
    // hold a lookup: past the deadline the caller moves on at once, as a
    // timeout, and the connection is dropped.
    @Test
    fun `a call that hangs past the deadline is a timeout and is abandoned`() {
        val abandoned = CountDownLatch(1)
        val release = CountDownLatch(1)
        val started = System.nanoTime()
        assertThrows(SocketTimeoutException::class.java) {
            CallDeadline.within(200, { abandoned.countDown() }) { release.await(); "late" }
        }
        val tookMs = (System.nanoTime() - started) / 1_000_000
        assertTrue("took $tookMs ms", tookMs in 200..1_000)
        assertTrue(abandoned.await(1, TimeUnit.SECONDS))
        release.countDown()
    }
}
