package com.wireguard.android.updater

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketException
import java.net.URL

class ResumableDownloadTest {
    @get:Rule val folder = TemporaryFolder()

    private val content = ByteArray(300_000) { (it * 31 % 251).toByte() }
    private val address = "https://example.com/app.apk"
    private val requests = mutableListOf<Connection>()
    private val pauses = mutableListOf<Long>()
    private val partial by lazy { folder.root.resolve("update.part") }

    /** Breaks off after [cut] bytes of [body], as a dropped connection does. */
    private class Reply(val code: Int, val headers: Map<String, String> = emptyMap(),
        val body: ByteArray = ByteArray(0), val cut: Int? = null)

    private class Connection(url: URL, val reply: Reply) : HttpURLConnection(url) {
        val asked = mutableMapOf<String, String>()
        override fun setRequestProperty(key: String, value: String) { asked[key] = value }
        override fun connect() = Unit
        override fun disconnect() = Unit
        override fun usingProxy() = false
        override fun getResponseCode() = reply.code
        override fun getHeaderField(name: String): String? = reply.headers[name]
        override fun getInputStream(): InputStream = object : InputStream() {
            var at = 0
            override fun read() = throw UnsupportedOperationException()
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (at == reply.cut) throw SocketException("reset")
                val n = minOf(len, (reply.cut ?: reply.body.size) - at)
                if (n == 0) return -1
                reply.body.copyInto(b, off, at, at + n)
                at += n
                return n
            }
        }
    }

    private fun whole(cut: Int? = null, etag: String? = "\"one\"", body: ByteArray = content) = Reply(200,
        listOfNotNull("Content-Length" to "${body.size}", etag?.let { "ETag" to it }).toMap(), body, cut)

    private fun rest(from: Int, cut: Int? = null) = Reply(206,
        mapOf("Content-Range" to "bytes $from-${content.size - 1}/${content.size}"),
        content.copyOfRange(from, content.size), cut)

    private fun fetch(vararg replies: Reply, url: String = address, max: Long = 1_000_000) {
        val queue = ArrayDeque(replies.toList())
        val download = ResumableDownload(partial, max,
            open = { Connection(it, queue.removeFirst()).also(requests::add) }, pause = { pauses += it })
        runBlocking { download.fetch(url) { _, _ -> } }
        assertTrue("replies left", queue.isEmpty())
    }

    @Test fun continuesFromWhereTheConnectionBroke() {
        fetch(whole(cut = 100_000), rest(100_000, cut = 50_000), rest(150_000))
        assertArrayEquals(content, partial.readBytes())
        assertEquals(listOf(null, "bytes=100000-", "bytes=150000-"), requests.map { it.asked["Range"] })
        assertEquals("\"one\"", requests[1].asked["If-Range"])
        // Progress in between: the second break starts the delays over.
        assertEquals(listOf(1_000L, 1_000L), pauses)
    }

    @Test fun aSilentlyShortBodyIsContinuedToo() {
        fetch(Reply(200, whole().headers, content.copyOf(70_000)), rest(70_000))
        assertArrayEquals(content, partial.readBytes())
    }

    @Test fun givesUpWithoutProgressAndALaterFetchContinues() {
        val dead = Array(ResumableDownload.RETRY_DELAYS_MS.size) { rest(100_000, cut = 0) }
        assertThrows(ResumableDownload.InterruptedDownloadException::class.java) {
            fetch(whole(cut = 100_000), *dead, rest(100_000, cut = 0))
        }
        assertEquals(100_000L, partial.length())
        fetch(rest(100_000))
        assertArrayEquals(content, partial.readBytes())
    }

    @Test fun aChangedFileStartsOver() {
        val newer = ByteArray(200_000) { 7 }
        fetch(whole(cut = 100_000), whole(etag = "\"two\"", body = newer))
        assertArrayEquals(newer, partial.readBytes())
    }

    @Test fun anotherAddressStartsOver() {
        assertThrows(IOException::class.java) { fetch(whole(cut = 100_000), Reply(404)) }
        fetch(whole(), url = "https://example.com/newer.apk")
        assertNull(requests.last().asked["Range"])
        assertArrayEquals(content, partial.readBytes())
    }

    @Test fun withoutAStrongEtagStartsOver() {
        fetch(whole(cut = 100_000, etag = "W/\"one\""), whole(cut = 100_000, etag = null), whole())
        assertTrue(requests.all { it.asked["Range"] == null })
        assertArrayEquals(content, partial.readBytes())
    }

    @Test fun aRangeThatDoesNotFitIsNotGluedOn() {
        fetch(whole(cut = 100_000), rest(90_000), whole())
        assertArrayEquals(content, partial.readBytes())
    }

    @Test fun rangeNotSatisfiableStartsOver() {
        fetch(whole(cut = 100_000), Reply(416), whole())
        assertArrayEquals(content, partial.readBytes())
    }

    @Test fun aFinishedFileIsNotAskedForAgain() {
        fetch(whole())
        fetch()
        assertEquals(1, requests.size)
    }

    @Test fun redirectsAreFollowedAnewAndCarryTheRange() {
        val hop = Reply(302, mapOf("Location" to "https://cdn.example.com/signed"))
        fetch(hop, whole(cut = 100_000), hop, rest(100_000))
        assertEquals(listOf("example.com", "cdn.example.com", "example.com", "cdn.example.com"), requests.map { it.url.host })
        assertEquals("bytes=100000-", requests[3].asked["Range"])
    }

    @Test fun refusalsAreNotRetried() {
        assertThrows(IOException::class.java) { fetch(Reply(404)) }
        assertThrows(ResumableDownload.InvalidUrlException::class.java) {
            fetch(Reply(302, mapOf("Location" to "http://example.com/app.apk")))
        }
        assertThrows(ResumableDownload.TooLargeException::class.java) { fetch(whole(), max = 1_000) }
        assertEquals(3, requests.size)
        assertTrue(pauses.isEmpty())
        assertFalse(partial.exists())
    }

    @Test fun aBusyServerIsAskedAgain() {
        fetch(Reply(503), whole())
        assertEquals(listOf(1_000L), pauses)
    }
}
