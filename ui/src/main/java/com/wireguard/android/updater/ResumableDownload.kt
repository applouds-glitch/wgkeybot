/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.updater

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * One file over HTTPS, continued from where it broke off.
 *
 * Users reported broken update files on 2026-12-18. The release itself was fine;
 * what the old download did with a dropped connection was throw everything away
 * and wait for the user to start again from zero, while 3.4.0 had doubled the
 * APK to 34.7 MB.
 *
 * What has arrived stays in [partial], with a [meta] file beside it saying which
 * address, which version of the file (ETag) and what length it belongs to. Both
 * outlive the process, so "Retry" a day later continues as well. The rest is asked
 * for with If-Range: a server whose file has changed answers with the whole new
 * one instead of a tail that would be glued to the old beginning.
 */
internal class ResumableDownload(
    private val partial: File,
    private val maxBytes: Long,
    private val open: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection },
    private val pause: suspend (Long) -> Unit = { delay(it) },
    private val log: (String) -> Unit = {},
) {
    /** The address, or one it redirected to, is not plain HTTPS. */
    class InvalidUrlException : IOException("Invalid URL")
    class TooLargeException : IOException("File too large")

    /** The connection kept failing; what has arrived is kept for the next try. */
    class InterruptedDownloadException(cause: IOException) : IOException("Download interrupted", cause)

    /** The phone could not keep the file (no space left); the network is not to blame. */
    class StorageException(cause: IOException) : IOException(cause.message, cause)

    /** An answer that asking again will not change. */
    private class RefusedException(code: Int) : IOException("HTTP $code")

    private data class Meta(val url: String, val etag: String, val total: Long)

    private val meta = File(partial.path + ".meta")

    fun discard() {
        partial.delete()
        meta.delete()
    }

    /**
     * Fills [partial] with the whole of [url]. Gives up after [RETRY_DELAYS_MS]
     * has been used up without a single new byte: a connection that drops every
     * few megabytes still gets there, one that is gone does not spin forever.
     */
    suspend fun fetch(url: String, progress: suspend (bytes: Long, total: Long) -> Unit) {
        if (readMeta()?.url != url) discard()
        var failures = 0
        while (true) {
            val before = partial.length()
            try {
                attempt(url, progress)
                return
            } catch (e: IOException) {
                currentCoroutineContext().ensureActive()
                if (e is InvalidUrlException || e is TooLargeException ||
                    e is StorageException || e is RefusedException) throw e
                if (partial.length() > before) failures = 0
                if (failures == RETRY_DELAYS_MS.size) throw InterruptedDownloadException(e)
                // Only the class: the message of a failed lookup or connect names the host.
                log("download broke off at ${partial.length()} bytes (${e.javaClass.simpleName}), retry ${failures + 1}")
                pause(RETRY_DELAYS_MS[failures++])
            }
        }
    }

    private suspend fun attempt(initialUrl: String, progress: suspend (Long, Long) -> Unit) {
        val known = readMeta()
        var have = partial.length()
        if (known == null || have > known.total) {
            discard()
            have = 0
        } else if (have == known.total) return
        // Redirects are followed anew every time: GitHub's lead to a signed
        // address that expires within the hour.
        var url = URL(initialUrl)
        repeat(MAX_HOPS) {
            currentCoroutineContext().ensureActive()
            if (!UpdatePolicy.isSecureUrl(url.toString())) throw InvalidUrlException()
            val connection = open(url).apply {
                instanceFollowRedirects = false
                connectTimeout = 15_000
                readTimeout = 30_000
                setRequestProperty("Accept-Encoding", "identity")
                if (known != null && have > 0) {
                    setRequestProperty("Range", "bytes=$have-")
                    setRequestProperty("If-Range", known.etag)
                }
            }
            try {
                val code = connection.responseCode
                when {
                    code in REDIRECTS -> {
                        val location = connection.getHeaderField("Location") ?: throw RefusedException(code)
                        url = URL(url, location)
                        return@repeat
                    }
                    code == HttpURLConnection.HTTP_PARTIAL && known != null && have > 0 -> {
                        if (connection.getHeaderField("Content-Range") != "bytes $have-${known.total - 1}/${known.total}") {
                            discard()
                            throw IOException("Unexpected range")
                        }
                        log("resuming at $have of ${known.total} bytes")
                        receive(connection, have, known.total, progress)
                    }
                    code == HttpURLConnection.HTTP_OK -> {
                        discard()
                        val total = connection.getHeaderField("Content-Length")?.toLongOrNull() ?: -1L
                        if (total > maxBytes) throw TooLargeException()
                        // A weak ETag may not be used in a range request, and without
                        // a length there is no telling a whole file from a piece.
                        val etag = connection.getHeaderField("ETag")?.takeIf { it.startsWith("\"") }
                        if (etag != null && total > 0) meta.writeText("$initialUrl\n$etag\n$total")
                        receive(connection, 0, total, progress)
                    }
                    code == HTTP_RANGE_NOT_SATISFIABLE -> {
                        discard()
                        throw IOException("HTTP $code")
                    }
                    code == HttpURLConnection.HTTP_CLIENT_TIMEOUT || code == HTTP_TOO_MANY_REQUESTS || code >= 500 ->
                        throw IOException("HTTP $code")
                    else -> throw RefusedException(code)
                }
                return
            } finally {
                connection.disconnect()
            }
        }
        throw InvalidUrlException()
    }

    private suspend fun receive(
        connection: HttpURLConnection,
        from: Long,
        total: Long,
        progress: suspend (Long, Long) -> Unit,
    ) {
        var count = from
        progress(count, total)
        connection.inputStream.use { input ->
            FileOutputStream(partial, from > 0).use { output ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    currentCoroutineContext().ensureActive()
                    val read = input.read(buffer)
                    currentCoroutineContext().ensureActive()
                    if (read < 0) break
                    if (count + read > maxBytes) {
                        discard()
                        throw TooLargeException()
                    }
                    storing { output.write(buffer, 0, read) }
                    count += read
                    progress(count, total)
                }
                storing { output.fd.sync() }
            }
        }
        if (total >= 0 && count > total) {
            discard()
            throw IOException("Longer than announced")
        }
        if (count == 0L || (total >= 0 && count != total)) throw IOException("Incomplete")
    }

    private inline fun storing(write: () -> Unit) = try {
        write()
    } catch (e: IOException) {
        throw StorageException(e)
    }

    private fun readMeta(): Meta? {
        val lines = runCatching { meta.readLines() }.getOrNull()?.takeIf { it.size == 3 } ?: return null
        return Meta(lines[0], lines[1], lines[2].toLongOrNull()?.takeIf { it > 0 } ?: return null)
    }

    companion object {
        val RETRY_DELAYS_MS = listOf(1_000L, 2_000L, 4_000L, 8_000L, 15_000L)
        private const val MAX_HOPS = 6
        private const val HTTP_RANGE_NOT_SATISFIABLE = 416
        private const val HTTP_TOO_MANY_REQUESTS = 429
        private val REDIRECTS = listOf(301, 302, 303, 307, 308)
    }
}
