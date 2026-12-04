/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.util

import java.net.SocketTimeoutException
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * A blocking call bounded as a whole, for [ApiClient]'s direct request.
 *
 * HttpURLConnection bounds each phase on its own (the connect per address, every
 * read) and the name lookup not at all, so its timeouts add up to no total: at
 * 5 s each, a dropped TLS reply held a refresh about 10 s before the DNS tunnel
 * was tried. Here the call runs on a thread of its own. Past the deadline the
 * caller gets a [SocketTimeoutException] at once (the kind that reads as a
 * timeout to the user, ConnectionImportErrors), [abandon] runs (the
 * connection's disconnect), and the thread is left to end by itself: a lookup
 * the system resolver holds cannot be interrupted.
 */
object CallDeadline {
    private val threads = Executors.newCachedThreadPool { r ->
        Thread(r, "ApiClient-direct").apply { isDaemon = true }
    }

    fun <T> within(timeoutMs: Long, abandon: () -> Unit, block: () -> T): T {
        val call = threads.submit(Callable(block))
        try {
            return call.get(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            call.cancel(true)
            runCatching(abandon)
            throw SocketTimeoutException("no answer within $timeoutMs ms")
        } catch (e: InterruptedException) {
            call.cancel(true)
            runCatching(abandon)
            throw e
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        }
    }
}
