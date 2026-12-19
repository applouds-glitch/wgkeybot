/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import com.wireguard.android.util.NetworkCheck.Problem
import com.wireguard.android.util.NetworkCheck.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class NetworkCheckTest {
    /** Sat, 19 Dec 2026 12:12:45 GMT, the Date of the answer below. */
    private val stamp = 1_797_682_365_000L
    private val minute = 60_000L

    /** Google's answer as it came on 2026-12-19. */
    private val real = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n" +
        "Cross-Origin-Resource-Policy: cross-origin\r\nDate: Sat, 19 Dec 2026 12:12:45 GMT\r\n\r\n"

    private fun problem(
        response: String,
        isFinal: Boolean = false,
        signInPossible: Boolean = true,
        nowMs: Long = stamp,
    ): Problem? = (NetworkCheck.evaluate(response, isFinal, signInPossible, nowMs) as Verdict.Done).problem

    @Test
    fun `the real answer with the right clock is no problem`() {
        assertNull(problem(real))
        assertNull(problem(real, nowMs = stamp + 9 * minute))
        assertNull(problem(real, nowMs = stamp - 9 * minute))
    }

    @Test
    fun `a clock more than ten minutes off either way is a wrong date`() {
        assertEquals(Problem.WRONG_DATE, problem(real, nowMs = stamp + 11 * minute))
        assertEquals(Problem.WRONG_DATE, problem(real, nowMs = stamp - 11 * minute))
        // A TV box that starts in 1970, on a cellular network as well.
        assertEquals(Problem.WRONG_DATE, problem(real, signInPossible = false, nowMs = 0))
    }

    @Test
    fun `an answer from a cache is as old as its Age says`() {
        val cached = real.replace("\r\n\r\n", "\r\nAge: 3600\r\n\r\n")
        assertNull(problem(cached, nowMs = stamp + 60 * minute))
        assertEquals(Problem.WRONG_DATE, problem(cached, nowMs = stamp))
    }

    @Test
    fun `a redirect on Wi-Fi is a sign-in, on a cellular network nothing`() {
        val redirect = "HTTP/1.1 302 Found\r\nLocation: http://portal.example/login\r\n\r\n"
        assertEquals(Problem.SIGN_IN, problem(redirect))
        assertNull(problem(redirect, signInPossible = false))
        assertEquals(Problem.SIGN_IN, problem("HTTP/1.1 511 Network Authentication Required\r\n\r\n"))
    }

    @Test
    fun `the network's own page in place of the empty answer is a sign-in`() {
        val page = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>Accept the terms</html>"
        assertEquals(Problem.SIGN_IN, problem(page))
        assertNull(problem(page, signInPossible = false))
        // Its clock is not ours to judge by: no wrong date from a portal.
        assertEquals(Problem.SIGN_IN, problem(page, nowMs = 0))
    }

    @Test
    fun `an answer still arriving waits for the rest`() {
        assertEquals(Verdict.More, NetworkCheck.evaluate("HTTP/1.1 204 No Con", false, true, stamp))
        assertEquals(Verdict.More, NetworkCheck.evaluate("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false, true, stamp))
    }

    @Test
    fun `nothing to go on is no conclusion`() {
        assertNull(problem("", isFinal = true))
        assertNull(problem("HTTP/1.1 204 No Con", isFinal = true))
        assertNull(problem("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", isFinal = true))
        assertNull(problem("SSH-2.0-OpenSSH\r\n\r\n"))
        assertNull(problem("HTTP/1.1 503 Service Unavailable\r\n\r\n"))
        assertNull(problem("HTTP/1.1 204 No Content\r\n\r\n", nowMs = 0))
        assertNull(problem("HTTP/1.1 204 No Content\r\nDate: yesterday\r\n\r\n", nowMs = 0))
    }

    @Test
    fun `the log line names no address`() {
        val done = NetworkCheck.evaluate(
            "HTTP/1.1 302 Found\r\nLocation: http://portal.example/login\r\n\r\n", false, true, stamp,
        ) as Verdict.Done
        assertEquals("http 302", done.detail)
        assertEquals("clock 660 s", (NetworkCheck.evaluate(real, false, true, stamp + 11 * minute) as Verdict.Done).detail)
    }

    @Test
    fun `the debug key names the answer`() {
        assertEquals(Problem.SIGN_IN, NetworkCheck.override(listOf("streams=4", "netcheck=signin")))
        assertEquals(Problem.WRONG_DATE, NetworkCheck.override(listOf("netcheck = date")))
        assertNull(NetworkCheck.override(listOf("netcheck=other", "icon=newyear")))
        assertNull(NetworkCheck.override(emptyList()))
    }
}
