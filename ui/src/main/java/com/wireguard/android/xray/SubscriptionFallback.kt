/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.xray.XraySubscription.FetchException
import com.wireguard.android.xray.XraySubscription.Kind

/**
 * The panel's spare address for the subscription: the `fallback-url` response
 * header, which Happ reads (2026-12-12, the user's call, after Happ 4.14: when
 * the request to the subscription's own address fails, Happ asks the one this
 * header named in an earlier answer, without the part after `#`).
 *
 * WHY: the panel's host drops connections, and a whitelist can drop it
 * altogether. Until now all the app had then was the saved copy, which a
 * connect stopped trusting after a day (until 2026-12-13, [ConnectSource]); the
 * panel's operator can now name a second host (another domain, a CDN) for
 * the same subscription, and the app takes it with every good answer.
 *
 * Not taken from Happ: `new-url`/`new-domain`, which move the subscription to
 * another address for good. The address comes from our API with every config
 * refresh ([com.wireguard.android.util.ApiClient.subscriptionUrlOf]), which
 * has its own ways round a block (mirror, DNS tunnel); an address moved here
 * would fight the one the API hands out. Moving it is the API's job.
 *
 * The address is a secret like the subscription's own (its path names the
 * user): kept only inside the encrypted copy, never logged.
 */
internal object SubscriptionFallback {
    /** The response header the spare address comes in (Happ's name for it). */
    const val HEADER = "fallback-url"

    /**
     * Attempts at the spare address, after [XraySubscription.ATTEMPTS] at the
     * panel's own. Fewer: the spare is another host, where the panel's dropped
     * connections are not expected, and a connect without a usable copy waits
     * for all of them.
     */
    const val ATTEMPTS = 2

    /** Past this, a header is no address (an URL is far shorter). */
    private const val MAX_LENGTH = 2048

    /**
     * The spare address in [header], or null when there is none to use: not
     * https, too long, or [primary] itself. What follows `#` is dropped: Happ
     * reads its own options for the request from there, which this app does
     * not take, and no server ever sees it.
     */
    fun parse(header: String?, primary: String): String? {
        val value = header?.trim()?.substringBefore('#')?.trim() ?: return null
        if (value.isEmpty() || value.length > MAX_LENGTH) return null
        if (value.any { it <= ' ' || it == '\u007f' }) return null
        if (!XrayOverrides.isHttpsUrl(value)) return null
        return value.takeIf { it != primary }
    }

    /** What an answer did to the kept address, for the log line. */
    enum class Change { NONE, SET, SAME, DROPPED, UNREADABLE }

    class AfterFetch(val address: String?, val change: Change)

    /**
     * The spare address to keep after a usable answer whose header was
     * [header], [kept] being the one kept so far:
     *  - an address: it;
     *  - no header in an answer from the panel's own address: none. The panel
     *    is the source of truth, as for the routing profile ([XrayRouting.afterFetch]):
     *    an address nobody names any more is not asked;
     *  - no header in an answer from the spare itself ([fromSpare]): the kept
     *    one. The spare need not repeat it — a static copy on a CDN may send no
     *    headers of its own at all;
     *  - a header that is no usable address: the kept one, so a typo on the
     *    panel's side does not take the spare away.
     */
    fun afterFetch(header: String?, kept: String?, primary: String, fromSpare: Boolean): AfterFetch {
        val sent = parse(header, primary)
        val next = when {
            sent != null -> sent
            header.isNullOrBlank() && !fromSpare -> null
            else -> kept
        }
        val change = when {
            sent != null -> if (sent == kept) Change.SAME else Change.SET
            next == null && kept != null -> Change.DROPPED
            header.isNullOrBlank() -> if (next == null) Change.NONE else Change.SAME
            else -> Change.UNREADABLE
        }
        return AfterFetch(next, change)
    }

    /** The log line's part for [after]; never the address. */
    fun describe(after: AfterFetch): String = when (after.change) {
        Change.NONE -> "no spare address"
        Change.SET -> "the panel names a spare address"
        Change.SAME -> "spare address unchanged"
        Change.DROPPED -> "no spare address any more"
        Change.UNREADABLE -> "the $HEADER header is no https address; " +
            (if (after.address != null) "keeping the saved one" else "none saved")
    }

    /**
     * Whether a failure of the panel's own address sends the request to the
     * spare one: no answer, not 2xx, or nothing Xray can run. Not a refusal
     * ([Kind.REFUSED], [Kind.DEVICE_LIMIT]): the panel did answer, about this
     * device, and the spare serves the same panel.
     */
    fun triesAfter(kind: Kind): Boolean = kind == Kind.UNREACHABLE || kind == Kind.UNUSABLE

    /**
     * [primary]'s result, or [spare]'s after [primary] failed in a way
     * [triesAfter] takes, and whether it came from the spare. When both fail
     * the panel's own failure is thrown, unless the spare refused this device:
     * that is the answer the user can do something about. [onSpare] hears of
     * the switch before the spare is asked.
     */
    fun <T> fetch(
        primary: () -> T,
        spare: (() -> T)?,
        onSpare: (FetchException) -> Unit,
    ): Pair<T, Boolean> {
        val failure = try {
            return primary() to false
        } catch (e: FetchException) {
            e
        }
        if (spare == null || !triesAfter(failure.kind)) throw failure
        onSpare(failure)
        return try {
            spare() to true
        } catch (e: FetchException) {
            throw if (triesAfter(e.kind)) failure else e
        }
    }
}
