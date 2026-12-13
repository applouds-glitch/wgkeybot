/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import org.json.JSONException
import org.json.JSONObject

/**
 * What wgXrayPrepare answered. Parsed here, not trusted as is: a native error
 * text is redacted once more on the way in ([XrayRedact]), and an answer that
 * cannot be read is an error of its own, never a config.
 */
data class XrayPrepared(
    val error: String,
    val count: Int = 0,
    val index: Int = 0,
    val remarks: List<String> = emptyList(),
    val config: String = "",
) {
    val ok: Boolean
        get() = error.isEmpty()

    /** The chosen config's name, as the provider calls it, if it has one. */
    val remark: String?
        get() = remarks.getOrNull(index)

    // The config holds the provider's UUIDs and keys.
    override fun toString() =
        "XrayPrepared(error=$error, count=$count, index=$index, remarks=$remarks, config=${config.length} chars)"

    companion object {
        fun parse(json: String?): XrayPrepared {
            if (json.isNullOrBlank()) return XrayPrepared(error = "native returned nothing")
            return try {
                val o = JSONObject(json)
                val remarks = o.optJSONArray("remarks")?.let { a -> List(a.length()) { a.optString(it) } }.orEmpty()
                val error = XrayRedact.redact(o.optString("error"))
                val config = o.optString("config")
                XrayPrepared(
                    error = if (error.isEmpty() && config.isEmpty()) "native returned no config" else error,
                    count = o.optInt("count"),
                    index = o.optInt("index"),
                    remarks = remarks,
                    config = if (error.isEmpty()) config else "",
                )
            } catch (_: JSONException) {
                XrayPrepared(error = "native returned unreadable JSON")
            }
        }
    }
}

/** What wgXrayStatus answered; null fields read as a stopped instance. */
data class XrayStatus(
    val running: Boolean = false,
    val sinceMs: Long = 0,
    val upBytes: Long = 0,
    val downBytes: Long = 0,
    /** Redacted ([XrayRedact]). */
    val lastError: String = "",
    val version: String = "",
) {
    companion object {
        fun parse(json: String?): XrayStatus? {
            if (json.isNullOrBlank()) return null
            return try {
                val o = JSONObject(json)
                XrayStatus(
                    running = o.optBoolean("running"),
                    sinceMs = o.optLong("since_ms"),
                    upBytes = o.optLong("up_bytes"),
                    downBytes = o.optLong("down_bytes"),
                    lastError = XrayRedact.redact(o.optString("last_error")),
                    version = o.optString("version"),
                )
            } catch (_: JSONException) {
                null
            }
        }
    }
}

/**
 * Takes out of an error text what could be the subscription's secrets before it
 * reaches a log line or the screen: URLs (the subscription's path names the
 * user), UUIDs (VLESS ids) and long key-like tokens (REALITY public keys, short
 * ids, base64 bodies). Native is asked never to put them there; this is the
 * second line, because one leaked id is a working account for whoever reads
 * the log.
 */
object XrayRedact {
    private val URL = Regex("(?i)\\b[a-z][a-z0-9+.-]*://\\S+")
    private val UUID = Regex("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b")
    private val TOKEN = Regex("[A-Za-z0-9+/_=-]{32,}")
    const val MAX_LENGTH = 300

    fun redact(text: String): String {
        val cleaned = text
            .replace(URL, "<url>")
            .replace(UUID, "<uuid>")
            .replace(TOKEN, "<key>")
            .trim()
        return if (cleaned.length <= MAX_LENGTH) cleaned else cleaned.take(MAX_LENGTH) + "…"
    }
}
