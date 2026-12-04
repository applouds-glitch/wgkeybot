package com.wireguard.android.util

import android.net.Uri
import android.util.Log
import com.wireguard.android.Application
import com.wireguard.android.BuildConfig
import org.json.JSONObject
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

object ApiClient {
    private const val TAG = "WireGuard/ApiClient"

    private const val BASE_URL = "https://key.shadowgate.online"

    // ── Exceptions ─────────────────────────────────────────────────────────────

    class UnauthorizedException : Exception("Unauthorized")

    class InvalidTokenException : Exception("Invalid token")

    class UpgradeRequiredException(val downloadUrl: String?) : Exception("Upgrade required")

    class HttpException(val statusCode: Int) : IllegalStateException("HTTP $statusCode")

    // ── Response models ────────────────────────────────────────────────────────

    data class InitResponse(
        val accessToken: String,
        val subscriptionExpiresAt: String,
        val config: String,
        val latestVersion: String?,
        val downloadUrl: String?,
    )

    data class ConfigResponse(
        val subscriptionExpiresAt: String,
        val config: String,
        val latestVersion: String?,
        val downloadUrl: String?,
    )

    // ── API calls ──────────────────────────────────────────────────────────────

    /**
     * The token lands in the request path, so it is checked here as well as at
     * every entry point: a token that slipped through unvalidated must not be
     * able to reshape the URL. [Uri.encode] is belt-and-braces on top of that.
     */
    @Throws(Exception::class)
    fun init(oneTimeToken: String): InitResponse {
        if (!TokenFormat.isValid(oneTimeToken)) throw InvalidTokenException()
        val json = request(
            "$BASE_URL/api/v1/init/${Uri.encode(oneTimeToken, "")}",
            accessToken = null,
        )
        return InitResponse(
            accessToken = json.getString("access_token"),
            subscriptionExpiresAt = json.getString("subscription_expires_at"),
            config = json.getString("config").trim(),
            latestVersion = json.optString("latest_version").takeIf { it.isNotEmpty() },
            downloadUrl = json.optString("download_url").takeIf { it.isNotEmpty() },
        )
    }

    @Throws(Exception::class)
    fun getConfig(accessToken: String): ConfigResponse {
        val json = request("$BASE_URL/api/v1/config", accessToken = accessToken)
        return ConfigResponse(
            subscriptionExpiresAt = json.getString("subscription_expires_at"),
            config = json.getString("config").trim(),
            latestVersion = json.optString("latest_version").takeIf { it.isNotEmpty() },
            downloadUrl = json.optString("download_url").takeIf { it.isNotEmpty() },
        )
    }

    // ── HTTP ───────────────────────────────────────────────────────────────────

    /**
     * The whole direct request (name lookup, connect, TLS, answer) before the
     * DNS tunnel ([DnsTunnelFallback]) is tried. It was 15 s per phase until
     * 2026-12-03, then 5 s per phase, which still let a dropped TLS reply hold
     * a refresh about 10 s. Since 2026-12-04 it is 3 s in all, bounded by
     * [CallDeadline] (the user's call: not to wait long). A whitelist does not
     * refuse, it drops the SYN or the TLS reply, so this wait is what stands
     * between the user and the DNS tunnel. The API itself connects in about
     * 0.4 s and answers in under a second on RTK LTE and over a hotspot
     * (2026-12-03).
     */
    private const val DIRECT_TIMEOUT_MS = 3_000

    /** A status and the body that matters for it (2xx, 426); "" for the rest. */
    internal class Raw(val code: Int, val body: String)

    /**
     * The direct request first; when it cannot reach the API at all, the same
     * request through the DNS tunnel ([DnsTunnelFallback]) — never while our
     * WireGuard tunnel is up or being raised: a refresh tapped then goes through
     * the tunnel and nowhere else. If the DNS tunnel fails too, or is not tried,
     * the direct request's exception is what the caller gets — its kind picks
     * the message the user sees (ConnectionImportErrors) — with the DNS tunnel's
     * failure added as suppressed.
     */
    private fun request(urlStr: String, accessToken: String?): JSONObject {
        val headers = buildMap {
            put("Accept", "application/json")
            put("X-App-Version", BuildConfig.VERSION_NAME.substringBefore("-"))
            if (accessToken != null) put("Authorization", "Bearer $accessToken")
        }
        val context = Application.get()
        val started = System.nanoTime()
        val raw = try {
            if (!DnsTunnelFallback.ourTunnelUp() && DnsTunnelFallback.skipDirect(context))
                throw DnsTunnelFallback.DirectSkippedException()
            direct(urlStr, headers)
        } catch (e: IOException) {
            // The kind only: a message may name the host or carry the URL.
            Log.i(TAG, "direct request failed after ${(System.nanoTime() - started) / 1_000_000} ms: ${e.javaClass.simpleName}")
            // Asked again, not reused: a connect may have taken the tunnel up
            // during the direct request's wait.
            val tunnelUp = DnsTunnelFallback.ourTunnelUp()
            if (!DnsTunnelFallback.worthTunnel(e, tunnelUp)) {
                if (tunnelUp) Log.i(TAG, "API unreachable with our tunnel up: not trying the DNS tunnel")
                throw e
            }
            when (val tunneled = DnsTunnelFallback.get(context, urlStr, headers)) {
                is DnsTunnelFallback.Result.Ok -> Raw(tunneled.code, tunneled.body)
                is DnsTunnelFallback.Result.Failed -> {
                    e.addSuppressed(DnsTunnelFallback.TunnelFailedException(tunneled))
                    throw e
                }
            }
        }
        return interpret(raw)
    }

    private fun direct(urlStr: String, headers: Map<String, String>): Raw {
        val connection = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = DIRECT_TIMEOUT_MS
            readTimeout = DIRECT_TIMEOUT_MS
            headers.forEach { (k, v) -> setRequestProperty(k, v) }
        }
        return CallDeadline.within(DIRECT_TIMEOUT_MS.toLong(), connection::disconnect) {
            try {
                when (val code = connection.responseCode) {
                    426 -> Raw(code, connection.errorStream
                        ?.let { BufferedReader(InputStreamReader(it)).use { r -> r.readText() } } ?: "")
                    in 200..299 -> Raw(code, BufferedReader(InputStreamReader(connection.inputStream)).use { it.readText() })
                    else -> Raw(code, "")
                }
            } finally {
                connection.disconnect()
            }
        }
    }

    /** The same rules for an answer however it came, directly or through the tunnel. */
    internal fun interpret(raw: Raw): JSONObject = when (raw.code) {
        401 -> throw UnauthorizedException()
        426 -> {
            val url = runCatching { JSONObject(raw.body).optString("download_url") }
                .getOrNull()?.takeIf { it.isNotEmpty() }
            throw UpgradeRequiredException(url)
        }
        in 200..299 -> JSONObject(raw.body)
        // Error bodies may echo the request token; expose only the status.
        else -> throw HttpException(raw.code)
    }
}
