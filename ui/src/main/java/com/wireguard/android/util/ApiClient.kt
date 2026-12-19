package com.wireguard.android.util

import android.content.Context
import android.net.Uri
import android.util.Log
import com.wireguard.android.Application
import com.wireguard.android.BuildConfig
import com.wireguard.android.backend.TurnBackend
import com.wireguard.android.turn.BenchOverrides
import com.wireguard.android.xray.XrayOverrides
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.UnknownHostException
import javax.net.ssl.SSLException

object ApiClient {
    private const val TAG = "WireGuard/ApiClient"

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
        /** [subscriptionUrlOf]. */
        val subscriptionUrl: String?,
    )

    data class ConfigResponse(
        val subscriptionExpiresAt: String,
        val config: String,
        val latestVersion: String?,
        val downloadUrl: String?,
        /** [subscriptionUrlOf]. */
        val subscriptionUrl: String?,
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
            "/api/v1/init/${Uri.encode(oneTimeToken, "")}",
            accessToken = null,
        )
        return InitResponse(
            accessToken = json.getString("access_token"),
            subscriptionExpiresAt = json.getString("subscription_expires_at"),
            config = json.getString("config").trim(),
            latestVersion = json.optString("latest_version").takeIf { it.isNotEmpty() },
            downloadUrl = json.optString("download_url").takeIf { it.isNotEmpty() },
            subscriptionUrl = subscriptionUrlOf(json),
        )
    }

    /** [dnsTunnel] false leaves the DNS tunnel out: its 45 s are more than a caller in a broadcast has. */
    @Throws(Exception::class)
    fun getConfig(accessToken: String, dnsTunnel: Boolean = true): ConfigResponse {
        val json = request("/api/v1/config", accessToken = accessToken, dnsTunnel = dnsTunnel)
        return ConfigResponse(
            subscriptionExpiresAt = json.getString("subscription_expires_at"),
            config = json.getString("config").trim(),
            latestVersion = json.optString("latest_version").takeIf { it.isNotEmpty() },
            downloadUrl = json.optString("download_url").takeIf { it.isNotEmpty() },
            subscriptionUrl = subscriptionUrlOf(json),
        )
    }

    /**
     * The user's VLESS subscription (one https URL per user on our Remnawave
     * panel, fetched as Happ does for its JSON, xray.XraySubscription),
     * optional: without it the app offers no VLESS (xray.VlessRules). The bot
     * sends it as `subscription_page` (2026-12-13: the subscription URL of the
     * user's live Bedolaga subscription, the same for every device of one
     * Telegram account, left out when there is none); `subscription_url`, the
     * name the app read first, is still taken when present. Anything but an
     * https URL counts as none — `optString` reads a JSON null as "null".
     */
    internal fun subscriptionUrlOf(json: JSONObject): String? =
        sequenceOf("subscription_url", "subscription_page")
            .map { json.optString(it).trim() }
            .firstOrNull { XrayOverrides.isHttpsUrl(it) }

    // ── HTTP ───────────────────────────────────────────────────────────────────

    /**
     * Each direct request (name lookup, connect, TLS, answer) — to the API's
     * address, then to its mirror ([ApiRoute]) — before the DNS tunnel
     * ([DnsTunnelFallback]) is tried. It was 15 s per phase until 2026-12-03,
     * then 5 s per phase, which still let a dropped TLS reply hold a refresh
     * about 10 s. Since 2026-12-04 it is 3 s in all, bounded by [CallDeadline]
     * (the user's call: not to wait long). A whitelist does not refuse, it drops
     * the SYN or the TLS reply, so this wait is what stands between the user and
     * the next way. The API itself connects in about 0.4 s and answers in under
     * a second on RTK LTE and over a hotspot (2026-12-03).
     */
    private const val DIRECT_TIMEOUT_MS = 3_000

    /** A status and the body that matters for it (2xx, 426); "" for the rest. */
    internal class Raw(val code: Int, val body: String)

    /**
     * The ways of [ApiRoute.ways] in turn — the API's address and its mirror
     * (the mirror first while the API's address is marked), then the DNS tunnel
     * — until one gets an answer. The DNS tunnel never while our WireGuard
     * tunnel is up or being raised: a refresh tapped then goes through the
     * tunnel to both addresses and nowhere else. If no way answers, the first
     * way's exception is what the caller gets — its kind picks the message the
     * user sees (ConnectionImportErrors) — with the others' failures added as
     * suppressed.
     */
    private fun request(path: String, accessToken: String?, dnsTunnel: Boolean = true): JSONObject {
        val headers = buildMap {
            put("Accept", "application/json")
            put("X-App-Version", BuildConfig.VERSION_NAME.substringBefore("-"))
            if (accessToken != null) put("Authorization", "Bearer $accessToken")
        }
        val context = Application.get()
        val markFile = File(context.filesDir, ApiRoute.FILE_NAME)
        val tunnelUpAtStart = DnsTunnelFallback.ourTunnelUp()
        val override = debugOverride(context)
        val mirrorHost = mirrorHost()
        val ways = ApiRoute.ways(
            ApiRoute.mirrorFirst(readMark(markFile), System.currentTimeMillis()), override, tunnelUpAtStart,
            hasMirror = mirrorHost != null,
        )
        var failure: IOException? =
            if (ways.first() == ApiRoute.Way.DNS_TUNNEL) DnsTunnelFallback.DirectSkippedException() else null
        for (way in ways) {
            if (way == ApiRoute.Way.DNS_TUNNEL) {
                if (!dnsTunnel) break
                // Asked again, not reused: a connect may have taken the tunnel
                // up during the direct requests' wait.
                val tunnelUp = DnsTunnelFallback.ourTunnelUp()
                if (failure == null || !DnsTunnelFallback.worthTunnel(failure, tunnelUp)) {
                    if (tunnelUp) Log.i(TAG, "API unreachable with our tunnel up: not trying the DNS tunnel")
                    break
                }
                when (val tunneled = DnsTunnelFallback.get(context, ApiRoute.url(way, path, mirrorHost), headers)) {
                    is DnsTunnelFallback.Result.Ok -> return interpret(Raw(tunneled.code, tunneled.body))
                    is DnsTunnelFallback.Result.Failed ->
                        failure.addSuppressed(DnsTunnelFallback.TunnelFailedException(tunneled))
                }
                continue
            }
            val started = System.nanoTime()
            val raw = try {
                direct(ApiRoute.url(way, path, mirrorHost), headers)
            } catch (caught: IOException) {
                val e = if (way == ApiRoute.Way.MIRROR && mirrorHost != null) withoutHost(caught, mirrorHost) else caught
                // The kind only: a message may name the host or carry the URL.
                Log.i(TAG, "${way.name.lowercase()} request failed after ${(System.nanoTime() - started) / 1_000_000} ms: ${e.javaClass.simpleName}")
                // Only the physical network says what a whitelist lets through:
                // with our tunnel up the request went into it.
                if (way == ApiRoute.Way.PRIMARY && !tunnelUpAtStart && !DnsTunnelFallback.ourTunnelUp())
                    markPrimaryFailed(markFile)
                failure.let { if (it == null) failure = e else it.addSuppressed(e) }
                continue
            }
            if (way == ApiRoute.Way.PRIMARY && !tunnelUpAtStart) liftMark(markFile)
            if (way == ApiRoute.Way.MIRROR) Log.i(TAG, "API answered at the mirror: HTTP ${raw.code}")
            return interpret(raw)
        }
        throw failure ?: DnsTunnelFallback.DirectSkippedException()
    }

    /** The mirror's host name, once the library gave it; never null afterwards. */
    @Volatile
    private var mirrorHostCache: String? = null

    /**
     * The mirror's host name from the native library, which keeps it masked
     * ([ApiRoute]); null when the library cannot be loaded or has none, and the
     * mirror is then skipped this time.
     */
    private fun mirrorHost(): String? {
        mirrorHostCache?.let { return it }
        val host = try {
            // The backend's construction is what loads the native library.
            runBlocking { Application.getBackend() }
            TurnBackend.wgApiMirrorHost()
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "native library without the mirror", e)
            null
        } catch (e: Exception) {
            Log.w(TAG, "no backend for the mirror's host: ${e.javaClass.simpleName}")
            null
        }
        return host?.takeIf { it.isNotBlank() }?.also { mirrorHostCache = it }
    }

    /**
     * The mirror's failure without its host name: the user reads a failed
     * refresh's message, and a log prints the suppressed failures with theirs.
     * The kind stays where it picks the user's text (ConnectionImportErrors).
     */
    internal fun withoutHost(e: IOException, host: String): IOException {
        val message = ApiRoute.redactedHost(e.message, host)
        return when (e) {
            is UnknownHostException -> UnknownHostException(message)
            is SocketTimeoutException -> SocketTimeoutException(message)
            is ConnectException -> ConnectException(message)
            is SSLException -> SSLException(message)
            else -> IOException(message ?: e.javaClass.simpleName)
        }.also { it.stackTrace = e.stackTrace }
    }

    /** Debug builds: `api=` in `files/ab.txt` (turn.BenchOverrides); native reads the same line. */
    private fun debugOverride(context: Context): ApiRoute.Override? {
        if (!BuildConfig.DEBUG) return null
        val file = File(context.filesDir, BenchOverrides.FILE_NAME)
        return if (file.isFile) ApiRoute.override(runCatching { file.readLines() }.getOrDefault(emptyList())) else null
    }

    private fun readMark(file: File): Long? =
        ApiRoute.parseMark(runCatching { file.takeIf { it.isFile }?.readText() }.getOrNull())

    /**
     * Written whole and renamed into place, through a temp file of its own: native
     * reads and writes the file too (api_route.go, temp name `.tmp`), and two
     * writers sharing a temp name lose a rename.
     */
    private fun markPrimaryFailed(file: File) {
        var tmp: File? = null
        runCatching {
            tmp = File.createTempFile(file.name, ".kt.tmp", file.parentFile).apply {
                writeText(ApiRoute.markJson(System.currentTimeMillis()))
                if (!renameTo(file)) throw IOException("rename failed")
            }
        }.onFailure {
            tmp?.delete()
            Log.w(TAG, "mirror-first mark not saved: ${it.javaClass.simpleName}")
        }
    }

    private fun liftMark(file: File) {
        if (file.delete()) Log.i(TAG, "the API's own address answered: no longer the mirror first")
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
