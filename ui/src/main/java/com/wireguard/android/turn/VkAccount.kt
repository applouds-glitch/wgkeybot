/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.util.Log
import android.webkit.WebSettings
import android.webkit.WebView
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.wireguard.android.util.LocaleGuard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.security.MessageDigest

/**
 * The user's VK session, for TURN credentials as a signed-in VK user.
 *
 * VK closed anonymous joins to calls on 2026-12-02: every link answers 960 "Call
 * requires auth: anonymous calls are disabled", so without an account no
 * credentials come at all (native vk_account.go has the measurements). The user
 * signs in to VK on VK's own page ([com.wireguard.android.activity.VkLoginActivity]);
 * what is kept is the Cookie header of that session, "remixsid=…; p=…" — never
 * the password, which only VK's page sees.
 *
 * The cookies are the keys to the user's VK account, so they are kept only
 * encrypted: if the Keystore-backed store cannot be opened, nothing is kept and
 * the sign-in says so, rather than falling back to plain preferences the way
 * settings do (a plain file would also go into the phone's backup). They never
 * reach the log or the journal export.
 *
 * The user's own VK call ([OwnCall], [OwnVkCall]) is kept here as well: its link
 * admits anyone into a call that belongs to the user's account.
 */
class VkAccount private constructor(context: Context) {

    private val prefs: SharedPreferences? = try {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context,
            PREFS_NAME,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    } catch (_: Exception) {
        null
    }

    private val appContext: Context = context.applicationContext

    // Not a secret, and not worth losing with the Keystore: plain preferences.
    private val state: SharedPreferences = context.getSharedPreferences(STATE_PREFS_NAME, Context.MODE_PRIVATE)

    private val _signedIn = MutableStateFlow(cookieHeader() != null)

    /** Whether a VK session is kept; the settings row and the connect screen follow it. */
    val signedIn: StateFlow<Boolean> = _signedIn.asStateFlow()

    /** The Cookie header for native ([com.wireguard.android.backend.TurnBackend.wgSetVkAccount]), or null. */
    fun cookieHeader(): String? = prefs?.getString(KEY_COOKIE, null)?.takeIf { it.isNotBlank() }

    /** Keeps the session; false if there is nowhere safe to keep it. */
    fun save(cookieHeader: String): Boolean {
        val p = prefs ?: return false
        val ok = p.edit().putString(KEY_COOKIE, cookieHeader).commit()
        _signedIn.value = cookieHeader() != null
        return ok
    }

    /**
     * The User-Agent native presents on every request it makes as the user
     * (vk_account.go vkAccountIdentity) instead of the captcha persona's, whose
     * Android version changes every few attempts: the browser VK saw the sign-in
     * from, this phone's WebView ([com.wireguard.android.activity.VkLoginActivity]
     * keeps what its page went out with, [noteSignInUserAgent]).
     *
     * Kept, not read again at every start: on 2026-12-03 the Pixel's WebView 158
     * gave `… Chrome/158.0.0.0 Safari/537.36` to one process and
     * `… Chrome/158.0.0.0 Mobile Safari/537.36` to the next — read per process,
     * the account turned into another device at a reconnect. Read again only when
     * the one kept is from another WebView or system build ([userAgentStale]),
     * as a browser's own changes with an update; then on the main thread, where
     * WebView starts. If the main thread does not get to it within
     * [USER_AGENT_TIMEOUT_MS], the one kept; null if none ever was (native then
     * keeps the persona).
     */
    suspend fun userAgent(context: Context): String? {
        val kept = state.getString(KEY_USER_AGENT, null)?.takeIf { it.isNotBlank() }
        if (kept != null && !userAgentStale(kept, currentWebViewMajor(), Build.ID)) return kept
        val app = context.applicationContext
        val read = withTimeoutOrNull(USER_AGENT_TIMEOUT_MS) {
            withContext(Dispatchers.Main) { readWebViewUserAgent(app) }
        } ?: return kept
        Log.i(TAG, "WebView User-Agent ${if (kept == null) "read" else "read again after an update"}")
        state.edit().putString(KEY_USER_AGENT, read).apply()
        return read
    }

    /** The User-Agent the sign-in page went out with: the one VK saw, kept over any read before. */
    fun noteSignInUserAgent(userAgent: String?) {
        val ua = userAgent?.trim()?.takeIf { it.isNotEmpty() } ?: return
        state.edit().putString(KEY_USER_AGENT, ua).apply()
    }

    private fun currentWebViewMajor(): Int? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            WebView.getCurrentWebViewPackage()?.versionName?.substringBefore('.')?.toIntOrNull()
        } else null
    } catch (_: Exception) {
        null
    }

    private fun readWebViewUserAgent(context: Context): String? = try {
        WebSettings.getDefaultUserAgent(context).takeIf { it.isNotBlank() }
    } catch (e: Exception) {
        // No WebView, or one being updated right now.
        Log.w(TAG, "WebView User-Agent unavailable: $e")
        null
    } finally {
        // Starting WebView can put the system locale over the app's (LocaleGuard).
        LocaleGuard.restore(context)
    }

    /** Forgets the session: the user signed out, or VK no longer accepts it. */
    fun signOut() {
        prefs?.edit()?.remove(KEY_COOKIE)?.commit()
        _signedIn.value = false
    }

    /**
     * The signed-in user's own VK call (native vk_own_call.go). VK has ended a
     * call started by hand in a browser the moment its creator leaves since
     * ~2026-08-03, while one started with calls.start lives on with nobody in it
     * (anton48/vk-turn-proxy-ios, issue #69). After a sign-in the app starts one
     * and joins its link instead of the config's ([OwnVkCall]).
     *
     * [user] says whose call it is (native vkUserKey), so a sign-in again to the
     * same account keeps it; [signIn] is the sign-in ([signInTag]) it was last
     * checked against, so a start under that sign-in takes it without asking VK.
     */
    data class OwnCall(val link: String, val user: String, val signIn: String)

    fun ownCall(): OwnCall? {
        val p = prefs ?: return null
        val link = p.getString(KEY_OWN_CALL_LINK, null)?.takeIf { it.isNotBlank() } ?: return null
        return OwnCall(link, p.getString(KEY_OWN_CALL_USER, null).orEmpty(), p.getString(KEY_OWN_CALL_SIGN_IN, null).orEmpty())
    }

    fun saveOwnCall(call: OwnCall): Boolean =
        prefs?.edit()
            ?.putString(KEY_OWN_CALL_LINK, call.link)
            ?.putString(KEY_OWN_CALL_USER, call.user)
            ?.putString(KEY_OWN_CALL_SIGN_IN, call.signIn)
            ?.commit() ?: false

    fun forgetOwnCall() {
        prefs?.edit()?.remove(KEY_OWN_CALL_LINK)?.remove(KEY_OWN_CALL_USER)?.remove(KEY_OWN_CALL_SIGN_IN)?.commit()
    }

    /** The own call checked under the present sign-in, or null: none, or no sign-in. */
    fun ownCallOfCurrentSignIn(): OwnCall? {
        val cookie = cookieHeader() ?: return null
        return ownCall()?.takeIf { it.signIn == signInTag(cookie) }
    }

    /**
     * Whether VK refused the last start for want of an account (TurnProxyManager
     * sets it on CALL_REQUIRES_AUTH — VK Teams gave nothing either — and clears
     * it when a start without an account gets through).
     */
    fun isRequired(): Boolean = state.getBoolean(KEY_REQUIRED, false)

    fun setRequired(required: Boolean) {
        if (isRequired() != required) state.edit().putBoolean(KEY_REQUIRED, required).apply()
    }

    /**
     * The tile and the widget open the sign-in instead of a connect VK is known
     * to refuse: after their tap has been handled, Android may not let the app
     * open a screen at all (see VkLoginActivity.offerAfterFailure). Only when the
     * user chose their own account (CredentialSource): VK Teams and our server
     * need no sign-in.
     */
    fun shouldSignInFirst(): Boolean =
        !signedIn.value && isRequired() && CredentialSource.effective(appContext) == CredentialSource.Source.ACCOUNT

    companion object {
        private const val TAG = "WireGuard/VkAccount"
        private const val PREFS_NAME = "vk_account"
        private const val KEY_COOKIE = "cookie_header"
        private const val STATE_PREFS_NAME = "vk_account_state"
        // A new key since VK Teams went first (2026-12-06): a mark set while
        // every start without an account was refused would send the tile to the
        // sign-in although a start now gets in as a guest.
        private const val KEY_REQUIRED = "required_after_teams"
        // Not a secret: the plain state preferences.
        private const val KEY_USER_AGENT = "webview_user_agent"
        private const val USER_AGENT_TIMEOUT_MS = 3_000L
        private const val KEY_OWN_CALL_LINK = "own_call_link"
        private const val KEY_OWN_CALL_USER = "own_call_user"
        private const val KEY_OWN_CALL_SIGN_IN = "own_call_sign_in"

        /** Native's marker for a session VK no longer accepts (vk_account.go errVKAccountRejected). */
        const val REJECTED_MARKER = "VK_LOGIN_REJECTED"

        @Volatile private var instance: VkAccount? = null

        fun getInstance(context: Context): VkAccount =
            instance ?: synchronized(this) {
                instance ?: VkAccount(context.applicationContext).also { instance = it }
            }

        /**
         * Whether a kept WebView User-Agent is from before an update: its Chrome
         * major is not the WebView's now ([webViewMajor], null when unknown), or
         * it names a system build ("Build/…") that is not this one ([buildId]).
         */
        fun userAgentStale(kept: String, webViewMajor: Int?, buildId: String?): Boolean {
            val major = Regex("""Chrome/(\d+)\.""").find(kept)?.groupValues?.get(1)?.toIntOrNull()
            if (major == null || (webViewMajor != null && major != webViewMajor)) return true
            val build = Regex("""Build/([^;)\s]+)""").find(kept)?.groupValues?.get(1)
            return build != null && !buildId.isNullOrEmpty() && build != buildId
        }

        /**
         * Names a sign-in for [OwnCall.signIn]: the same Cookie header gives the
         * same name, and nothing of the cookies can be read back from it.
         */
        fun signInTag(cookieHeader: String): String =
            MessageDigest.getInstance("SHA-256")
                .digest("wgkeybot vk sign-in\u0000$cookieHeader".toByteArray())
                .take(8)
                .joinToString("") { "%02x".format(it) }

        /**
         * The Cookie header native sends to VK, from what the WebView's cookie
         * store holds for VK's site and for its login host, or null until the
         * sign-in is complete. Both are needed: `remixsid` is the session on the
         * site (.vk.ru, or .vk.com during VK's move), `p` the login host's
         * (.login.vk.ru), which `act=web_token` reads. Arguments are
         * [android.webkit.CookieManager.getCookie] strings, "a=1; b=2", in the
         * order to prefer: vk.ru before vk.com.
         */
        fun cookieHeaderFrom(siteCookies: List<String?>, loginCookies: List<String?>): String? {
            val sid = siteCookies.firstNotNullOfOrNull { cookieValue(it, "remixsid") } ?: return null
            val p = loginCookies.firstNotNullOfOrNull { cookieValue(it, "p") } ?: return null
            return "remixsid=$sid; p=$p"
        }

        private fun cookieValue(cookies: String?, name: String): String? =
            cookies?.split(';')
                ?.map { it.trim() }
                ?.firstOrNull { it.startsWith("$name=") }
                ?.substringAfter('=')
                // A cookie being deleted is set to an empty value or "DELETED" first.
                ?.takeIf { it.isNotEmpty() && it != "DELETED" && it.none { c -> c.isWhitespace() || c == ';' } }
    }
}
