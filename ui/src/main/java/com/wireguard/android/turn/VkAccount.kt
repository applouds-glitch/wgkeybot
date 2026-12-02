/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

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

    /** Forgets the session: the user signed out, or VK no longer accepts it. */
    fun signOut() {
        prefs?.edit()?.remove(KEY_COOKIE)?.commit()
        _signedIn.value = false
    }

    /**
     * Whether VK refused the last start for want of an account (TurnProxyManager
     * sets it on CALL_REQUIRES_AUTH and clears it when a start without an account
     * gets through, as it will if VK reopens anonymous joins).
     */
    fun isRequired(): Boolean = state.getBoolean(KEY_REQUIRED, false)

    fun setRequired(required: Boolean) {
        if (isRequired() != required) state.edit().putBoolean(KEY_REQUIRED, required).apply()
    }

    /**
     * The tile and the widget open the sign-in instead of a connect VK is known
     * to refuse: after their tap has been handled, Android may not let the app
     * open a screen at all (see VkLoginActivity.offerAfterFailure).
     */
    fun shouldSignInFirst(): Boolean = !signedIn.value && isRequired()

    companion object {
        private const val PREFS_NAME = "vk_account"
        private const val KEY_COOKIE = "cookie_header"
        private const val STATE_PREFS_NAME = "vk_account_state"
        private const val KEY_REQUIRED = "required"

        /** Native's marker for a session VK no longer accepts (vk_account.go errVKAccountRejected). */
        const val REJECTED_MARKER = "VK_LOGIN_REJECTED"

        @Volatile private var instance: VkAccount? = null

        fun getInstance(context: Context): VkAccount =
            instance ?: synchronized(this) {
                instance ?: VkAccount(context.applicationContext).also { instance = it }
            }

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
