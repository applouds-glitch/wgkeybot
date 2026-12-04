/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.turn

import android.content.Context
import android.content.SharedPreferences

/**
 * Where the TURN credentials come from — the user's choice, made once on the
 * main screen (VkAccessWizardFragment) and changeable in Settings.
 *
 * WHY. VK closed anonymous joins to calls on 2026-12-02, so every credential
 * now comes from a signed-in VK account. Either the phone signs in to one of the
 * user's own ([VkAccount]: free for us, the phone talks to VK itself, works
 * under an operator's whitelist since VK is on it), or our server hands out
 * credentials it minted from accounts of its own (server_creds.go, the bot's
 * /api/v1/turn-creds; no VK account needed, but it needs our server reachable
 * and a mint with credentials ready). The own account is the recommended one.
 *
 * Read by [TurnProxyManager] before every start (wgSetCredsSource), so a change
 * applies at the next connection.
 */
object CredentialSource {
    enum class Source(val id: String) {
        /** The VK account the user signs in to in the app ([VkAccount]). */
        ACCOUNT("account"),

        /** Credentials from our server (server_creds.go). */
        SERVER("server"),
    }

    private const val PREFS_NAME = "credential_source"
    private const val KEY_SOURCE = "source"

    fun parse(id: String?): Source? = Source.entries.firstOrNull { it.id == id }

    /** The user's choice, null until they make one. */
    fun chosen(context: Context): Source? = parse(prefs(context).getString(KEY_SOURCE, null))

    /**
     * The source a start uses: the choice, or before one is made the VK account,
     * as every start did before there was a choice.
     */
    fun effective(context: Context): Source = effective(chosen(context))

    fun effective(chosen: Source?): Source = chosen ?: Source.ACCOUNT

    fun isServer(context: Context): Boolean = effective(context) == Source.SERVER

    /** Whether the main screen should still ask (VkAccessWizardFragment). */
    fun shouldAsk(context: Context): Boolean = chosen(context) == null

    fun choose(context: Context, source: Source) {
        prefs(context).edit().putString(KEY_SOURCE, source.id).apply()
    }

    /** The source as native's wgSetCredsSource names it. */
    fun nativeName(source: Source): String = if (source == Source.SERVER) "server" else "vk"

    private fun prefs(context: Context): SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}
