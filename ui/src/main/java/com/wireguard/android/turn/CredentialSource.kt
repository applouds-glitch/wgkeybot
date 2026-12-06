/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.turn

import android.content.Context
import android.content.SharedPreferences

/**
 * Where the TURN credentials come from — the user's choice, in Settings only.
 *
 * WHY. VK closed anonymous joins to calls on 2026-12-02, and every credential
 * then needed a VK account: one of the user's own ([VkAccount]: free for us, the
 * phone talks to VK itself, works under an operator's whitelist since VK is on
 * it), or one of our server's (server_creds.go, the bot's /api/v1/turn-creds;
 * no VK account needed, but it needs our server reachable and a mint with
 * credentials ready).
 *
 * Since 2026-12-06 the default is a VK Teams guest (vk_teams.go): no account at
 * all, neither the user's nor ours, and no request to our server while it
 * works. Behind it — after a failure and while Teams rests — our server, never
 * the VK account. The user's calls: Teams for everyone, a sign-in made before
 * included, until the user picks the account or the server here; that is their
 * decision, and it goes alone. The main screen asked at launch until the same day; now only
 * Settings asks.
 *
 * Read by [TurnProxyManager] before every start (wgSetCredsSource), so a change
 * applies at the next connection.
 */
object CredentialSource {
    enum class Source(val id: String) {
        /** A VK Teams guest first, then our server (vk_teams.go). */
        TEAMS("teams"),

        /** The VK account the user signs in to in the app ([VkAccount]). */
        ACCOUNT("account"),

        /** Credentials from our server (server_creds.go). */
        SERVER("server"),
    }

    private const val PREFS_NAME = "credential_source"

    // A new key since VK Teams became the default (2026-12-06): a choice of the
    // account or the server stored before then, at the launch question that
    // offered nothing else, is not read, and the start goes on Teams.
    private const val KEY_SOURCE = "source_after_teams"

    fun parse(id: String?): Source? = Source.entries.firstOrNull { it.id == id }

    /** The user's choice, null until they make one in Settings. */
    fun chosen(context: Context): Source? = parse(prefs(context).getString(KEY_SOURCE, null))

    /** The source a start uses: the choice, or VK Teams before one is made. */
    fun effective(context: Context): Source = effective(chosen(context))

    fun effective(chosen: Source?): Source = chosen ?: Source.TEAMS

    /** Our server alone: no VK account on the start at all. */
    fun isServer(context: Context): Boolean = effective(context) == Source.SERVER

    fun choose(context: Context, source: Source) {
        prefs(context).edit().putString(KEY_SOURCE, source.id).apply()
    }

    /** The source as native's wgSetCredsSource names it. */
    fun nativeName(source: Source): String = when (source) {
        Source.TEAMS -> "teams"
        Source.SERVER -> "server"
        Source.ACCOUNT -> "vk"
    }

    private fun prefs(context: Context): SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}
