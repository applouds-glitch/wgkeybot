/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import android.content.Context
import android.util.Log
import androidx.core.content.edit
import com.wireguard.android.Application
import com.wireguard.android.BuildConfig
import com.wireguard.android.backend.Tunnel
import com.wireguard.android.fragment.TunnelState
import com.wireguard.android.turn.BenchOverrides
import com.wireguard.android.util.AuthStore
import com.wireguard.android.xray.VlessRules.Protocol
import java.io.File
import java.io.IOException

/**
 * The choice between the app's usual way (WireGuard through VK's relays, which
 * works under whitelists) and VLESS, and the VLESS server, made on the main
 * screen (2026-12-11, the user's call). The only place that knows their keys.
 * The routing choice of 2026-12-12 (`vless_routing`) is gone (2026-12-13), and
 * a value stored then is not read.
 *
 * Neither is a secret (the server is kept by the name the panel gives it, such
 * as "Austria"), so plain preferences. The subscription URL is one and lives
 * with the session in [AuthStore].
 */
object ProtocolChoice {
    private const val TAG = "WireGuard/ProtocolChoice"
    private const val PREFS = "protocol_choice"
    private const val KEY_PROTOCOL = "protocol"
    private const val KEY_SERVER = "vless_server"

    /**
     * The protocol chosen, whether or not VLESS is available now; with nothing
     * stored, the default ([VlessRules.chosenOrDefault]: VLESS).
     */
    fun chosen(context: Context): Protocol =
        VlessRules.chosenOrDefault(Protocol.fromPref(prefs(context).getString(KEY_PROTOCOL, null)))

    fun choose(context: Context, protocol: Protocol) {
        prefs(context).edit { putString(KEY_PROTOCOL, protocol.pref) }
    }

    /** The name ("remarks") of the VLESS server chosen; null: none yet, the first one runs. */
    fun server(context: Context): String? = prefs(context).getString(KEY_SERVER, null)

    fun chooseServer(context: Context, name: String) {
        prefs(context).edit { putString(KEY_SERVER, name) }
    }

    /** Puts back what [server] answered before a switch that did not hold; null: nothing chosen. */
    fun restoreServer(context: Context, name: String?) {
        prefs(context).edit { if (name != null) putString(KEY_SERVER, name) else remove(KEY_SERVER) }
    }

    /** The subscription URL from our API, if the session has one. */
    fun subscriptionUrl(context: Context): String? = AuthStore.getInstance(context).getSubscriptionUrl()

    /**
     * The Xray keys of a debug build's `files/ab.txt`, or null. A release
     * returns null without touching the file. Blocking: call it off the main
     * thread where a debug build matters.
     */
    fun debugOverrides(context: Context): XrayOverrides? {
        if (!BuildConfig.DEBUG) return null
        return try {
            XrayOverrides.load(true, File(context.filesDir, BenchOverrides.FILE_NAME))
        } catch (e: IOException) {
            Log.w(TAG, "files/${BenchOverrides.FILE_NAME} unreadable: ${e.javaClass.simpleName}")
            null
        }
    }

    /** Whether VLESS is offered ([VlessRules.available]). */
    fun vlessAvailable(context: Context, debug: XrayOverrides? = debugOverrides(context)): Boolean =
        VlessRules.available(subscriptionUrl(context), debug?.source)

    /** The protocol of the tunnel that is up, or on its way up as VLESS; null: none. */
    fun running(): Protocol? {
        val manager = Application.getTunnelManager()
        return when {
            manager.xraySession -> Protocol.VLESS
            manager.primaryTunnelOrNull()?.state == Tunnel.State.UP -> Protocol.WHITELISTS
            else -> null
        }
    }

    /** What the screens show ([VlessRules.shown]); [available]: VLESS is offered ([vlessAvailable]). */
    fun shown(context: Context, available: Boolean): Protocol =
        VlessRules.shown(VlessRules.inEffect(chosen(context), available), running())

    /**
     * Whether the choices kept here may not change now ([VlessRules.choiceLocked]),
     * for the main screen and Settings alike. [connectingHere]: a connect the
     * caller started that the tracker may not show yet (the main screen's own).
     */
    fun locked(connectingHere: Boolean = false): Boolean {
        val state = Application.getTunnelStateTracker().uiState.value.state
        return VlessRules.choiceLocked(
            tunnelUp = running() != null,
            connecting = connectingHere,
            screenIdle = state == TunnelState.Disconnected || state == TunnelState.Failed,
        )
    }

    /**
     * What picking a server does now ([VlessRules.serverChange]). [connectingHere]:
     * a connect the caller started that the tracker may not show yet.
     */
    fun serverChange(connectingHere: Boolean = false): VlessRules.ServerChange {
        val manager = Application.getTunnelManager()
        val state = Application.getTunnelStateTracker().uiState.value.state
        return VlessRules.serverChange(
            running = running(),
            vlessProven = manager.xrayProven,
            connecting = connectingHere || manager.connectBusy,
            screenIdle = state == TunnelState.Disconnected || state == TunnelState.Failed,
        )
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
