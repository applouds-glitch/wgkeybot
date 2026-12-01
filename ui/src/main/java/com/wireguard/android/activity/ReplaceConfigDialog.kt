/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.activity

import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.wireguard.android.Application
import com.wireguard.android.R
import com.wireguard.android.model.TunnelManager
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

/**
 * Asks before a link replaces the config that is already in the app.
 *
 * A link is the one way a config arrives without the user typing anything: any
 * app or web page can open wgkeybot://config, and its offline form carries a
 * whole config, server included, with nothing to vouch for where it came from.
 * Applied at once, it also moved a running tunnel onto that server. With no
 * config in the app there is nothing to lose, and the bot's first-run button
 * goes straight through as before; a token typed on the main screen is the
 * user's own act and is not asked about either.
 *
 * Returns true when the import may go on. The dialog is dismissed with the
 * caller's coroutine, so a recreated activity leaves no window behind.
 */
internal suspend fun AppCompatActivity.confirmConfigReplacement(): Boolean {
    val hasConfig = Application.getTunnelManager().getTunnels()
        .any { it.name == TunnelManager.PRIMARY_TUNNEL_NAME }
    if (!hasConfig) return true
    return suspendCancellableCoroutine { continuation ->
        val dialog = MaterialAlertDialogBuilder(this)
            .setTitle(R.string.wgk_replace_config_title)
            .setMessage(R.string.wgk_replace_config_message)
            .setPositiveButton(R.string.wgk_replace_config_confirm) { _, _ ->
                if (continuation.isActive) continuation.resume(true)
            }
            .setNegativeButton(R.string.cancel) { _, _ ->
                if (continuation.isActive) continuation.resume(false)
            }
            // Back, or a tap outside the dialog.
            .setOnCancelListener { if (continuation.isActive) continuation.resume(false) }
            .show()
        continuation.invokeOnCancellation { dialog.dismiss() }
    }
}
