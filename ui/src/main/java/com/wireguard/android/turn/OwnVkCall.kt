/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.content.Context
import android.util.Log
import com.wireguard.android.Application
import com.wireguard.android.backend.TurnBackend
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Keeps the signed-in user's own VK call ([VkAccount.OwnCall], native
 * vk_own_call.go) in step with the sign-in. The sign-in starts one at once
 * ([com.wireguard.android.activity.VkLoginActivity]), and every proxy start makes
 * sure of it before choosing its links ([TurnProxyManager]): a call checked under
 * the present sign-in is taken as it is, without asking VK; otherwise native
 * checks the one kept against the account (the same VK user keeps their call)
 * or starts a new one.
 *
 * Failing is no reason not to connect: the start then joins the config's links,
 * and the next start tries again.
 */
object OwnVkCall {
    private const val TAG = "WireGuard/OwnVkCall"

    /** One at a time: the sign-in starts it and a connect right after must not start a second call. */
    private val mutex = Mutex()

    sealed class Result {
        data class Ok(val link: String, val user: String, val created: Boolean) : Result()

        /** [reason]: native's "vk_account_rejected" / "vk_account_banned", null for the rest. */
        data class Failed(val reason: String?, val message: String?) : Result()
    }

    suspend fun ensure(context: Context) = withContext(Dispatchers.IO) {
        mutex.withLock { refresh(context.applicationContext) }
    }

    private suspend fun refresh(context: Context) {
        val account = VkAccount.getInstance(context)
        val cookie = account.cookieHeader() ?: return
        val signIn = VkAccount.signInTag(cookie)
        val known = account.ownCall()
        if (known != null && known.signIn == signIn) return

        // As the browser the user signed in with, as the credential fetch.
        val userAgent = account.userAgent(context).orEmpty()
        val json = try {
            // The backend's construction is what loads the native library.
            Application.getBackend()
            TurnBackend.wgEnsureOwnVkCall(cookie, userAgent, known?.link.orEmpty(), known?.user.orEmpty())
        } catch (e: UnsatisfiedLinkError) {
            // A build whose native library predates the entry point.
            Log.e(TAG, "native own call unavailable", e)
            return
        }
        when (val result = parse(json)) {
            is Result.Ok -> {
                val saved = account.saveOwnCall(VkAccount.OwnCall(result.link, result.user, signIn))
                // The link admits anyone into the call: never in the log.
                Log.i(TAG, "own VK call ${if (result.created) "created" else "kept for this sign-in"}${if (saved) "" else " — not saved"}")
            }
            // The start's own fetch meets the same refusal and asks for a sign-in.
            is Result.Failed -> Log.w(TAG, "own VK call failed (${result.reason ?: "other"}): ${result.message}")
        }
    }

    /** native's JSON answer; anything unreadable is a failure. */
    fun parse(json: String?): Result {
        val obj = try {
            JSONObject(json ?: return Result.Failed(null, "no answer"))
        } catch (_: Exception) {
            return Result.Failed(null, "unreadable answer")
        }
        val link = obj.optString("link")
        if (obj.optString("status") != "ok" || VkLinks.hash(link) == null)
            return Result.Failed(obj.optString("reason").ifEmpty { null }, obj.optString("message").ifEmpty { null })
        return Result.Ok(link, obj.optString("user"), obj.optBoolean("created"))
    }
}
