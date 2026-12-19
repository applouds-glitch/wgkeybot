/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import com.wireguard.android.fragment.TunnelState

/**
 * When to ask for the notification permission (Android 13+).
 *
 * Until 2026-12-19 only switching sharing on asked for it, so most phones never
 * showed the alert about a lost connection, and would not have shown the reminder
 * about the subscription ([SubscriptionReminder]). Asked once, at the first real
 * session, for the reason [BatteryPromptPolicy] gives — and not right after that
 * question: two in a row over a first connect is one too many, so the second
 * waits for the next time the app is opened.
 */
internal object NotificationPromptPolicy {
    fun shouldOffer(
        state: TunnelState,
        needsPermission: Boolean,
        granted: Boolean,
        alreadyShown: Boolean,
        batteryAskedNow: Boolean,
    ): Boolean = state == TunnelState.Connected && needsPermission && !granted && !alreadyShown && !batteryAskedNow
}
