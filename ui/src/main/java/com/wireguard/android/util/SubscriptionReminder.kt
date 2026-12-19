/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import android.app.AlarmManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.wireguard.android.R
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.util.SubscriptionReminderPolicy.Check
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.time.Instant
import java.time.ZoneId

/**
 * Reminds that the subscription is about to end ([SubscriptionReminderPolicy]),
 * without a server push: one alarm for the next reminder, and the API asked for
 * the current date before anything is shown, so a subscription renewed since the
 * last config refresh is not reminded of. iOS cannot run code at that moment and
 * only says in the text what to do about a renewal.
 *
 * [sync] brings the alarm in line with the stored date. It runs at every start
 * of the process (which covers a reboot, after which no alarm is left:
 * BootShutdownReceiver starts the process), at every change of the date, and
 * when the clock or the time zone moves.
 *
 * Not on a TV: it does not show an app's notifications, and the date is in the
 * header of its main screen.
 */
object SubscriptionReminder {
    private const val TAG = "WireGuard/SubReminder"
    private const val CHANNEL_ID = "subscription_reminder"

    /** 1–5 are the tunnel, its alerts, sharing and the VK sign-in. */
    private const val NOTIFICATION_ID = 6

    /** The chat and not a `start=` link: the bot's own renewal message with its button is at the bottom of it. */
    private const val BOT_URL = "https://t.me/wg_key_bot"

    /**
     * Both direct ways of ApiClient take up to 3 s each. A broadcast may hold the
     * process for 10 s, and a phone in Doze gives an alarm about as long.
     */
    private const val CHECK_TIMEOUT_MS = 8_000L

    /** One at a time: a start of the process for the alarm runs a [sync] next to the alarm itself. */
    private val mutex = Mutex()

    fun sync(context: Context) {
        val app = context.applicationContext
        if (app.isTv()) return
        applicationScope.launch(Dispatchers.IO) {
            try {
                mutex.withLock { schedule(app) }
            } catch (e: Exception) {
                Log.w(TAG, "not scheduled", e)
            }
        }
    }

    private fun schedule(context: Context) {
        val auth = AuthStore.getInstance(context)
        val now = Instant.now()
        val zone = ZoneId.systemDefault()
        val expiresAt = storedDate(auth, now)
        if (!SubscriptionReminderPolicy.shownStillHolds(expiresAt, now, zone))
            NotificationManagerCompat.from(context).cancel(NOTIFICATION_ID)

        val alarms = context.getSystemService(AlarmManager::class.java) ?: return
        val next = SubscriptionReminderPolicy.next(expiresAt, now, zone, auth.getScheduledReminder())
        if (next?.key != auth.getScheduledReminder()) {
            auth.setScheduledReminder(next?.key)
            Log.i(TAG, if (next == null) "nothing to remind of" else "next reminder at ${next.at}")
        }
        if (next == null) {
            alarms.cancel(alarmIntent(context))
            return
        }
        // Inexact: minutes do not matter here, and an exact alarm needs a
        // permission of its own. While idle, because a phone left alone since the
        // morning is in Doze at noon.
        alarms.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, next.at.toEpochMilli(), alarmIntent(context))
    }

    /** The date to remind of; null with the reminder off, without a session or with the subscription over. */
    private fun storedDate(auth: AuthStore, now: Instant): Instant? {
        if (!auth.isSubscriptionReminderEnabled() || !auth.hasAuth()) return null
        return (SubscriptionStatus.of(auth.getSubscriptionExpiresAt(), now) as? SubscriptionStatus.Active)?.until
    }

    private suspend fun onAlarm(context: Context) = mutex.withLock {
        val auth = AuthStore.getInstance(context)
        val zone = ZoneId.systemDefault()
        val stored = storedDate(auth, Instant.now())
        val due = SubscriptionReminderPolicy.next(stored, Instant.now(), zone, auth.getScheduledReminder())
            ?.takeIf { !it.at.isAfter(Instant.now()) }
        if (stored != null && due != null) {
            val check = check(context, auth)
            val show = SubscriptionReminderPolicy.afterCheck(due, stored, check, Instant.now(), zone)
            Log.i(TAG, "${due.daysLeft} days before the end: ${check.javaClass.simpleName}, ${if (show != null) "shown" else "not shown"}")
            // Before it is posted: a process killed in between loses a reminder
            // rather than repeating it at its every start for the rest of the day.
            auth.setScheduledReminder(null)
            if (show != null) post(context, show)
        }
        schedule(context)
    }

    private suspend fun check(context: Context, auth: AuthStore): Check {
        val token = auth.getAccessToken() ?: return Check.NoAnswer
        // Null also while Doze keeps the network from us. A request made then
        // would fail at the API's own address and mark it as unreachable
        // (ApiRoute) for a day, which it is not.
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        if (connectivity?.activeNetwork == null) return Check.NoAnswer
        val request = applicationScope.async(Dispatchers.IO) {
            try {
                val raw = ApiClient.getConfig(token, dnsTunnel = false).subscriptionExpiresAt
                val until = Instant.parse(raw)
                // Only the date: the config itself is the main screen's to apply.
                // Not over a session imported while the request was out.
                if (auth.getAccessToken() == token) auth.saveSubscriptionExpiresAt(raw)
                Check.Until(until)
            } catch (_: ApiClient.UnauthorizedException) {
                Check.Refused
            } catch (e: Exception) {
                // The kind only: a message may name the host.
                Log.i(TAG, "the date was not checked: ${e.javaClass.simpleName}")
                Check.NoAnswer
            }
        }
        return withTimeoutOrNull(CHECK_TIMEOUT_MS) { request.await() } ?: Check.NoAnswer
    }

    private fun post(context: Context, show: SubscriptionReminderPolicy.Show) {
        val nm = context.getSystemService(NotificationManager::class.java) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.wgk_sub_reminder_channel),
                    NotificationManager.IMPORTANCE_DEFAULT,
                )
            )
        }
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val text = context.getString(
            if (show.confirmed) R.string.wgk_sub_reminder_text else R.string.wgk_sub_reminder_text_unconfirmed,
            context.formatSubscriptionDay(show.until),
        )
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_event)
            .setContentTitle(
                context.getString(
                    if (show.daysLeft == 1) R.string.wgk_sub_reminder_title_tomorrow else R.string.wgk_sub_reminder_title_3_days
                )
            )
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setCategory(NotificationCompat.CATEGORY_REMINDER)
            .setAutoCancel(true)
            .setContentIntent(PendingIntent.getActivity(context, 0, GoBackend.launchIntent(context) ?: Intent(), flags))
            .addAction(
                R.drawable.ic_event,
                context.getString(R.string.wgk_sub_reminder_renew),
                PendingIntent.getActivity(context, 0, Intent(Intent.ACTION_VIEW, Uri.parse(BOT_URL)), flags),
            )
            .build()
        // Without the permission nothing is shown; NotificationPrompt asks for it.
        nm.notify(NOTIFICATION_ID, notification)
    }

    /** Whether the system would show the reminder: the app's notifications and this channel are on. */
    fun canShow(context: Context): Boolean {
        val nm = NotificationManagerCompat.from(context)
        if (!nm.areNotificationsEnabled()) return false
        return Build.VERSION.SDK_INT < Build.VERSION_CODES.O ||
            nm.getNotificationChannel(CHANNEL_ID)?.importance != NotificationManager.IMPORTANCE_NONE
    }

    /** The system's screen with this app's notification switches. */
    fun systemSettingsIntent(context: Context): Intent =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
        } else {
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}"))
        }

    private fun alarmIntent(context: Context): PendingIntent = PendingIntent.getBroadcast(
        context, 0, Intent(context, Receiver::class.java).setAction(ACTION_REMIND),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private const val ACTION_REMIND = "com.wireguard.android.action.SUBSCRIPTION_REMINDER"

    /** The alarm, and the clock or the time zone moving: noon is then at another moment. */
    class Receiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_TIME_CHANGED, Intent.ACTION_TIMEZONE_CHANGED -> sync(context)
                ACTION_REMIND -> {
                    val pending = goAsync()
                    val app = context.applicationContext
                    applicationScope.launch(Dispatchers.IO) {
                        try {
                            onAlarm(app)
                        } catch (e: Exception) {
                            Log.w(TAG, "reminder failed", e)
                        } finally {
                            pending.finish()
                        }
                    }
                }
            }
        }
    }
}
