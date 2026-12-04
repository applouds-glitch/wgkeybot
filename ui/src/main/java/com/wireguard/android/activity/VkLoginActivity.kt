/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.activity

import android.annotation.SuppressLint
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.NotificationCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.isVisible
import androidx.core.view.updatePadding
import com.wireguard.android.R
import com.wireguard.android.captcha.CaptchaNetworkBinding
import com.wireguard.android.databinding.VkLoginActivityBinding
import com.wireguard.android.turn.OwnVkCall
import com.wireguard.android.turn.TurnProxyManager
import com.wireguard.android.turn.TurnStartFatal
import com.wireguard.android.turn.VkAccount
import com.wireguard.android.util.LocaleGuard
import com.wireguard.android.util.applicationScope
import com.wireguard.android.util.localeWrapped
import com.wireguard.android.util.lockPortraitOnPhone
import kotlinx.coroutines.launch

/**
 * Sign-in to VK for TURN credentials as a signed-in user ([VkAccount]): VK's own
 * page in a WebView, so the password, a code from SMS or the VK app, a captcha
 * — whatever VK asks — is between the user and VK. The app only watches the
 * WebView's cookie store and takes the session cookies once both are there
 * (they are HttpOnly, so the cookie store, not the page, is where they show).
 *
 * The WebView's cookie store is the app's only one, and the captcha WebView
 * shares it, so it is emptied before the page loads (another account's half-done
 * sign-in must not finish this one) and again when the screen closes: the
 * session lives in [VkAccount], encrypted, and nowhere else. The page's storage
 * goes with it.
 *
 * Ends with RESULT_OK once the session is kept. Opened for the tile, the widget
 * or the sign-in notification ([EXTRA_CONNECT_AFTER]), it also brings the tunnel
 * up — the connect the user asked for in the first place.
 */
class VkLoginActivity : AppCompatActivity() {

    override fun attachBaseContext(newBase: Context) = super.attachBaseContext(newBase.localeWrapped())

    private lateinit var binding: VkLoginActivityBinding
    private val handler = Handler(Looper.getMainLooper())
    private var done = false
    private var pageFocused = false
    private var didBindNetwork = false

    private val poll = object : Runnable {
        override fun run() {
            harvest()
            if (!done) handler.postDelayed(this, POLL_MS)
        }
    }

    @SuppressLint("SetJavaScriptEnabled") // VK's sign-in is a script; the page is VK's own, over https
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        cancelNotification(this)
        lockPortraitOnPhone()
        enableEdgeToEdge()
        binding = VkLoginActivityBinding.inflate(layoutInflater)
        setContentView(binding.root)
        applyInsets()
        binding.wgkVkLoginToolbar.setNavigationOnClickListener { finish() }

        // Out from under the tunnel, as the captcha: VK sees the sign-in from the
        // address the requests made as the user come from (native dials on the
        // network TURN is on), not from the VPN server's.
        didBindNetwork = CaptchaNetworkBinding.bind(this)

        val web = binding.wgkVkLoginWeb
        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        val cookies = CookieManager.getInstance()
        cookies.setAcceptCookie(true)
        // VK ID signs in across id.vk.ru, login.vk.ru and vk.ru.
        cookies.setAcceptThirdPartyCookies(web, true)
        web.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                // "Sign in with the VK app" and the like leave the WebView, and
                // the session would never come back to it: stay on the web pages.
                val scheme = request.url.scheme?.lowercase()
                return scheme != "https" && scheme != "http"
            }

            override fun onPageFinished(view: WebView, url: String?) {
                binding.wgkVkLoginProgress.isVisible = false
                // On a TV the remote starts on the toolbar's back arrow; the page
                // is what it is here for. Once, so a later page does not pull focus
                // out of a field the user has moved to. A no-op in touch mode.
                if (!pageFocused) {
                    pageFocused = true
                    view.requestFocus()
                }
                harvest()
            }
        }

        // A recreation keeps nothing of the page: start the sign-in over.
        clearWebState {
            if (!isDestroyed) web.loadUrl(START_URL)
        }
        handler.postDelayed(poll, POLL_MS)
    }

    private fun applyInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(binding.wgkVkLoginRoot) { _, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime()
            )
            // The keyboard counts: the page's fields sit low on a phone.
            binding.wgkVkLoginToolbar.updatePadding(top = bars.top)
            binding.root.updatePadding(left = bars.left, right = bars.right, bottom = bars.bottom)
            WindowInsetsCompat.CONSUMED
        }
    }

    private fun harvest() {
        if (done) return
        // Only once VK has sent the page back to the site: the cookies can turn
        // up while the sign-in is still on id.vk.ru or login.vk.ru (a code to
        // confirm, a frozen-account notice), and a session taken there was
        // suspect on 2026-12-02 — VK minted a token for it, then answered
        // "User was deleted or banned" to the first call.
        val host = binding.wgkVkLoginWeb.url?.let { Uri.parse(it).host?.lowercase() }
        if (host !in SITE_HOSTS) return
        val cm = CookieManager.getInstance()
        val header = VkAccount.cookieHeaderFrom(
            siteCookies = SITE_URLS.map { cm.getCookie(it) },
            loginCookies = LOGIN_URLS.map { cm.getCookie(it) },
        ) ?: return
        done = true
        handler.removeCallbacks(poll)
        // The browser VK saw this sign-in from: native goes on as it (VkAccount.userAgent).
        VkAccount.getInstance(this).noteSignInUserAgent(binding.wgkVkLoginWeb.settings.userAgentString)
        if (!VkAccount.getInstance(this).save(header)) {
            binding.wgkVkLoginStatus.setText(R.string.wgk_vk_login_store_failed)
            return
        }
        Toast.makeText(this, R.string.wgk_vk_login_done, Toast.LENGTH_SHORT).show()
        // The user's own VK call, at once: a connect right after waits for it
        // rather than starting a second one (OwnVkCall).
        val app = applicationContext
        applicationScope.launch { OwnVkCall.ensure(app) }
        if (intent.getBooleanExtra(EXTRA_CONNECT_AFTER, false)) {
            // Through the toggle activity: it hosts the VPN consent dialog if
            // another VPN took it in between, and brings the tunnel up only.
            startActivity(TunnelToggleActivity.upIntent(this))
        }
        setResult(RESULT_OK)
        finish()
    }

    override fun onDestroy() {
        handler.removeCallbacks(poll)
        binding.wgkVkLoginWeb.apply {
            stopLoading()
            destroy()
        }
        clearWebState()
        if (didBindNetwork) {
            didBindNetwork = false
            CaptchaNetworkBinding.release(this)
        }
        // A WebView can put the system locale over the app's (LocaleGuard).
        LocaleGuard.restore(this)
        super.onDestroy()
    }

    /** Empties the cookie store and the pages' storage; [then] runs once the cookies are gone. */
    private fun clearWebState(then: () -> Unit = {}) {
        WebStorage.getInstance().deleteAllData()
        val cm = CookieManager.getInstance()
        cm.removeAllCookies {
            cm.flush()
            then()
        }
    }

    companion object {
        private const val TAG = "WireGuard/VkLogin"
        private const val EXTRA_CONNECT_AFTER = "connect_after"
        // Own id: 2 is the connection alert, 3 the peer conflict and sharing, 4 sharing stopped.
        private const val NOTIFICATION_ID = 5
        private const val ALERT_CHANNEL_ID = "vpn_alerts" // TunnelManager's alert channel
        private const val START_URL = "https://vk.ru/"
        private const val POLL_MS = 1500L
        private val SITE_URLS = listOf("https://vk.ru", "https://vk.com")
        private val SITE_HOSTS = setOf("vk.ru", "m.vk.ru", "vk.com", "m.vk.com")
        private val LOGIN_URLS = listOf("https://login.vk.ru", "https://login.vk.com")

        /** The sign-in; with [connectAfter] the tunnel comes up once it is done. */
        fun intent(context: Context, connectAfter: Boolean): Intent =
            Intent(context, VkLoginActivity::class.java).putExtra(EXTRA_CONNECT_AFTER, connectAfter)

        /** The start failure that means "VK wants an account", if [e] is one. */
        fun authFailure(e: Throwable): TurnStartFatal? = generateSequence(e) { it.cause }
            .filterIsInstance<TurnStartFatal>()
            .firstOrNull { it.code == TurnProxyManager.START_CALL_REQUIRES_AUTH }

        /**
         * A connect from the tile, the widget or the toggle activity failed. If VK
         * wants an account, asks for the sign-in and returns true: a notification
         * that opens it, and the sign-in itself through [open]. By the time the
         * failure comes the tap has been handled, and Android may refuse to open a
         * screen for an app in the background (silently, from Android 10 on), so
         * the notification is what is sure to stay; the sign-in takes it away once
         * it opens. The next tap does not get this far: [VkAccount.shouldSignInFirst].
         */
        fun offerAfterFailure(context: Context, e: Throwable, open: (Intent) -> Unit): Boolean {
            val failure = authFailure(e) ?: return false
            notifySignInNeeded(context, failure)
            try {
                open(intent(context, connectAfter = true))
            } catch (t: Throwable) {
                Log.w(TAG, "Could not open the VK sign-in: $t")
            }
            return true
        }

        private fun notifySignInNeeded(context: Context, failure: TurnStartFatal) {
            try {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    nm.createNotificationChannel(
                        NotificationChannel(
                            ALERT_CHANNEL_ID,
                            context.getString(R.string.vpn_alert_channel_name),
                            NotificationManager.IMPORTANCE_DEFAULT,
                        )
                    )
                }
                val text = context.getString(
                    when {
                        failure.accountBanned -> R.string.wgk_vk_auth_banned_notify
                        failure.accountRejected -> R.string.wgk_vk_auth_rejected_notify
                        else -> R.string.wgk_vk_auth_needed_notify
                    }
                )
                val open = PendingIntent.getActivity(
                    context, NOTIFICATION_ID,
                    intent(context, connectAfter = true).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                val notification = NotificationCompat.Builder(context, ALERT_CHANNEL_ID)
                    .setSmallIcon(android.R.drawable.stat_sys_warning)
                    .setContentTitle(context.getString(R.string.wgk_vk_auth_needed_title))
                    .setContentText(text)
                    .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                    .setAutoCancel(true)
                    .setContentIntent(open)
                    .build()
                nm.notify(NOTIFICATION_ID, notification)
            } catch (t: Throwable) {
                Log.w(TAG, "Failed to post the VK sign-in notification: $t")
            }
        }

        private fun cancelNotification(context: Context) {
            try {
                (context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager)?.cancel(NOTIFICATION_ID)
            } catch (t: Throwable) {
                Log.w(TAG, "Failed to cancel the VK sign-in notification: $t")
            }
        }
    }
}
