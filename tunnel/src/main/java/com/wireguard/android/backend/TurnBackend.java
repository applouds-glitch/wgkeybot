/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import android.net.Network;
import android.net.VpnService;
import androidx.annotation.Nullable;
import android.util.Log;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Native interface for TURN proxy management.
 */
public final class TurnBackend {
    private static final AtomicReference<CompletableFuture<VpnService>> vpnServiceFutureRef = new AtomicReference<>(new CompletableFuture<>());

    // Latch for synchronization: signals that JNI is registered and ready to protect sockets
    private static final AtomicReference<CountDownLatch> vpnServiceLatchRef = new AtomicReference<>(new CountDownLatch(1));

    // Captcha handler: called when automatic captcha solving fails and WebView is
    // needed. Arguments are (redirectUri, visible); visible=false asks for the
    // invisible auto-clicking WebView, true for the full-screen dialog. Native
    // states the mode because the escalation ladder lives on the Go side.
    private static volatile BiFunction<String, Boolean, String> captchaHandler;

    // Captcha cancel handler: called when native tears the proxy down while a
    // captcha may still be on screen. Must not block; it only has to make the
    // in-flight captchaHandler call return.
    private static volatile Runnable captchaCancelHandler;

    // Captcha persona-burn handler: called when VK rejects the device identity the
    // captcha layer presents, so the next attempt runs under a fresh one.
    private static volatile Consumer<String> captchaPersonaBurnHandler;

    // Fatal-failure handler: called once when the native TURN session has failed
    // terminally (every worker gave up), with a short technical reason.
    private static volatile Consumer<String> fatalHandler;

    // Sharing-retired handler: called when the native internet-sharing proxy took
    // itself down (a fatal accept error, or the egress guard catching traffic that
    // would have left outside the tunnel). Without it the Android side only finds
    // out at its next stats poll.
    private static volatile Consumer<String> tetherStoppedHandler;

    // Captcha device-profile provider: supplies a JSON blob of REAL device metrics
    // (screen size, devicePixelRatio, core/memory counts) plus a persisted stable
    // browser fingerprint, so the Go captcha solver presents a believable,
    // consistent device instead of freshly randomized synthetic values.
    private static volatile Supplier<String> captchaDeviceProfileProvider;

    private TurnBackend() {
    }

    /**
     * Registers the VpnService instance and notifies the native layer.
     * @param service The VpnService instance.
     */
    public static void onVpnServiceCreated(@Nullable VpnService service) {
        if (service != null) {
            Log.d(TAG, "onVpnServiceCreated called with service=non-null");
            // 1. First set in JNI so sockets can be protected
            Log.d(TAG, "Calling wgSetVpnService()...");
            wgSetVpnService(service);
            Log.d(TAG, "wgSetVpnService() complete");

            // 2. Count down latch — JNI is ready to protect sockets
            vpnServiceLatchRef.get().countDown();
            Log.d(TAG, "vpnServiceLatchRef.countDown()");

            // 3. Then complete Future for Java code
            CompletableFuture<VpnService> currentFuture = vpnServiceFutureRef.getAndSet(new CompletableFuture<>());
            if (!currentFuture.isDone()) {
                currentFuture.complete(service);
                Log.d(TAG, "VpnService future completed");
            } else {
                // Old future already completed — complete the new one
                CompletableFuture<VpnService> newFuture = vpnServiceFutureRef.get();
                if (!newFuture.isDone()) {
                    newFuture.complete(service);
                    Log.d(TAG, "VpnService future completed (replacement)");
                }
            }
        } else {
            // Service destroyed - reset everything for next cycle
            Log.d(TAG, "VpnService destroyed, resetting future and latch");
            wgSetVpnService(null);
            vpnServiceFutureRef.set(new CompletableFuture<>());
            vpnServiceLatchRef.set(new CountDownLatch(1));  // Recreate latch for next launch
        }
    }

    /**
     * Returns a future that completes when the VpnService is created.
     */
    public static CompletableFuture<VpnService> getVpnServiceFuture() {
        return vpnServiceFutureRef.get();
    }

    /**
     * Waits until the VpnService is registered in JNI and ready to protect sockets.
     * @param timeout Maximum time to wait in milliseconds
     * @return true if successfully registered, false on timeout or interrupt
     */
    public static boolean waitForVpnServiceRegistered(long timeout) {
        try {
            CountDownLatch latch = vpnServiceLatchRef.get();
            boolean success = latch.await(timeout, TimeUnit.MILLISECONDS);
            Log.d(TAG, "waitForVpnServiceRegistered: " + (success ? "SUCCESS" : "TIMEOUT (" + timeout + "ms)"));
            return success;
        } catch (InterruptedException e) {
            Log.e(TAG, "Interrupted while waiting for VpnService registration", e);
            Thread.currentThread().interrupt();  // Restore interrupt flag
            return false;
        }
    }

    // --- Captcha support ---

    /**
     * Callback that receives a captcha redirect URI and must return the success_token.
     * The function is called from a background (Go) thread. It should block until
     * the captcha is solved or return empty string on failure/timeout.
     */

    /**
     * Sets the captcha handler. Call this from Application.onCreate() or similar.
     * @param handler Function that takes (redirect_uri, visible) and returns success_token
     */
    public static void setCaptchaHandler(@Nullable BiFunction<String, Boolean, String> handler) {
        captchaHandler = handler;
        Log.d(TAG, "Captcha handler " + (handler != null ? "registered" : "cleared"));
    }

    /**
     * Sets the handler that aborts a captcha in progress. Invoked from a native
     * thread when the proxy stops or restarts, so the blocking captcha handler
     * returns instead of holding its worker (and the native captcha mutex) for
     * the full solve timeout.
     * @param handler Runnable that dismisses any captcha UI, or null to clear
     */
    public static void setCaptchaCancelHandler(@Nullable Runnable handler) {
        captchaCancelHandler = handler;
        Log.d(TAG, "Captcha cancel handler " + (handler != null ? "registered" : "cleared"));
    }

    /**
     * Sets the handler that retires the current captcha device persona. Invoked
     * from a native thread when VK rate-limits the session, returns a BOT verdict,
     * or the whole solve ladder fails. Must not block.
     * @param handler Consumer of a short technical reason, or null to clear
     */
    public static void setCaptchaPersonaBurnHandler(@Nullable Consumer<String> handler) {
        captchaPersonaBurnHandler = handler;
        Log.d(TAG, "Captcha persona-burn handler " + (handler != null ? "registered" : "cleared"));
    }

    /**
     * Sets the handler invoked when the native TURN session fails terminally.
     * @param handler Consumer of a short technical reason, or null to clear
     */
    public static void setFatalHandler(@Nullable Consumer<String> handler) {
        fatalHandler = handler;
        Log.d(TAG, "TURN fatal handler " + (handler != null ? "registered" : "cleared"));
    }

    /**
     * Sets the handler invoked when the native sharing proxy retires itself.
     * @param handler Consumer of a short technical reason, or null to clear
     */
    public static void setTetherStoppedHandler(@Nullable Consumer<String> handler) {
        tetherStoppedHandler = handler;
        Log.d(TAG, "Tether stopped handler " + (handler != null ? "registered" : "cleared"));
    }

    /**
     * Registers the captcha device-profile provider. Call once from
     * Application.onCreate(). The provider must return a JSON string with real
     * device metrics and a persisted browser_fp; it is invoked from a background
     * (Go) thread during captcha solving.
     * @param provider Supplier returning the device-profile JSON, or null to clear
     */
    public static void setCaptchaDeviceProfileProvider(@Nullable Supplier<String> provider) {
        captchaDeviceProfileProvider = provider;
        Log.d(TAG, "Captcha device-profile provider " + (provider != null ? "registered" : "cleared"));
    }

    /**
     * Called from JNI (Go thread) to obtain the captcha device profile.
     * @return device-profile JSON string, or empty string if no provider is set
     */
    @SuppressWarnings("unused") // Called from native code
    public static String getCaptchaDeviceProfile() {
        Supplier<String> provider = captchaDeviceProfileProvider;
        if (provider == null) {
            return "";
        }
        try {
            String result = provider.get();
            return result != null ? result : "";
        } catch (Exception e) {
            Log.e(TAG, "Captcha device-profile provider threw exception", e);
            return "";
        }
    }

    /**
     * Called from JNI (Go thread) when VK API requires captcha.
     * Blocks the calling thread until captcha is solved.
     * @param redirectUri The VK captcha page URL to show in WebView
     * @param visible false for the invisible auto-clicking WebView, true for the
     *                full-screen dialog. Chosen by native, not inferred here.
     * @return success_token string, or empty string on failure
     */
    @SuppressWarnings("unused") // Called from native code
    public static String onCaptchaRequired(String redirectUri, boolean visible) {
        Log.d(TAG, "onCaptchaRequired called, visible=" + visible + ", URI length=" + (redirectUri != null ? redirectUri.length() : 0));
        BiFunction<String, Boolean, String> handler = captchaHandler;
        if (handler == null) {
            Log.e(TAG, "No captcha handler registered!");
            return "";
        }
        try {
            String result = handler.apply(redirectUri, visible);
            Log.d(TAG, "Captcha handler returned: " + (result != null && !result.isEmpty() ? "token" : "empty"));
            return result != null ? result : "";
        } catch (Exception e) {
            Log.e(TAG, "Captcha handler threw exception", e);
            return "";
        }
    }

    /**
     * Called from JNI (native thread) to abort a captcha that is still on screen
     * because the proxy is stopping. Must return promptly — the caller is the
     * stop path, not the captcha's own worker.
     */
    @SuppressWarnings("unused") // Called from native code
    public static void onCaptchaCancel() {
        Runnable handler = captchaCancelHandler;
        if (handler == null) {
            return;
        }
        try {
            handler.run();
        } catch (Exception e) {
            Log.e(TAG, "Captcha cancel handler threw exception", e);
        }
    }

    /**
     * Called from JNI (native thread) when VK rejected the device identity the
     * captcha layer is presenting. Must return promptly.
     * @param reason Short technical reason, e.g. "solve ladder exhausted"
     */
    @SuppressWarnings("unused") // Called from native code
    public static void onCaptchaPersonaBurn(String reason) {
        Log.d(TAG, "onCaptchaPersonaBurn: " + reason);
        Consumer<String> handler = captchaPersonaBurnHandler;
        if (handler == null) {
            return;
        }
        try {
            handler.accept(reason != null ? reason : "");
        } catch (Exception e) {
            Log.e(TAG, "Captcha persona-burn handler threw exception", e);
        }
    }

    /**
     * Called from JNI (Go thread) when the TURN session failed terminally: every
     * worker gave up, so no retry will restore the tunnel. Must not block.
     * @param reason Short technical reason, e.g. "captcha unsolved"
     */
    @SuppressWarnings("unused") // Called from native code
    public static void onTurnFatal(String reason) {
        Log.e(TAG, "onTurnFatal: " + reason);
        Consumer<String> handler = fatalHandler;
        if (handler == null) {
            Log.e(TAG, "No TURN fatal handler registered!");
            return;
        }
        try {
            handler.accept(reason != null ? reason : "");
        } catch (Exception e) {
            Log.e(TAG, "TURN fatal handler threw exception", e);
        }
    }

    /**
     * Called from JNI (Go thread) when the internet-sharing proxy took itself
     * down: a fatal accept error, or the egress guard catching traffic that would
     * have left outside the tunnel. The access point is still up at this point and
     * has to come down too. Must not block.
     * @param reason Short technical reason, e.g. "egress leak"
     */
    @SuppressWarnings("unused") // Called from native code
    public static void onTetherStopped(String reason) {
        Log.w(TAG, "onTetherStopped: " + reason);
        Consumer<String> handler = tetherStoppedHandler;
        if (handler == null) {
            // Not an error: sharing is an optional feature and the Android side
            // still notices at its next stats poll, only later.
            Log.d(TAG, "No tether stopped handler registered");
            return;
        }
        try {
            handler.accept(reason != null ? reason : "");
        } catch (Exception e) {
            Log.e(TAG, "Tether stopped handler threw exception", e);
        }
    }

    // --- End captcha support ---

    public static native void wgSetVpnService(@Nullable VpnService service);

    public static native int wgTurnProxyStart(
            String peerAddr,
            String vklink,
            String mode,
            int n,
            int useUdp,
            String listenAddr,
            String turnIp,
            int turnPort,
            String peerType,
            int streamsPerCred,
            int watchdogTimeout,
            String wrapKey,
            @Nullable String extraRelays
    );
    public static native void wgTurnProxyStop();

    /**
     * Names the app's private directory where native keeps what has to outlive
     * the process: the relays it rested from a server's traffic (relay_rest_store.go)
     * and the TURN credentials VK handed out, good for hours (turn_creds_store.go).
     * Once, before the first {@link #wgTurnProxyStart}; until then nothing is kept.
     */
    public static native void wgSetStateDir(String dir);

    /**
     * The signed-in VK session for TURN credentials, as a Cookie header
     * ("remixsid=…; p=…"), or "" when nobody is signed in. VK refuses anonymous
     * joins to calls since 2026-12-02; native then joins as this user
     * (vk_account.go). Set before every {@link #wgTurnProxyStart}; a session VK
     * no longer accepts makes the start return -6. {@code userAgent}: the
     * WebView's the user signed in with, which native presents on every request
     * as this user; "" keeps the captcha persona's.
     */
    public static native void wgSetVkAccount(String cookieHeader, String userAgent);

    /**
     * Names where the next start's TURN credentials come from: {@code "server"}
     * — our server's /api/v1/turn-creds, which mints them from VK accounts of its
     * own (native server_creds.go) — with the app's access token and version
     * (X-App-Version), or anything else for VK: the anonymous flow, then the
     * account {@link #wgSetVkAccount} names. Set before every start; a start on
     * the server's credentials returns -8 when the server refuses the session,
     * -9 when it gave none and -10 when it could not be reached at all.
     */
    public static native void wgSetCredsSource(String source, String accessToken, String appVersion);

    /**
     * The own VK call of the user signed in with {@code cookieHeader} from a
     * WebView with {@code userAgent}, as {@link #wgSetVkAccount}
     * (native vk_own_call.go): {@code knownLink}/{@code knownUser}, the call the
     * app keeps, when it is that VK user's, otherwise a new one started with
     * calls.start. Returns JSON {@code {status, link, user, created, message,
     * reason}}. Like {@link #wgTurnCheckVKLink}, independent of the proxy and
     * blocking for up to ~45 s: never on the main thread, and the library must
     * be loaded (GoBackend) before the first call.
     */
    @Nullable
    public static native String wgEnsureOwnVkCall(String cookieHeader, String userAgent, String knownLink, String knownUser);

    /**
     * GETs {@code url} from our API through the DNS tunnel (native
     * dnstun_side.go): for a whitelist that leaves the phone nothing but the
     * operator's resolvers. {@code configJson} is {@code {domains, key, method,
     * resolvers, forward, ticket_file, transport, timeout_ms}}. Without domains
     * the built-in server is taken (domain, key and method kept masked in
     * dnstun/builtin.go), and the built-in resolvers always follow the given
     * ones, which are the current network's DNS servers; ticket_file is a path in the app's
     * private files where the TLS session tickets are kept, so that the first
     * request after a restart resumes instead of a full handshake (about 3.4 KB
     * less down the tunnel; omit it to keep them in memory only), and
     * transport "udp", "tcp" (DNS over TCP to the resolvers) or, omitted,
     * both at once, the first to get a session kept. {@code
     * headersJson} is a JSON object of request headers (the API wants
     * X-App-Version, and Authorization for a session), or "" for none.
     * Returns JSON {@code {status, code, body, transport, reason, message}},
     * reason being "config", "no_session" or "request"; neither the message
     * nor the log names the URL, which may carry the config token. The tunnel
     * is raised on demand and kept 30 s for a follow-up request. Blocking for
     * up to timeout_ms, or ~3.5 minutes without it: never on the main thread,
     * and the library must be loaded (GoBackend) before the first call.
     */
    @Nullable
    public static native String wgDnsTunnelGet(String configJson, String url, String headersJson);

    /** Takes the DNS tunnel down at once instead of after its 30 s grace. */
    public static native void wgDnsTunnelClose();

    /**
     * The host name of our API's mirror (the same server behind a CDN), kept
     * masked in the library beside the built-in DNS tunnel so that the source
     * does not name it; "" when none is built in. The library must be loaded
     * (GoBackend) before the call.
     */
    @Nullable
    public static native String wgApiMirrorHost();

    /** {@link #wgDnsTransportStart}: started; the tunnel comes up behind it. */
    public static final int DNS_TRANSPORT_OK = 0;
    /** {@link #wgDnsTransportStart}: the config has no TURN proxy server or no WRAP key. */
    public static final int DNS_TRANSPORT_BAD_CONFIG = -1;
    /** {@link #wgDnsTransportStart}: WireGuard's local port is taken. */
    public static final int DNS_TRANSPORT_LISTEN = -2;
    /** {@link #wgDnsTransportStart}: this build has no gate built in. */
    public static final int DNS_TRANSPORT_NO_GATE = -3;

    /**
     * Starts the reserve connection (native dnstun_transport.go): WireGuard
     * through the DNS tunnel and our gate to the config's TURN proxy server,
     * with no VK relay, credential or account involved. {@code configJson} is
     * {@code {local_port, peer, wrap_key, transport}}: WireGuard's endpoint
     * 127.0.0.1:local_port, as for the TURN proxy; peer the config's
     * {@code #@wgt:IPPort}; transport "udp", "tcp" or "auto" for the queries to
     * the resolvers, which are the current network's (wgSetNetwork) and then
     * the built-in ones. Returns once the port is bound — one of the
     * DNS_TRANSPORT_* codes —, and keeps a stream up behind it until
     * {@link #wgDnsTransportStop}: a new network replaces it at once.
     */
    public static native int wgDnsTransportStart(String configJson);

    public static native void wgDnsTransportStop();

    /** Replaces the reserve connection's stream with a new tunnel session. */
    public static native void wgDnsTransportRestart();

    /**
     * The reserve connection as JSON: {@code {running, state, since_ms, via,
     * last_error, sessions, up_bytes, down_bytes}}, state being "raising",
     * "up", "waiting_network" or "backoff".
     */
    @Nullable
    public static native String wgDnsTransportStatus();

    /** {@link #wgXrayStart}: Xray is running on the TUN. */
    public static final int XRAY_OK = 0;
    /** {@link #wgXrayStart}: Xray-core refused the config. */
    public static final int XRAY_CONFIG_REJECTED = -1;
    /** {@link #wgXrayStart}: an instance is running already; {@link #wgXrayStop} it first. */
    public static final int XRAY_ALREADY_RUNNING = -2;
    /** {@link #wgXrayStart}: the config was taken, but the instance did not start. */
    public static final int XRAY_START_FAILED = -3;

    /**
     * VLESS (the app's Xray-core mode): turns a Happ-style JSON
     * subscription into a config Xray-core can run on our TUN (native, pure: no
     * network, no state). {@code subscriptionBody} is the provider's answer — a
     * JSON array of complete Xray configs, or one config object; {@code index}
     * picks one of them; {@code optionsJson} is {@code {"mtu":…,"log_level":…}}.
     * Native puts a {@code tun} inbound in place of the provider's inbounds,
     * strips api/metrics and sets the logging. Returns JSON {@code {error, count,
     * index, remarks: [names], config}}, config being the runnable Xray JSON as a
     * string; on failure error is non-empty and config "". The error never holds
     * the payload — the body carries UUIDs and keys.
     */
    @Nullable
    public static native String wgXrayPrepare(String subscriptionBody, int index, String optionsJson);

    /**
     * Starts Xray-core on the TUN {@code tunFd} with {@code configJson} (Prepare's
     * {@code config}); {@code optionsJson} is {@code {"asset_dir":…,"log_level":…}},
     * asset_dir holding geoip.dat/geosite.dat if the config's routing needs them.
     * Native takes ownership of {@code tunFd} on every return path: pass
     * {@link android.os.ParcelFileDescriptor#detachFd()}. Xray's own sockets are
     * protected and bound like the TURN proxy's ({@link #wgSetVpnService},
     * {@link #wgSetNetwork}), so the VpnService must be registered first
     * ({@link #waitForVpnServiceRegistered}). Returns one of the XRAY_* codes.
     */
    public static native int wgXrayStart(int tunFd, String configJson, String optionsJson);

    /** Stops the Xray instance; blocks until it is gone. Idempotent. */
    public static native void wgXrayStop();

    /**
     * The Xray instance as JSON: {@code {running, since_ms, up_bytes, down_bytes,
     * last_error, version}}. Cheap: may be polled once a second.
     */
    @Nullable
    public static native String wgXrayStatus();

    /**
     * The user has just unlocked the device: every native stream asks its relay
     * whether its allocation survived the pause and listens for a probe's echo,
     * so a stream whose NAT mapping died in the pause is recycled in about a
     * round trip instead of ninety seconds later. Cheap and self-throttled on
     * the native side (a stream heard within 5s or probed within 30s is left
     * alone); a no-op while no proxy is running.
     */
    public static native void wgTurnProxyWake();

    /**
     * Battery economy for an idle tunnel: while {@code on}, and only while the
     * relays are reached over TCP, the native keepalive grid is 50 s instead of
     * 25 s, so a cellular radio is woken half as often. The caller passes
     * {@code true} while the screen is off and the user has left the setting on.
     * May be called with no proxy running; the value keeps for the next one.
     */
    public static native void wgTurnProxySetEconomy(boolean on);

    /**
     * How long the tunnel's config has looked to be in use on another device
     * at the same time, in seconds; 0 if it has not or no tunnel is up. Read
     * off WireGuard's own handshake lines: the server answers a handshake at
     * once and goes quiet again within seconds, over and over, while the
     * relays are fine.
     */
    public static native int wgPeerConflictSeconds();

    /**
     * Re-points the native socket binding at the current physical network.
     *
     * The only writer of that binding: neither {@link #wgTurnProxyStart} nor
     * {@link #wgTurnProxyStop} touches it. They used to, and a start that spent
     * minutes in its retry loop kept re-stamping the handle it was handed when
     * the loop began — so a WiFi↔cellular handover mid-start put the dialer back
     * on the network that had just died, and every dial after it bound to a dead
     * Network, failed, and left the socket protected but unbound.
     *
     * The {@link Network} is passed as the object, not looked up from the handle:
     * resolving a handle cost native a getAllNetworks() scan under the lock that
     * every socket-protecting worker contends for, and it failed outright for a
     * network that disappeared between the monitor seeing it and this call.
     * {@code networkHandle} is carried alongside only to dedupe and to name the
     * network in the native log; callers pass the handle of {@code network}, or 0.
     *
     * {@code dnsServers} — comma-separated, possibly empty — moves with it, because
     * the resolver has to follow the network for the same reason the binding does.
     * It used to be read inside {@link #wgTurnProxyStart} from that call's own
     * network, so after a handover the resolver kept the dead network's servers at
     * the head of its list until the proxy restarted.
     *
     * Callers push the undebounced monitor path here unconditionally — native owns
     * the comparison. A null {@code network} means no physical path is available;
     * sockets then stay protected but unbound, which leaves them on the system
     * default route.
     *
     * {@code relayTransport} is one of the {@code RELAY_TRANSPORT_*} values: how the
     * TURN relays are reached over this network. It travels with the network because
     * it is a property of it — on Rostelecom's mobile network UDP to the relays
     * carries no session and TCP does — and native reads it on every dial, so a
     * session that moves to such a network redials over TCP at once.
     */
    public static native void wgSetNetwork(@Nullable Network network, long networkHandle, String dnsServers, int relayTransport);

    /** Relay transport as the tunnel config says ({@code #@wgt:UseUDP}). */
    public static final int RELAY_TRANSPORT_AS_CONFIGURED = 0;
    public static final int RELAY_TRANSPORT_UDP = 1;
    public static final int RELAY_TRANSPORT_TCP = 2;

    /**
     * Forgets every cached TURN credential, so the next proxy start fetches a new
     * VK identity. One VK request, so a potential captcha: the background
     * watchdog's second rebuild is the only caller.
     */
    public static native void wgTurnDropCredentials();

    /**
     * How many TURN streams are carrying the tunnel right now, or -1 when no
     * proxy is running. For the screen: a drop and the reconnect after it are
     * known here at once, while WireGuard's handshake takes minutes to go stale.
     */
    public static native int wgTurnReadyStreams();

    /**
     * How long, in whole seconds, the path to the relays over the transport in use
     * has been silent while the phone's network is up: a dark the streams found and
     * still hold, or stalled sockets with no relay heard — 0 when it is not silent,
     * -1 when no proxy is running. For the screen: Android can keep a network
     * CONNECTED and VALIDATED for minutes while no relay answers over it, and that
     * is the network, not the tunnel.
     */
    public static native int wgTurnPathSilentSeconds();

    /** {@link #wgTurnCheckVKLink}: the call is live and hands out TURN credentials. */
    public static final int LINK_CHECK_OK = 0;
    /** {@link #wgTurnCheckVKLink}: VK could not be reached or asked to come back later. */
    public static final int LINK_CHECK_TEMPORARY = -1;
    /** {@link #wgTurnCheckVKLink}: the call refuses anonymous joins (the start's -2). */
    public static final int LINK_CHECK_REQUIRES_AUTH = -2;
    /** {@link #wgTurnCheckVKLink}: VK's captcha gate stood in the way; the link itself got no verdict. */
    public static final int LINK_CHECK_CAPTCHA = -3;
    /** {@link #wgTurnCheckVKLink}: the call has ended or the link is wrong (the start's -4). */
    public static final int LINK_CHECK_UNAVAILABLE = -4;
    /** {@link #wgTurnCheckVKLink}: VK refused the request with an error the check does not classify. */
    public static final int LINK_CHECK_REFUSED = -5;

    /**
     * Asks VK whether a call link (or a bare join hash) still admits anonymous
     * participants, through the same captcha-free flow a credential fetch starts
     * with, and returns one of the {@code LINK_CHECK_*} codes. Never opens a
     * captcha. Independent of the proxy, so it may run with the tunnel up or
     * down; blocking for up to ~45 s, so never on the main thread. The library
     * must be loaded (GoBackend) before the first call.
     */
    public static native int wgTurnCheckVKLink(String link);

    /**
     * Starts the internet-sharing proxy on the access point interface.
     *
     * {@code tunnelAddrs} is the tunnel's own Interface.Address list (comma
     * separated, prefixes allowed). Every upstream socket's local address is
     * checked against it: that is what proves a tethered client's traffic really
     * left through the tunnel, so sharing refuses to start without it.
     *
     * {@code routingDir} is a directory holding a Happ routing profile
     * ({@code profile.json}) and the {@code geosite.dat} / {@code geoip.dat} it
     * references, or empty to route every tethered connection through the
     * tunnel. With a profile, destinations it lists as direct leave over the
     * physical network and destinations it blocks are refused.
     *
     * {@code directDns} (comma separated, optional port) replaces the profile's
     * own domestic resolver for names the profile routes direct; empty keeps
     * the profile's.
     *
     * Returns 0 on success, -2 when the whole port range is busy, -3 when
     * protect() refused the listening socket, -4 when the egress guard could not
     * be built — no usable tunnel address, or a bindIp that is not an IP — and
     * -5 when the routing profile could not be loaded (nothing is listening in
     * that case; call again with an empty {@code routingDir} to share without it).
     */
    public static native int wgTetherStart(String bindIp, int port, String dnsServers, String tunnelAddrs, String routingDir, String directDns);

    public static native void wgTetherStop();

    /** Returns {"port":…,"clients":…,"conns":…,"up":…,"down":…,"routing":…} as JSON. */
    public static native String wgTetherStats();

    private static final String TAG = "WireGuard/TurnBackend";
}
