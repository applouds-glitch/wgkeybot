/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.system.OsConstants;
import android.util.Log;

import com.wireguard.android.backend.BackendException.Reason;
import com.wireguard.android.backend.Tunnel.State;
import com.wireguard.android.util.SharedLibraryLoader;
import com.wireguard.config.Config;
import com.wireguard.config.InetEndpoint;
import com.wireguard.config.InetNetwork;
import com.wireguard.config.Peer;
import com.wireguard.crypto.Key;
import com.wireguard.crypto.KeyFormatException;
import com.wireguard.util.NonNullForAll;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;

import java.net.InetAddress;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

import androidx.annotation.Nullable;
import androidx.collection.ArraySet;
import androidx.core.app.NotificationCompat;

@NonNullForAll
public final class GoBackend implements Backend {
    private static final int DNS_RESOLUTION_RETRIES = 10;
    private static final String TAG = "WireGuard/GoBackend";
    private static final String VPN_CHANNEL_ID = "vpn_running";
    private static final int VPN_NOTIFICATION_ID = 1;

    @Nullable private static AlwaysOnCallback alwaysOnCallback;
    @Nullable private static RevokeCallback revokeCallback;

    private static final AtomicReference<CompletableFuture<VpnService>> vpnServiceRef =
            new AtomicReference<>(new CompletableFuture<>());

    private final Context context;
    @Nullable private Config currentConfig;
    @Nullable private Tunnel currentTunnel;
    private int currentTunnelHandle = -1;

    public GoBackend(final Context context) {
        SharedLibraryLoader.loadSharedLibrary(context, "wg-go");
        this.context = context;
    }

    public static void setAlwaysOnCallback(final AlwaysOnCallback cb) {
        alwaysOnCallback = cb;
    }

    public static void setRevokeCallback(final RevokeCallback cb) {
        revokeCallback = cb;
    }

    /**
     * Whether the VPN service is up: created, or started, and not yet destroyed.
     * Lets the app wait out a stop it asked for — until onDestroy has run,
     * setStateInternal would take the retiring service for the next connect.
     */
    public static boolean isServiceRunning() {
        return vpnServiceRef.get().isDone();
    }

    /**
     * The intent that opens the app, for a notification to carry.
     * <p>
     * It names the activity itself. The app's launcher entry can be an
     * {@code <activity-alias>} that the app disables for a time (it shows another
     * icon for the New Year through a second alias), and a PendingIntent that
     * names a disabled alias opens nothing; the tunnel's notification outlives
     * such a change.
     */
    @Nullable
    public static Intent launchIntent(final Context context) {
        final PackageManager pm = context.getPackageManager();
        final Intent intent = pm.getLaunchIntentForPackage(context.getPackageName());
        final ComponentName component = intent != null ? intent.getComponent() : null;
        if (component == null) return intent;
        try {
            final String target = pm.getActivityInfo(component, 0).targetActivity;
            if (target != null) intent.setComponent(new ComponentName(component.getPackageName(), target));
        } catch (final PackageManager.NameNotFoundException ignored) {
            // Gone since the line above resolved it: the intent stays as it is.
        }
        return intent;
    }

    @Nullable private static native String wgGetConfig(int handle);
    private static native int wgGetSocketV4(int handle);
    private static native int wgGetSocketV6(int handle);
    private static native void wgTurnOff(int handle);
    private static native int wgTurnOn(String ifName, int tunFd, String settings);
    /** The DNS servers of the tunnel about to come up, comma-separated (native our_tunnel.go). */
    private static native void wgSetTunnelDns(String dnsServers);
    private static native String wgVersion();

    @Override
    public Set<String> getRunningTunnelNames() {
        if (currentTunnel != null) {
            final Set<String> runningTunnels = new ArraySet<>();
            runningTunnels.add(currentTunnel.getName());
            return runningTunnels;
        }
        return Collections.emptySet();
    }

    @Override
    public State getState(final Tunnel tunnel) {
        return currentTunnel == tunnel ? State.UP : State.DOWN;
    }

    @Override
    public Statistics getStatistics(final Tunnel tunnel) {
        final Statistics stats = new Statistics();
        if (tunnel != currentTunnel || currentTunnelHandle == -1)
            return stats;
        final String config = wgGetConfig(currentTunnelHandle);
        if (config == null)
            return stats;
        Key key = null;
        long rx = 0, tx = 0, latestHandshakeMSec = 0;
        for (final String line : config.split("\\n")) {
            if (line.startsWith("public_key=")) {
                if (key != null) stats.add(key, rx, tx, latestHandshakeMSec);
                rx = 0; tx = 0; latestHandshakeMSec = 0;
                try { key = Key.fromHex(line.substring(11)); }
                catch (final KeyFormatException ignored) { key = null; }
            } else if (line.startsWith("rx_bytes=")) {
                if (key == null) continue;
                try { rx = Long.parseLong(line.substring(9)); }
                catch (final NumberFormatException ignored) { rx = 0; }
            } else if (line.startsWith("tx_bytes=")) {
                if (key == null) continue;
                try { tx = Long.parseLong(line.substring(9)); }
                catch (final NumberFormatException ignored) { tx = 0; }
            } else if (line.startsWith("last_handshake_time_sec=")) {
                if (key == null) continue;
                try { latestHandshakeMSec += Long.parseLong(line.substring(24)) * 1000; }
                catch (final NumberFormatException ignored) { latestHandshakeMSec = 0; }
            } else if (line.startsWith("last_handshake_time_nsec=")) {
                if (key == null) continue;
                try { latestHandshakeMSec += Long.parseLong(line.substring(25)) / 1000000; }
                catch (final NumberFormatException ignored) { latestHandshakeMSec = 0; }
            }
        }
        if (key != null) stats.add(key, rx, tx, latestHandshakeMSec);
        return stats;
    }

    @Override
    public String getVersion() { return wgVersion(); }

    @Override
    public boolean isAlwaysOn() throws ExecutionException, InterruptedException, TimeoutException {
        // VpnService.isAlwaysOn() is API 29. Neither always-on nor lockdown exists
        // before Android 10, so false is the accurate answer there, not a fallback.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false;
        return vpnServiceRef.get().get(0, TimeUnit.NANOSECONDS).isAlwaysOn();
    }

    @Override
    public boolean isLockdownEnabled() throws ExecutionException, InterruptedException, TimeoutException {
        // API 29, see isAlwaysOn above.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false;
        return vpnServiceRef.get().get(0, TimeUnit.NANOSECONDS).isLockdownEnabled();
    }

    @Override
    public State setState(final Tunnel tunnel, State state, @Nullable final Config config) throws Exception {
        final State originalState = getState(tunnel);
        if (state == State.TOGGLE)
            state = originalState == State.UP ? State.DOWN : State.UP;
        if (state == originalState && tunnel == currentTunnel && config == currentConfig)
            return originalState;
        if (state == State.UP) {
            final Config originalConfig = currentConfig;
            final Tunnel originalTunnel = currentTunnel;
            if (currentTunnel != null)
                setStateInternal(currentTunnel, null, State.DOWN);
            try {
                setStateInternal(tunnel, config, state);
            } catch (final Exception e) {
                if (originalTunnel != null)
                    setStateInternal(originalTunnel, originalConfig, State.UP);
                throw e;
            }
        } else if (state == State.DOWN && tunnel == currentTunnel) {
            setStateInternal(tunnel, null, State.DOWN);
        }
        return getState(tunnel);
    }

    private void setStateInternal(final Tunnel tunnel, @Nullable final Config config, final State state)
            throws Exception {
        Log.i(TAG, "Bringing tunnel " + tunnel.getName() + ' ' + state);

        if (state == State.UP) {
            if (config == null)
                throw new BackendException(Reason.TUNNEL_MISSING_CONFIG);
            if (VpnService.prepare(context) != null)
                throw new BackendException(Reason.VPN_NOT_AUTHORIZED);

            final VpnService service;
            if (!vpnServiceRef.get().isDone()) {
                Log.d(TAG, "Requesting to start VpnService");
                context.startService(new Intent(context, VpnService.class));
            }
            try {
                service = vpnServiceRef.get().get(2, TimeUnit.SECONDS);
            } catch (final TimeoutException e) {
                final Exception be = new BackendException(Reason.UNABLE_TO_START_VPN);
                be.initCause(e);
                throw be;
            }
            service.setOwner(this);

            if (currentTunnelHandle != -1) {
                Log.w(TAG, "Tunnel already up");
                return;
            }

            dnsRetry:
            for (int i = 0; i < DNS_RESOLUTION_RETRIES; ++i) {
                for (final Peer peer : config.getPeers()) {
                    final InetEndpoint ep = peer.getEndpoint().orElse(null);
                    if (ep == null) continue;
                    if (ep.getResolved().orElse(null) == null) {
                        if (i < DNS_RESOLUTION_RETRIES - 1) {
                            Log.w(TAG, "DNS host \"" + ep.getHost() + "\" failed to resolve; trying again");
                            Thread.sleep(1000);
                            continue dnsRetry;
                        } else
                            throw new BackendException(Reason.DNS_RESOLUTION_FAILURE, ep.getHost());
                    }
                }
                break;
            }

            final String goConfig = config.toWgUserspaceString();
            final VpnService.Builder builder = service.getBuilder();
            builder.setSession(tunnel.getName());

            // Keep our own app on the tunnel regardless of split-tunnel settings, so
            // config refresh reaches the server even when it's DPI-blocked off-VPN.
            final String selfPackage = context.getPackageName();
            if (!config.getInterface().getIncludedApplications().isEmpty()) {
                // Inverted exclude: keep netd/system in VPN to prevent DNS leaks.
                final Set<String> included = new HashSet<>(config.getInterface().getIncludedApplications());
                final List<ApplicationInfo> allApps = context.getPackageManager().getInstalledApplications(0);
                for (final ApplicationInfo app : allApps) {
                    if (!included.contains(app.packageName) && !app.packageName.equals(selfPackage)) {
                        try {
                            builder.addDisallowedApplication(app.packageName);
                        } catch (final Exception e) {
                            Log.d(TAG, "Skip addDisallowedApplication for " + app.packageName + ": " + e);
                        }
                    }
                }
            } else {
                for (final String excludedApplication : config.getInterface().getExcludedApplications()) {
                    if (excludedApplication.equals(selfPackage))
                        continue;
                    try {
                        builder.addDisallowedApplication(excludedApplication);
                    } catch (final PackageManager.NameNotFoundException e) {
                        // The user uninstalled an app they had excluded. Skip it instead of
                        // failing the whole tunnel: a package that isn't installed can't send
                        // traffic anyway, and keeping it in the config means the exclusion
                        // comes back by itself if the app is ever reinstalled.
                        Log.d(TAG, "Skip addDisallowedApplication for " + excludedApplication + ": " + e);
                    }
                }
            }
            for (final InetNetwork addr : config.getInterface().getAddresses())
                builder.addAddress(addr.getAddress(), addr.getMask());
            for (final InetAddress addr : config.getInterface().getDnsServers())
                builder.addDnsServer(addr.getHostAddress());
            for (final String dnsSearchDomain : config.getInterface().getDnsSearchDomains())
                builder.addSearchDomain(dnsSearchDomain);

            boolean sawDefaultRoute = false;
            for (final Peer peer : config.getPeers()) {
                for (final InetNetwork addr : peer.getAllowedIps()) {
                    if (addr.getMask() == 0) sawDefaultRoute = true;
                    builder.addRoute(addr.getAddress(), addr.getMask());
                }
            }

            if (!(sawDefaultRoute && config.getPeers().size() == 1)) {
                builder.allowFamily(OsConstants.AF_INET);
                builder.allowFamily(OsConstants.AF_INET6);
            }

            final int mtu = config.getInterface().getMtu().orElse(1280);
            builder.setMtu(mtu);
            // Next to the physical network's MTU (TurnProxyManager logs it) this
            // tells whether the wrapped packets fit the path at all.
            Log.i(TAG, "Tunnel MTU " + mtu);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                builder.setMetered(false);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
                service.setUnderlyingNetworks(null);

            builder.setBlocking(true);
            try (final ParcelFileDescriptor tun = builder.establish()) {
                if (tun == null)
                    throw new BackendException(Reason.TUN_CREATION_ERROR);
                Log.d(TAG, "Go backend " + wgVersion());
                // What native code resolves through when it sends a request
                // through this tunnel (our server's credentials): the servers
                // the VPN hands the system above.
                final StringBuilder dns = new StringBuilder();
                for (final InetAddress addr : config.getInterface().getDnsServers()) {
                    if (dns.length() > 0)
                        dns.append(',');
                    dns.append(addr.getHostAddress());
                }
                wgSetTunnelDns(dns.toString());
                currentTunnelHandle = wgTurnOn(tunnel.getName(), tun.detachFd(), goConfig);
            }
            if (currentTunnelHandle < 0)
                throw new BackendException(Reason.GO_ACTIVATION_ERROR_CODE, currentTunnelHandle);

            currentTunnel = tunnel;
            currentConfig = config;

            service.protect(wgGetSocketV4(currentTunnelHandle));
            service.protect(wgGetSocketV6(currentTunnelHandle));
            service.updateNotification(tunnel.getName());
        } else {
            if (currentTunnelHandle == -1) {
                Log.w(TAG, "Tunnel already down");
                return;
            }
            int handleToClose = currentTunnelHandle;
            currentTunnel = null;
            currentTunnelHandle = -1;
            currentConfig = null;
            wgTurnOff(handleToClose);
            try {
                final VpnService svc = vpnServiceRef.get().get(0, TimeUnit.NANOSECONDS);
                svc.stopSelf();
            } catch (final TimeoutException ignored) { }
        }
        tunnel.onStateChange(state);
    }

    public interface AlwaysOnCallback {
        /**
         * @param systemAlwaysOn the system started the service as the always-on VPN:
         *        its start intent carries {@link android.net.VpnService#SERVICE_INTERFACE}
         *        (AOSP Vpn.startAlwaysOnVpn). False for a sticky restart (null intent),
         *        which arrives the same way. Not isAlwaysOn(): before establish() it
         *        answers false even for the always-on app.
         */
        void alwaysOnTriggered(boolean systemAlwaysOn);
    }

    /** Android took the VPN away from us: another VPN app, or the user in system settings. */
    public interface RevokeCallback {
        void vpnRevoked();
    }

    public static class VpnService extends android.net.VpnService {
        private static final String ACTION_DISCONNECT = "com.wgkeybot.android.action.DISCONNECT_VPN";

        @Nullable private GoBackend owner;
        @Nullable private PowerManager.WakeLock wakeLock;
        @Nullable private String lastNotificationText;

        public Builder getBuilder() { return new Builder(); }

        private void createNotificationChannel() {
            // NotificationChannel is API 26 and this module's minSdk is 24, so on
            // Android 7.x resolving it here threw NoClassDefFoundError out of
            // onCreate() and the tunnel never came up. NotificationCompat below
            // ignores the channel id on those releases, so skipping is enough.
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return;
            final NotificationChannel channel = new NotificationChannel(
                    VPN_CHANNEL_ID, "VPN Running", NotificationManager.IMPORTANCE_LOW);
            channel.setDescription("Persistent VPN tunnel notification");
            channel.setShowBadge(false);
            channel.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);
            channel.setSound(null, null);
            channel.enableVibration(false);
            final NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) nm.createNotificationChannel(channel);
        }

        private Notification buildNotification(@Nullable final String tunnelName) {
            final Intent launchIntent = launchIntent(this);
            final PendingIntent contentIntent = PendingIntent.getActivity(
                    this, 0,
                    launchIntent != null ? launchIntent : new Intent(),
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

            final Intent disconnectIntent = new Intent(this, VpnService.class);
            disconnectIntent.setAction(ACTION_DISCONNECT);
            final PendingIntent disconnectIntent2;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                disconnectIntent2 = PendingIntent.getForegroundService(
                        this, 1, disconnectIntent,
                        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            } else {
                disconnectIntent2 = PendingIntent.getService(
                        this, 1, disconnectIntent,
                        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            }

            return new NotificationCompat.Builder(this, VPN_CHANNEL_ID)
                    .setSmallIcon(android.R.drawable.ic_lock_lock)
                    .setContentText("VPN service running")
                    .setContentIntent(contentIntent)
                    .setOngoing(true)
                    .setLocalOnly(true)
                    .setPriority(NotificationCompat.PRIORITY_LOW)
                    .setCategory(NotificationCompat.CATEGORY_SERVICE)
                    .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                    .setOnlyAlertOnce(true)
                    .setSilent(true)
                    .setShowWhen(false)
                    .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
                    .addAction(0, getDisconnectLabel(), disconnectIntent2)
                    .build();
        }

        private String getDisconnectLabel() {
            final int resId = getResources().getIdentifier(
                    "vpn_notification_disconnect", "string", getPackageName());
            return resId != 0 ? getString(resId) : "Disconnect";
        }

        public void updateNotification(@Nullable final String tunnelName) {
            final String text = "VPN service running";
            if (text.equals(lastNotificationText)) return;
            lastNotificationText = text;
            final NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) nm.notify(VPN_NOTIFICATION_ID, buildNotification(tunnelName));
        }

        private void acquireWakeLock() {
            if (wakeLock != null && wakeLock.isHeld()) return;
            final PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "wgkeybot:vpn_cpu");
            wakeLock.setReferenceCounted(false);
            wakeLock.acquire();
            Log.d(TAG, "WakeLock acquired");
        }

        private void releaseWakeLock() {
            if (wakeLock != null && wakeLock.isHeld()) {
                wakeLock.release();
                Log.d(TAG, "WakeLock released");
            }
            wakeLock = null;
        }

        @Override
        public void onCreate() {
            Log.d(TAG, "VpnService.onCreate()");

            createNotificationChannel();

            // Android 14+ (API 34) → specialUse
            // Android 10-13 (API 29-33) → dataSync (не требует доп. разрешений)
            // Android 9 и ниже → без типа
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(VPN_NOTIFICATION_ID, buildNotification(null),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(VPN_NOTIFICATION_ID, buildNotification(null),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
            } else {
                startForeground(VPN_NOTIFICATION_ID, buildNotification(null));
            }
            Log.d(TAG, "startForeground() done");
            vpnServiceRef.get().complete(this);
            Log.d(TAG, "vpnServiceRef completed");

            // Затем регистрируем в TurnBackend — это вызывает wgSetVpnService + latch.countDown()
            // без этого TurnProxyManager.waitForVpnServiceRegistered() всегда таймаутится
            TurnBackend.onVpnServiceCreated(this);

            acquireWakeLock();

            super.onCreate();
        }

        @Override
        public void onRevoke() {
            // Another VPN app (or "always-on VPN" / system) revoked our service.
            // The default onRevoke just stops the service; do it ourselves but
            // first tear down the userspace TURN proxy so its 127.0.0.1:9000
            // listener is released immediately — otherwise the proxy goroutine
            // keeps the loopback port bound (it is not tied to the VPN tunnel),
            // blocking any reconnect from this or another build of the app.
            Log.d(TAG, "VpnService.onRevoke() — stopping TURN proxy and service");
            TurnBackend.wgTurnProxyStop();
            // The app must not bring the tunnel back by itself after this: the
            // user gave the VPN to someone else (see TunnelManager.onVpnRevoked).
            final RevokeCallback cb = revokeCallback;
            if (cb != null)
                cb.vpnRevoked();
            super.onRevoke();
        }

        @Override
        public void onDestroy() {
            // Release the TURN proxy's 127.0.0.1:9000 bind on every teardown path
            // (revoke, stopSelf, system kill). onDestroy previously only turned
            // WireGuard off (wgTurnOff) and left the proxy goroutine holding the
            // loopback port. Idempotent: a normal in-app disconnect already
            // stopped it via TurnProxyManager, so this is a no-op there.
            TurnBackend.wgTurnProxyStop();
            // Keep protect()/bindSocket() available until native workers have
            // cancelled and drained; clearing JNI first pulls those callbacks out
            // from under reconnect/dial goroutines that are still unwinding.
            TurnBackend.onVpnServiceCreated(null);
            Log.d(TAG, "VpnService.onDestroy()");
            stopForeground(STOP_FOREGROUND_REMOVE);
            releaseWakeLock();
            if (owner != null) {
                final Tunnel tunnel = owner.currentTunnel;
                if (tunnel != null) {
                    if (owner.currentTunnelHandle != -1)
                        wgTurnOff(owner.currentTunnelHandle);
                    owner.currentTunnel = null;
                    owner.currentTunnelHandle = -1;
                    owner.currentConfig = null;
                    tunnel.onStateChange(State.DOWN);
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                vpnServiceRef.set(vpnServiceRef.get().newIncompleteFuture());
            } else {
                vpnServiceRef.set(new CompletableFuture<>());
            }
            Log.d(TAG, "vpnServiceRef reset");
            super.onDestroy();
        }

        @Override
        public int onStartCommand(@Nullable final Intent intent, final int flags, final int startId) {
            if (intent != null && ACTION_DISCONNECT.equals(intent.getAction())) {
                Log.d(TAG, "Disconnect requested from notification");
                // Cancel TURN proxy immediately — this unblocks any in-progress connection attempt
                // (mirrors what the in-app cancel button does via TurnBackend.wgTurnProxyStop).
                TurnBackend.wgTurnProxyStop();
                final Tunnel tunnel = (owner != null) ? owner.currentTunnel : null;
                if (tunnel != null) {
                    // Go through the full TunnelManager flow (stops WireGuard, saves state).
                    final Intent down = new Intent("com.wireguard.android.action.SET_TUNNEL_DOWN");
                    down.setPackage(getPackageName());
                    down.putExtra("tunnel", tunnel.getName());
                    down.putExtra("internal", true);
                    sendBroadcast(down);
                } else {
                    stopForeground(true);
                    stopSelf();
                }
                return START_NOT_STICKY;
            }
            final CompletableFuture<VpnService> current = vpnServiceRef.get();
            if (!current.isDone()) {
                current.complete(this);
            }
            if (intent == null || intent.getComponent() == null
                    || !intent.getComponent().getPackageName().equals(getPackageName())) {
                final boolean systemAlwaysOn = intent != null && SERVICE_INTERFACE.equals(intent.getAction());
                Log.d(TAG, "Service started by Always-on VPN feature (system always-on: " + systemAlwaysOn + ")");
                if (alwaysOnCallback != null)
                    alwaysOnCallback.alwaysOnTriggered(systemAlwaysOn);
            }
            return START_STICKY;
        }

        public void setOwner(final GoBackend owner) {
            this.owner = owner;
        }
    }
}
