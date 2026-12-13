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
import android.net.IpPrefix;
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

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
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

    // A VLESS (Xray-core) tunnel's TUN: XrayLaunch.TUN_ADDRESS_V4 and _V6.
    private static final String XRAY_ADDRESS_V4 = XrayLaunch.TUN_ADDRESS_V4;
    private static final int XRAY_PREFIX_V4 = XrayLaunch.TUN_PREFIX_V4;
    private static final String XRAY_ADDRESS_V6 = XrayLaunch.TUN_ADDRESS_V6;
    private static final int XRAY_PREFIX_V6 = XrayLaunch.TUN_PREFIX_V6;

    private final Context context;
    @Nullable private Config currentConfig;
    @Nullable private Tunnel currentTunnel;
    private int currentTunnelHandle = -1;
    // The running tunnel is an Xray one: it has no WireGuard handle
    // (currentTunnelHandle stays -1), so "up" is isTunnelUp(), never the handle alone.
    private boolean currentTunnelIsXray;
    @Nullable private volatile XrayLaunch armedXray;
    // A VLESS session's TUN, kept open while Xray runs on a duplicate of it, and
    // the launch running there: another server starts on the same interface
    // (switchXray) without the VPN going down. Both under xrayLock — the
    // service's onDestroy drops them from the main thread.
    private final Object xrayLock = new Object();
    @Nullable private ParcelFileDescriptor xrayTun;
    @Nullable private XrayLaunch runningXray;

    /** What {@link #switchXray} came to. */
    public enum XraySwitch {
        /** The new server runs: on the same interface, or one built again for it. */
        SWITCHED,
        /** Xray refused the new server; the previous one runs again. */
        KEPT_PREVIOUS,
        /** Neither started: the interface is up with nothing behind it. Bring the tunnel down. */
        NOTHING_RUNS,
        /** No VLESS tunnel is up to switch. */
        NOT_UP,
    }

    public GoBackend(final Context context) {
        SharedLibraryLoader.loadSharedLibrary(context, "wg-go");
        this.context = context;
    }

    /**
     * Arms or disarms a VLESS (Xray-core) launch; the app arms it when VLESS is
     * chosen on its main screen. While armed, every UP brings the tunnel up on
     * Xray-core with this launch instead of WireGuard — the DOWN+UP re-applies
     * the app makes on its own (a config change while up, a rename) included,
     * so a config refresh in the middle of a session does not quietly bring up
     * bare WireGuard. A tunnel already up stays as it came up; the next UP takes
     * whatever is armed then. Null disarms.
     */
    public void setXrayLaunch(@Nullable final XrayLaunch launch) {
        armedXray = launch;
    }

    /** The launch armed now ({@link #setXrayLaunch}); null: none. */
    @Nullable
    public XrayLaunch getXrayLaunch() {
        return armedXray;
    }

    /**
     * Runs another VLESS server in the session that is up (2026-12-13, the
     * user: "vless можно сменить сервер без отключения, это же дешево"). The
     * VpnService and its interface stay: Xray stops and starts again with
     * {@code next} on a duplicate of the TUN this backend kept. A launch that
     * wants another interface (MTU, DNS, IPv6, prefixes left out: a routing
     * profile that changed since the connect) gets one built in the same
     * service — Android swaps the interface, the VPN stays up. Cheaper than
     * the Happ client, which takes its whole service down and starts it again
     * for this. If Xray refuses {@code next}, the previous launch runs again.
     * {@code next} becomes the armed launch only once it runs. Blocking; the
     * app serialises it with its connects and stops.
     */
    public XraySwitch switchXray(final XrayLaunch next) throws Exception {
        final XrayLaunch previous;
        final ParcelFileDescriptor tun;
        synchronized (xrayLock) {
            previous = runningXray;
            tun = xrayTun;
        }
        final Tunnel tunnel = currentTunnel;
        final Config config = currentConfig;
        if (!currentTunnelIsXray || previous == null || tun == null || tunnel == null || config == null)
            return XraySwitch.NOT_UP;
        if (!next.sameInterface(previous))
            return rebuildXray(tunnel, config, next, previous);
        TurnBackend.wgXrayStop();
        int rc = startXrayOn(tun, next);
        if (rc == TurnBackend.XRAY_OK) {
            synchronized (xrayLock) {
                if (xrayTun == tun)
                    runningXray = next;
            }
            armedXray = next;
            Log.i(TAG, "Xray: another server runs on the same TUN");
            return XraySwitch.SWITCHED;
        }
        Log.w(TAG, "Xray: the new server did not start (" + rc + "); the previous one again");
        rc = startXrayOn(tun, previous);
        if (rc == TurnBackend.XRAY_OK)
            return XraySwitch.KEPT_PREVIOUS;
        Log.e(TAG, "Xray: the previous server did not start again either (" + rc + ")");
        return XraySwitch.NOTHING_RUNS;
    }

    /** {@link #switchXray} for a launch that wants another interface: built in the running service. */
    private XraySwitch rebuildXray(final Tunnel tunnel, final Config config, final XrayLaunch next,
                                   final XrayLaunch previous) throws Exception {
        final VpnService service;
        try {
            service = vpnServiceRef.get().get(0, TimeUnit.NANOSECONDS);
        } catch (final TimeoutException e) {
            return XraySwitch.NOT_UP;
        }
        // Android replaces the interface on establish(): the old one is gone
        // from here on, and the Xray instance on it with it.
        final ParcelFileDescriptor tun = establishXrayTun(service, tunnel, config, next);
        TurnBackend.wgXrayStop();
        int rc;
        try {
            rc = startXrayOn(tun, next);
            if (rc == TurnBackend.XRAY_OK) {
                keepXrayTun(tun, next);
                armedXray = next;
                Log.i(TAG, "Xray: another server runs on a TUN built again for it");
                return XraySwitch.SWITCHED;
            }
            Log.w(TAG, "Xray: the new server did not start (" + rc + "); the previous one again");
            rc = startXrayOn(tun, previous);
        } catch (final Exception e) {
            closeQuietly(tun);
            throw e;
        }
        // Kept either way: the tunnel's teardown closes it.
        keepXrayTun(tun, previous);
        if (rc == TurnBackend.XRAY_OK)
            return XraySwitch.KEPT_PREVIOUS;
        Log.e(TAG, "Xray: the previous server did not start again either (" + rc + ")");
        return XraySwitch.NOTHING_RUNS;
    }

    /** Keeps {@code tun} as the session's interface, running {@code launch}; closes the one kept before. */
    private void keepXrayTun(final ParcelFileDescriptor tun, final XrayLaunch launch) {
        final ParcelFileDescriptor old;
        synchronized (xrayLock) {
            old = xrayTun;
            xrayTun = tun;
            runningXray = launch;
        }
        if (old != tun)
            closeQuietly(old);
    }

    /** Lets the session's interface go; after {@link TurnBackend#wgXrayStop}. Idempotent. */
    private void dropXrayTun() {
        final ParcelFileDescriptor old;
        synchronized (xrayLock) {
            old = xrayTun;
            xrayTun = null;
            runningXray = null;
        }
        closeQuietly(old);
    }

    private static void closeQuietly(@Nullable final ParcelFileDescriptor fd) {
        if (fd == null)
            return;
        try {
            fd.close();
        } catch (final IOException ignored) {
        }
    }

    /** A tunnel of either kind is up: a WireGuard handle, or the Xray instance. */
    private boolean isTunnelUp() {
        return currentTunnelHandle != -1 || currentTunnelIsXray;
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
        if (tunnel != currentTunnel)
            return stats;
        if (currentTunnelIsXray)
            return xrayStatistics(stats, currentConfig);
        if (currentTunnelHandle == -1)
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

    /**
     * An Xray tunnel's statistics: one entry under the first peer key of the
     * tunnel's WireGuard config, because the screen, TunnelStateTracker and the
     * handshake watchdog all read the tunnel through its peers. See
     * {@link XrayStatistics} for why the handshake is synthetic. No peer or no
     * status leaves the statistics empty, which reads as "no handshake".
     */
    private static Statistics xrayStatistics(final Statistics stats, @Nullable final Config config) {
        if (config == null || config.getPeers().isEmpty())
            return stats;
        final String status = TurnBackend.wgXrayStatus();
        if (status == null)
            return stats;
        final boolean running;
        final long up, down;
        try {
            final JSONObject json = new JSONObject(status);
            running = json.optBoolean("running", false);
            up = json.optLong("up_bytes", 0);
            down = json.optLong("down_bytes", 0);
        } catch (final JSONException e) {
            Log.w(TAG, "Unreadable Xray status");
            return stats;
        }
        final Statistics.PeerStats peer = XrayStatistics.peerStats(running, up, down, System.currentTimeMillis());
        stats.add(config.getPeers().get(0).getPublicKey(), peer.rxBytes(), peer.txBytes(),
                peer.latestHandshakeEpochMillis());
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

            if (isTunnelUp()) {
                Log.w(TAG, "Tunnel already up");
                return;
            }

            // Read once: TunnelManager may re-arm it from another thread.
            final XrayLaunch xray = armedXray;
            if (xray != null) {
                bringUpXray(service, tunnel, config, xray);
                tunnel.onStateChange(state);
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
            applyApplicationRules(builder, config);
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
            // onCreate took it already; this is for a service that outlived a
            // VLESS session (a stop and a quick connect before onDestroy),
            // which let it go. Idempotent.
            service.acquireWakeLock("WireGuard session");

            service.protect(wgGetSocketV4(currentTunnelHandle));
            service.protect(wgGetSocketV6(currentTunnelHandle));
            service.updateNotification(tunnel.getName());
        } else {
            if (!isTunnelUp()) {
                Log.w(TAG, "Tunnel already down");
                return;
            }
            if (currentTunnelIsXray) {
                currentTunnel = null;
                currentConfig = null;
                currentTunnelIsXray = false;
                TurnBackend.wgXrayStop();
                dropXrayTun();
            } else {
                int handleToClose = currentTunnelHandle;
                currentTunnel = null;
                currentTunnelHandle = -1;
                currentConfig = null;
                wgTurnOff(handleToClose);
            }
            try {
                final VpnService svc = vpnServiceRef.get().get(0, TimeUnit.NANOSECONDS);
                svc.stopSelf();
            } catch (final TimeoutException ignored) { }
        }
        tunnel.onStateChange(state);
    }

    /**
     * Which apps the VPN carries, from the config's include/exclude lists. Shared
     * by the WireGuard and the Xray interface: a VLESS session keeps the same
     * split tunnel the user's WireGuard session has.
     */
    private void applyApplicationRules(final android.net.VpnService.Builder builder, final Config config) {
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
    }

    /**
     * Brings {@code tunnel} up on Xray-core (VLESS, see {@link XrayLaunch}).
     * The service is started and owned already. Not WireGuard's path: no
     * endpoint to resolve, no handle, no WireGuard sockets to protect — Xray
     * protects its own through the registration with native, which is why that
     * is awaited before the interface is built.
     */
    /**
     * Leaves {@code routes} ({@code addr/len}) out of the TUN, as the Happ
     * client leaves out its routing profile's DirectIp addresses
     * (HappVpnService, Android 13+ only, as here: excludeRoute is API 33).
     * Returns how many were taken. The addresses are the provider's data: the
     * log gets counts only.
     */
    private static int excludeRoutes(final VpnService.Builder builder, final List<String> routes) {
        if (routes.isEmpty())
            return 0;
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            Log.i(TAG, "Xray tunnel: " + routes.size() + " route(s) not left out: Android 13 or later needed");
            return 0;
        }
        int taken = 0;
        for (final String route : routes) {
            final int slash = route.lastIndexOf('/');
            try {
                final InetAddress address = InetAddress.getByName(route.substring(0, slash));
                builder.excludeRoute(new IpPrefix(address, Integer.parseInt(route.substring(slash + 1))));
                ++taken;
            } catch (final Exception e) {
                Log.w(TAG, "Xray tunnel: a route was not left out: " + e.getClass().getSimpleName());
            }
        }
        return taken;
    }

    private void bringUpXray(final VpnService service, final Tunnel tunnel, final Config config,
                             final XrayLaunch xray) throws Exception {
        // Xray dials its server the moment it starts; a socket that is not
        // protected by then loops back into our own TUN.
        if (!TurnBackend.waitForVpnServiceRegistered(2000)) {
            Log.e(TAG, "Xray: the VPN service is not registered with native; not starting");
            throw new BackendException(Reason.UNABLE_TO_START_VPN);
        }
        final ParcelFileDescriptor tun = establishXrayTun(service, tunnel, config, xray);
        final int rc;
        try {
            // An instance left behind (a service that died under it) would
            // answer -2 and keep the old TUN: stop it first. Idempotent.
            TurnBackend.wgXrayStop();
            rc = startXrayOn(tun, xray);
        } catch (final Exception e) {
            closeQuietly(tun);
            throw e;
        }
        if (rc != TurnBackend.XRAY_OK) {
            closeQuietly(tun);
            Log.e(TAG, "Xray did not start: " + rc);
            throw new BackendException(Reason.GO_ACTIVATION_ERROR_CODE, rc);
        }
        // Kept for switchXray; Xray runs on its own duplicate.
        keepXrayTun(tun, xray);
        currentTunnel = tunnel;
        currentConfig = config;
        currentTunnelIsXray = true;
        // The wakelock is for WireGuard over TURN, whose keepalive grid must
        // fire between packets. Xray has no grid: it sends when an app does,
        // and an incoming packet wakes the CPU on its own, so holding the CPU
        // up only kept the phone from sleeping (2026-11-12, an idle TURN
        // night on LTE: the SoC slept 17 min of 9 h 47). Happ 4.14 and
        // sing-box's own Android client hold none for the same core
        // (2026-12-12).
        service.releaseWakeLock("VLESS session");
        service.updateNotification(tunnel.getName());
    }

    /**
     * Starts Xray with {@code xray} on {@code tun}. Each attempt hands native a
     * duplicate, which native owns from then on and closes whatever it
     * returns: the retry without the routing profile (XrayLaunch#start) and a
     * later server switch need the interface still open. Returns the last
     * attempt's XRAY_* code.
     */
    private static int startXrayOn(final ParcelFileDescriptor tun, final XrayLaunch xray) throws Exception {
        return xray.start((xrayConfig, fallback) -> {
            if (fallback)
                Log.w(TAG, "Xray: the config with the routing profile is not runnable; starting without the profile");
            try (final ParcelFileDescriptor copy = tun.dup()) {
                return TurnBackend.wgXrayStart(copy.detachFd(), xrayConfig, xray.getStartOptions());
            }
        });
    }

    /** Builds the interface a VLESS session runs on; the caller owns the result. */
    private ParcelFileDescriptor establishXrayTun(final VpnService service, final Tunnel tunnel, final Config config,
                                                  final XrayLaunch xray) throws BackendException {
        final VpnService.Builder builder = service.getBuilder();
        builder.setSession(tunnel.getName());
        applyApplicationRules(builder, config);
        builder.addAddress(XRAY_ADDRESS_V4, XRAY_PREFIX_V4);
        builder.addRoute("0.0.0.0", 0);
        builder.addDnsServer(xray.getDnsServer());
        // Without an IPv6 address and route Android blocks IPv6 for the apps
        // inside the VPN (no allowFamily here): nothing leaks past Xray on v6.
        if (xray.isIpv6()) {
            builder.addAddress(XRAY_ADDRESS_V6, XRAY_PREFIX_V6);
            builder.addRoute("::", 0);
        }
        builder.setMtu(xray.getMtu());
        final int excluded = excludeRoutes(builder, xray.getExcludedRoutes());
        Log.i(TAG, "Xray tunnel: MTU " + xray.getMtu() + ", DNS " + xray.getDnsServer()
                + ", IPv6 " + (xray.isIpv6() ? "routed" : "blocked")
                + ", routes left out " + excluded + "/" + xray.getExcludedRoutes().size());
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
            builder.setMetered(false);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
            service.setUnderlyingNetworks(null);
        builder.setBlocking(true);
        final ParcelFileDescriptor tun = builder.establish();
        if (tun == null)
            throw new BackendException(Reason.TUN_CREATION_ERROR);
        return tun;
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

        /** Holds the CPU awake while the service runs; the reason is for the log. Idempotent. */
        void acquireWakeLock(final String reason) {
            if (wakeLock != null && wakeLock.isHeld()) return;
            final PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "wgkeybot:vpn_cpu");
            wakeLock.setReferenceCounted(false);
            wakeLock.acquire();
            Log.i(TAG, "WakeLock acquired: " + reason);
        }

        /** Lets the CPU sleep; the reason is for the log. Idempotent. */
        void releaseWakeLock(final String reason) {
            if (wakeLock != null && wakeLock.isHeld()) {
                wakeLock.release();
                Log.i(TAG, "WakeLock released: " + reason);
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

            // From the start: the TURN proxy runs on this service before
            // WireGuard is up. A VLESS session lets it go (bringUpXray).
            acquireWakeLock("VPN service started");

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
            // A VLESS session's Xray instance reads a TUN this service owned, so it
            // goes with the service; before the JNI reset below, for the reason
            // given there — its sockets are protected through the same callbacks.
            if (owner != null && owner.currentTunnelIsXray)
                TurnBackend.wgXrayStop();
            if (owner != null)
                owner.dropXrayTun();
            // Keep protect()/bindSocket() available until native workers have
            // cancelled and drained; clearing JNI first pulls those callbacks out
            // from under reconnect/dial goroutines that are still unwinding.
            TurnBackend.onVpnServiceCreated(null);
            Log.d(TAG, "VpnService.onDestroy()");
            stopForeground(STOP_FOREGROUND_REMOVE);
            releaseWakeLock("VPN service stopped");
            if (owner != null) {
                final Tunnel tunnel = owner.currentTunnel;
                if (tunnel != null) {
                    if (owner.currentTunnelHandle != -1)
                        wgTurnOff(owner.currentTunnelHandle);
                    owner.currentTunnel = null;
                    owner.currentTunnelHandle = -1;
                    owner.currentTunnelIsXray = false;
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
