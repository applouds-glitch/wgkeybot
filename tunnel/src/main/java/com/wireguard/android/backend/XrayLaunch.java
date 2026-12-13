/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import com.wireguard.util.NonNullForAll;

import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * What {@link GoBackend} needs to bring a tunnel up on Xray-core instead of
 * WireGuard: VLESS, chosen on the app's main screen (the app's TunnelManager
 * builds and arms it, see {@link GoBackend#setXrayLaunch}).
 * <p>
 * {@code config} is the runnable Xray JSON that {@link TurnBackend#wgXrayPrepare}
 * returned. It holds the provider's UUIDs and keys, so {@link #toString} names
 * sizes only: a launch that lands in a log line must not carry them there.
 * <p>
 * {@code fallbackConfig} (2026-12-11): the same server prepared without the
 * panel's routing profile, when {@code config} carries one. Whether Xray takes
 * a profile is known only when it loads it: a {@code geosite:} tag the
 * downloaded file lacks, or a {@code regexp:} Java compiles and Go's RE2 does
 * not, and {@link TurnBackend#wgXrayStart} answers
 * {@link TurnBackend#XRAY_CONFIG_REJECTED}. A profile must not cost the user the
 * connection, so {@link #start} then runs the fallback, once, and every later
 * start of this launch goes straight to it.
 * <p>
 * {@code excludedRoutes} (2026-12-13): prefixes ({@code a.b.c.d/32},
 * {@code x::y/128}) the TUN leaves out, so traffic to them goes past the VPN,
 * as the Happ client leaves out its routing profile's DirectIp addresses
 * (the app's DirectRoutes builds them). Android 13+ only
 * ({@code VpnService.Builder.excludeRoute}); provider data, so
 * {@link #toString} names the count.
 */
@NonNullForAll
public final class XrayLaunch {
    // The TUN GoBackend builds for Xray: a /30 of the 172.16/12 private range
    // and a /126 of a ULA, so the interface has an address of each family it
    // routes; Xray's tun inbound does not care which. Public for the app's
    // DirectRoutes, which never leaves these out of the tunnel.
    public static final String TUN_ADDRESS_V4 = "172.19.0.1";
    public static final int TUN_PREFIX_V4 = 30;
    public static final String TUN_ADDRESS_V6 = "fdfe:dcba:9876::1";
    public static final int TUN_PREFIX_V6 = 126;

    private final String config;
    private final String startOptions;
    private final int mtu;
    private final String dnsServer;
    private final boolean ipv6;
    @Nullable private final String fallbackConfig;
    private final List<String> excludedRoutes;
    private volatile boolean fallbackTaken;

    /** One attempt of {@link #start}: Xray started with {@code config}, its XRAY_* code. */
    public interface Starter {
        int start(String config, boolean fallback) throws Exception;
    }

    public XrayLaunch(final String config, final String startOptions, final int mtu,
                      final String dnsServer, final boolean ipv6) {
        this(config, startOptions, mtu, dnsServer, ipv6, null);
    }

    /**
     * @param config         Prepare's {@code config}: the runnable Xray JSON
     * @param startOptions   {@link TurnBackend#wgXrayStart}'s options JSON
     *                       ({@code asset_dir}, {@code log_level})
     * @param mtu            the TUN interface's MTU
     * @param dnsServer      the one DNS server the VPN hands the system, an IPv4 literal
     * @param ipv6           whether the interface gets an IPv6 address and {@code ::/0};
     *                       without it Android blocks IPv6 for the apps inside the VPN
     * @param fallbackConfig the config to run if Xray refuses {@code config}; null: none
     */
    public XrayLaunch(final String config, final String startOptions, final int mtu,
                      final String dnsServer, final boolean ipv6, @Nullable final String fallbackConfig) {
        this(config, startOptions, mtu, dnsServer, ipv6, fallbackConfig, Collections.emptyList());
    }

    /** As above, and {@code excludedRoutes}: prefixes the TUN leaves out (see the class comment). */
    public XrayLaunch(final String config, final String startOptions, final int mtu,
                      final String dnsServer, final boolean ipv6, @Nullable final String fallbackConfig,
                      final List<String> excludedRoutes) {
        this.excludedRoutes = Collections.unmodifiableList(new ArrayList<>(excludedRoutes));
        this.config = config;
        this.startOptions = startOptions;
        this.mtu = mtu;
        this.dnsServer = dnsServer;
        this.ipv6 = ipv6;
        this.fallbackConfig = fallbackConfig;
    }

    public String getConfig() { return config; }

    public String getStartOptions() { return startOptions; }

    public int getMtu() { return mtu; }

    public String getDnsServer() { return dnsServer; }

    public boolean isIpv6() { return ipv6; }

    public boolean hasFallback() { return fallbackConfig != null; }

    /** Prefixes the TUN leaves out of the VPN, Android 13+ only. */
    public List<String> getExcludedRoutes() { return excludedRoutes; }

    /**
     * Whether {@code other} wants the same TUN interface as this launch: MTU,
     * DNS server, IPv6 and the prefixes left out. Then another server can run
     * on the interface already up ({@link GoBackend#switchXray}); otherwise
     * the interface is built again for it.
     */
    public boolean sameInterface(final XrayLaunch other) {
        return mtu == other.mtu && ipv6 == other.ipv6 && dnsServer.equals(other.dnsServer)
                && excludedRoutes.equals(other.excludedRoutes);
    }

    /** Xray refused {@code config} and the fallback ran in its place (see {@link #start}). */
    public boolean isFallbackTaken() { return fallbackTaken; }

    /**
     * Starts Xray through {@code starter}: with {@code config}, and if Xray
     * refuses it ({@link TurnBackend#XRAY_CONFIG_REJECTED}) once more with the
     * fallback, if there is one. Only a refusal: any other failure (the TUN, an
     * instance already running) would meet the fallback the same way. Once the
     * fallback was taken, every later start of this launch (GoBackend's DOWN+UP
     * re-applies) runs it directly. Returns the last attempt's code.
     */
    public int start(final Starter starter) throws Exception {
        final String fallback = fallbackConfig;
        if (fallback != null && fallbackTaken)
            return starter.start(fallback, true);
        final int rc = starter.start(config, false);
        if (rc != TurnBackend.XRAY_CONFIG_REJECTED || fallback == null)
            return rc;
        fallbackTaken = true;
        return starter.start(fallback, true);
    }

    @Override
    public String toString() {
        return "XrayLaunch{config=" + config.length() + " chars"
                + (fallbackConfig != null ? ", fallback=" + fallbackConfig.length() + " chars" : "")
                + ", mtu=" + mtu + ", dns=" + dnsServer + ", ipv6=" + ipv6
                + ", excludedRoutes=" + excludedRoutes.size() + '}';
    }
}
