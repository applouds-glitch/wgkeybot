/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class XrayLaunchTest {
    /** Answers the codes in turn and records each config it was given. */
    private static final class Script implements XrayLaunch.Starter {
        final List<String> configs = new ArrayList<>();
        final List<Boolean> fallbacks = new ArrayList<>();
        private final int[] codes;

        Script(final int... codes) {
            this.codes = codes;
        }

        @Override
        public int start(final String config, final boolean fallback) {
            configs.add(config);
            fallbacks.add(fallback);
            return codes[configs.size() - 1];
        }
    }

    private static XrayLaunch launch(final String fallback) {
        return new XrayLaunch("routed", "{}", 1500, "1.1.1.1", false, fallback);
    }

    @Test
    public void acceptedConfigRunsAlone() throws Exception {
        final XrayLaunch l = launch("plain");
        final Script s = new Script(TurnBackend.XRAY_OK);
        assertEquals(TurnBackend.XRAY_OK, l.start(s));
        assertEquals(List.of("routed"), s.configs);
        assertFalse(l.isFallbackTaken());
    }

    @Test
    public void refusedConfigFallsBackOnceAndStaysThere() throws Exception {
        final XrayLaunch l = launch("plain");
        final Script s = new Script(TurnBackend.XRAY_CONFIG_REJECTED, TurnBackend.XRAY_OK);
        assertEquals(TurnBackend.XRAY_OK, l.start(s));
        assertEquals(List.of("routed", "plain"), s.configs);
        assertEquals(List.of(false, true), s.fallbacks);
        assertTrue(l.isFallbackTaken());

        // A later start of the same launch (a DOWN+UP re-apply) does not try the refused one again.
        final Script again = new Script(TurnBackend.XRAY_OK);
        assertEquals(TurnBackend.XRAY_OK, l.start(again));
        assertEquals(List.of("plain"), again.configs);
        assertEquals(List.of(true), again.fallbacks);
    }

    @Test
    public void fallbackFailureIsReported() throws Exception {
        final XrayLaunch l = launch("plain");
        final Script s = new Script(TurnBackend.XRAY_CONFIG_REJECTED, TurnBackend.XRAY_CONFIG_REJECTED);
        assertEquals(TurnBackend.XRAY_CONFIG_REJECTED, l.start(s));
        assertEquals(2, s.configs.size());
    }

    @Test
    public void otherFailuresAreNotRetried() throws Exception {
        for (final int code : new int[]{TurnBackend.XRAY_START_FAILED, TurnBackend.XRAY_ALREADY_RUNNING}) {
            final XrayLaunch l = launch("plain");
            final Script s = new Script(code);
            assertEquals(code, l.start(s));
            assertEquals(List.of("routed"), s.configs);
            assertFalse(l.isFallbackTaken());
        }
    }

    @Test
    public void withoutFallbackARefusalIsFinal() throws Exception {
        final XrayLaunch l = new XrayLaunch("plain", "{}", 1500, "1.1.1.1", false);
        final Script s = new Script(TurnBackend.XRAY_CONFIG_REJECTED);
        assertEquals(TurnBackend.XRAY_CONFIG_REJECTED, l.start(s));
        assertEquals(1, s.configs.size());
        assertFalse(l.hasFallback());
        assertFalse(l.isFallbackTaken());
    }

    @Test
    public void excludedRoutesAreKeptAndNamedByCountOnly() {
        final XrayLaunch none = launch(null);
        assertTrue(none.getExcludedRoutes().isEmpty());
        final XrayLaunch l = new XrayLaunch("plain", "{}", 1500, "1.1.1.1", false, null,
                List.of("77.88.8.8/32", "2a02:6b8::1/128"));
        assertEquals(List.of("77.88.8.8/32", "2a02:6b8::1/128"), l.getExcludedRoutes());
        final String text = l.toString();
        assertTrue(text, text.contains("excludedRoutes=2"));
        assertFalse(text, text.contains("77.88"));
    }

    @Test
    public void anotherServerFitsTheSameInterfaceOnlyWithTheSameShape() {
        final List<String> routes = List.of("77.88.8.8/32");
        final XrayLaunch a = new XrayLaunch("server-a", "{}", 1500, "1.1.1.1", false, null, routes);
        // Another server, another fallback, the same interface.
        assertTrue(a.sameInterface(new XrayLaunch("server-b", "{\"x\":1}", 1500, "1.1.1.1", false, "fb", routes)));
        assertFalse(a.sameInterface(new XrayLaunch("server-b", "{}", 1400, "1.1.1.1", false, null, routes)));
        assertFalse(a.sameInterface(new XrayLaunch("server-b", "{}", 1500, "8.8.8.8", false, null, routes)));
        assertFalse(a.sameInterface(new XrayLaunch("server-b", "{}", 1500, "1.1.1.1", true, null, routes)));
        assertFalse(a.sameInterface(new XrayLaunch("server-b", "{}", 1500, "1.1.1.1", false, null, List.of())));
    }

    @Test
    public void toStringHoldsNoConfig() {
        final String text = new XrayLaunch("{\"id\":\"secret-uuid\"}", "{}", 1500, "1.1.1.1", false, "{\"id\":\"secret-uuid\"}").toString();
        assertFalse(text, text.contains("secret"));
    }
}
