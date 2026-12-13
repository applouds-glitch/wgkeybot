/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.util.ApiClient
import com.wireguard.android.xray.VlessRules.Protocol
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VlessRulesTest {
    private val url = "https://panel.example/sub/0123456789abcdef"

    @Test
    fun `VLESS is offered only with a subscription`() {
        assertFalse(VlessRules.available(null, null))
        assertFalse(VlessRules.available("", null))
        assertTrue(VlessRules.available(url, null))
        // A debug build's bench file stands in for the API's URL, an unusable
        // source too: the bench sees its typo fail rather than the choice vanish.
        assertTrue(VlessRules.available(null, XrayOverrides.Source.Url(url)))
        assertTrue(VlessRules.available(null, XrayOverrides.Source.AppFile("sub.json")))
        assertTrue(VlessRules.available(null, XrayOverrides.Source.Invalid("xraysub is not an https URL")))
    }

    @Test
    fun `VLESS runs only when chosen and offered`() {
        assertEquals(Protocol.VLESS, VlessRules.inEffect(Protocol.VLESS, available = true))
        assertEquals(Protocol.WHITELISTS, VlessRules.inEffect(Protocol.VLESS, available = false))
        assertEquals(Protocol.WHITELISTS, VlessRules.inEffect(Protocol.WHITELISTS, available = true))
        assertEquals(Protocol.WHITELISTS, VlessRules.inEffect(Protocol.WHITELISTS, available = false))
    }

    @Test
    fun `nothing chosen is VLESS, in effect only with a subscription`() {
        val chosen = VlessRules.chosenOrDefault(null)
        assertEquals(Protocol.VLESS, chosen)
        assertEquals(Protocol.VLESS, VlessRules.inEffect(chosen, available = true))
        // No subscription: Whitelists, and nothing is stored, so the same unset
        // choice turns VLESS by itself once a subscription arrives.
        assertEquals(Protocol.WHITELISTS, VlessRules.inEffect(chosen, available = false))
    }

    @Test
    fun `a stored choice is kept as it is`() {
        val whitelists = VlessRules.chosenOrDefault(Protocol.WHITELISTS)
        assertEquals(Protocol.WHITELISTS, whitelists)
        assertEquals(Protocol.WHITELISTS, VlessRules.inEffect(whitelists, available = true))
        val vless = VlessRules.chosenOrDefault(Protocol.VLESS)
        assertEquals(Protocol.VLESS, vless)
        assertEquals(Protocol.VLESS, VlessRules.inEffect(vless, available = true))
    }


    @Test
    fun `the screen shows the tunnel that is up, else the next connect`() {
        // A WireGuard tunnel up when a subscription made the default VLESS the next connect.
        assertEquals(Protocol.WHITELISTS, VlessRules.shown(Protocol.VLESS, running = Protocol.WHITELISTS))
        // A VLESS session whose subscription is gone meanwhile.
        assertEquals(Protocol.VLESS, VlessRules.shown(Protocol.WHITELISTS, running = Protocol.VLESS))
        for (p in Protocol.entries) assertEquals(p, VlessRules.shown(p, running = null))
    }

    @Test
    fun `the choices are locked while anything runs or rises`() {
        assertFalse(VlessRules.choiceLocked(tunnelUp = false, connecting = false, screenIdle = true))
        assertTrue(VlessRules.choiceLocked(tunnelUp = true, connecting = false, screenIdle = true))
        // The main screen's own connect, before the tracker shows it.
        assertTrue(VlessRules.choiceLocked(tunnelUp = false, connecting = true, screenIdle = true))
        // A connect from the tile, or a teardown: the screens are not idle.
        assertTrue(VlessRules.choiceLocked(tunnelUp = false, connecting = false, screenIdle = false))
    }

    @Test
    fun `a server is switched live in a settled VLESS session, kept when nothing runs`() {
        val vless = VlessRules.Protocol.VLESS
        val wg = VlessRules.Protocol.WHITELISTS
        val live = VlessRules.ServerChange.LIVE
        val store = VlessRules.ServerChange.STORE
        val locked = VlessRules.ServerChange.LOCKED
        assertEquals(store, VlessRules.serverChange(null, vlessProven = false, connecting = false, screenIdle = true))
        // Up and proven: whatever the screen shows, a dead server included.
        for (idle in listOf(false, true))
            assertEquals(live, VlessRules.serverChange(vless, vlessProven = true, connecting = false, screenIdle = idle))
        // A VLESS connect (session set, probe pending) or a switch under way.
        assertEquals(locked, VlessRules.serverChange(vless, vlessProven = false, connecting = false, screenIdle = false))
        assertEquals(locked, VlessRules.serverChange(vless, vlessProven = true, connecting = true, screenIdle = false))
        // A connect on its way with nothing up yet, a teardown, WireGuard up.
        assertEquals(locked, VlessRules.serverChange(null, vlessProven = false, connecting = true, screenIdle = true))
        assertEquals(locked, VlessRules.serverChange(null, vlessProven = false, connecting = false, screenIdle = false))
        assertEquals(locked, VlessRules.serverChange(wg, vlessProven = false, connecting = false, screenIdle = false))
    }

    @Test
    fun `the routing profile - off, then as Happ unless merged`() {
        // The default since 2026-12-13: as Happ, never refused (nothing of it goes into the config).
        for (refused in listOf(false, true))
            assertEquals(VlessRules.RoutingUse.AS_HAPP, VlessRules.routingUse(debugRouting = true, merge = false, refused = refused))
        // xrayroute=merge: merged, unless Xray refused it before.
        assertEquals(VlessRules.RoutingUse.MERGE, VlessRules.routingUse(debugRouting = true, merge = true, refused = false))
        assertEquals(VlessRules.RoutingUse.REFUSED, VlessRules.routingUse(debugRouting = true, merge = true, refused = true))
        // xrayroute=off wins.
        for (merge in listOf(false, true)) for (refused in listOf(false, true))
            assertEquals(VlessRules.RoutingUse.OFF_DEBUG, VlessRules.routingUse(debugRouting = false, merge = merge, refused = refused))
    }

    @Test
    fun `geo files are synced but with xrayroute=off`() {
        // The server's own rules read them.
        assertTrue(VlessRules.routingWanted(debugRouting = true))
        assertFalse(VlessRules.routingWanted(debugRouting = false))
    }

    @Test
    fun `stored values read back, anything else is none`() {
        for (p in Protocol.entries) assertEquals(p, Protocol.fromPref(p.pref))
        assertNull(Protocol.fromPref(null))
        assertNull(Protocol.fromPref("standard"))
        assertNull(Protocol.fromPref("VLESS"))
    }

    private val servers = listOf("Alpha", "Bravo", "Charlie")

    @Test
    fun `the server is kept by name`() {
        assertEquals(1, VlessRules.pickServer(servers, "Bravo", null))
        // The panel reordered its list: the same server, at its new place.
        assertEquals(0, VlessRules.pickServer(listOf("Bravo", "Alpha", "Charlie"), "Bravo", null))
        // Two of a name: the first.
        assertEquals(1, VlessRules.pickServer(listOf("Alpha", "Bravo", "Bravo"), "Bravo", null))
    }

    @Test
    fun `none chosen or the chosen one gone, the first`() {
        assertEquals(0, VlessRules.pickServer(servers, null, null))
        assertEquals(0, VlessRules.pickServer(servers, "Delta", null))
        assertEquals(0, VlessRules.pickServer(servers, "bravo", null))
        assertEquals(0, VlessRules.pickServer(emptyList(), "Bravo", null))
    }

    @Test
    fun `a debug index wins, as it is`() {
        assertEquals(2, VlessRules.pickServer(servers, "Bravo", 2))
        assertEquals(0, VlessRules.pickServer(servers, "Bravo", 0))
        // Out of range stays out of range: native refuses it, no other server runs unasked.
        assertEquals(7, VlessRules.pickServer(servers, "Bravo", 7))
    }

    @Test
    fun `the API's subscription URL is optional and https only`() {
        fun of(json: String) = ApiClient.subscriptionUrlOf(JSONObject(json))
        assertEquals(url, of("""{"subscription_url":"$url"}"""))
        assertEquals(url, of("""{"subscription_url":" $url "}"""))
        assertNull(of("""{}"""))
        assertNull(of("""{"subscription_url":null}"""))
        assertNull(of("""{"subscription_url":""}"""))
        assertNull(of("""{"subscription_url":"http://panel.example/sub/1"}"""))
        assertNull(of("""{"subscription_url":"vless://panel.example"}"""))
        assertNull(of("""{"subscription_url":42}"""))
    }

    @Test
    fun `the bot sends the subscription as subscription_page`() {
        fun of(json: String) = ApiClient.subscriptionUrlOf(JSONObject(json))
        val page = "https://shadowgate.online/AbCdEf123456789012"
        assertEquals(page, of("""{"subscription_page":"$page"}"""))
        assertEquals(page, of("""{"subscription_page":" $page "}"""))
        // Left out when the user has no live subscription: no VLESS then.
        assertNull(of("""{"subscription_expires_at":"2027-01-15T18:30:00Z"}"""))
        assertNull(of("""{"subscription_page":null}"""))
        assertNull(of("""{"subscription_page":"http://shadowgate.online/AbCdEf"}"""))
        // The old name first when both come; a bad old one does not hide the new.
        assertEquals(url, of("""{"subscription_url":"$url","subscription_page":"$page"}"""))
        assertEquals(page, of("""{"subscription_url":"","subscription_page":"$page"}"""))
    }
}
