/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import java.security.MessageDigest

/**
 * Which device id the subscription request sends as `x-hwid` ([XraySubscription.deviceId]).
 * Pure, so a JVM test pins the order; the Android side only reads its inputs.
 *
 * WHY not a random id per install (2026-12-11, the user: "сделай hwid устойчивым
 * к переустановке"): the Remnawave panel counts every distinct `x-hwid` as one
 * of the user's device slots (its HWID limit). An id generated per install comes
 * out new after a reinstall or "clear data", takes another slot, and the old one
 * stays taken in the panel until someone removes it there.
 *
 * So the id comes from `Settings.Secure.ANDROID_ID`. Since Android 8 (API 26)
 * that value is scoped to (app signing key, user, device): it stays the same
 * across an uninstall and reinstall of an app signed with the same key, and
 * changes on a factory reset or when the signing key changes. Below API 26
 * (minSdk is 24) it is one value per device and user, shared by every app.
 * Consequence: our debug, release and side copies, signed with different keys,
 * each get their own id (each takes a slot if it fetches); two package names
 * signed with the same key share one — the same device, which is right.
 *
 * The raw ANDROID_ID is never sent: the id is the first 16 lowercase hex
 * characters of SHA-256 over [DERIVATION_PREFIX] + ANDROID_ID, so it cannot be
 * matched with what other vendors' SDKs see (below API 26 they all see the same
 * ANDROID_ID), and it keeps the format the panel already accepted live: 16 hex.
 *
 * When ANDROID_ID is of no use ([usableAndroidId]) the id is the random one of
 * before: generated once, kept in encrypted preferences. No released build has
 * shipped the random id (VLESS lives only on feat/xray-prototype), so there is
 * no migration: an install of this branch that already keeps a random id moves
 * to the derived one at its next fetch (one more slot in the panel, once), and
 * the stored random id is left unused.
 */
internal object XrayDeviceId {
    /**
     * Mixed into the hash so the id is ours alone. Not a secret, but never to be
     * changed: a new prefix is a new id on every device, and a new slot for each.
     */
    const val DERIVATION_PREFIX = "wgkeybot/xray/x-hwid/v1:"

    /** The id's length in hex characters: the format the panel accepted (2026-12-11). */
    const val ID_HEX_CHARS = 16

    /**
     * The ANDROID_ID many devices shared: an Android 2.2-era bug, still seen on
     * old emulator images and some ROMs. As a device id it would put them all in
     * one slot.
     */
    const val BROKEN_ANDROID_ID = "9774d56d682e549c"

    /**
     * Shorter than this is no ANDROID_ID: it is 16 hex characters (a 64-bit
     * value; before API 26 sometimes printed without its leading zeros, and
     * fewer than 8 left is a 1 in 2^32 chance).
     */
    const val MIN_ANDROID_ID_CHARS = 8

    /** What to send, and whether [id] is a newly generated random one the caller must store before sending it. */
    class Choice(val id: String, val storeRandom: Boolean) {
        override fun equals(other: Any?) = other is Choice && other.id == id && other.storeRandom == storeRandom
        override fun hashCode() = id.hashCode() * 31 + storeRandom.hashCode()

        // The id names the device on the panel: never printed.
        override fun toString() = "Choice(id=<hidden>, storeRandom=$storeRandom)"
    }

    /**
     * The id, in this order: the debug override ([override], `xrayhwid=` in
     * `files/ab.txt`, already checked by [XrayOverrides]); the one derived from
     * [androidId] when it is usable; the random id kept from before ([stored]);
     * a new one from [generate], which the caller stores ([Choice.storeRandom]).
     * [stored] and [generate] are asked only when reached: reading the encrypted
     * preferences costs a Keystore call.
     */
    fun choose(override: String?, androidId: String?, stored: () -> String?, generate: () -> String): Choice {
        if (!override.isNullOrEmpty()) return Choice(override, storeRandom = false)
        derive(androidId)?.let { return Choice(it, storeRandom = false) }
        stored()?.takeIf { it.isNotEmpty() }?.let { return Choice(it, storeRandom = false) }
        return Choice(generate(), storeRandom = true)
    }

    /** The id derived from [androidId], or null when it is not usable. */
    fun derive(androidId: String?): String? {
        val usable = usableAndroidId(androidId) ?: return null
        return MessageDigest.getInstance("SHA-256")
            .digest((DERIVATION_PREFIX + usable).toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
            .take(ID_HEX_CHARS)
    }

    /**
     * [androidId] trimmed and lowercased if it can tell this device from others:
     * not null or blank, at least [MIN_ANDROID_ID_CHARS] long, not
     * [BROKEN_ANDROID_ID], and not one character repeated ("0000…", which some
     * ROMs and emulators report: every such device would share one id).
     */
    fun usableAndroidId(androidId: String?): String? {
        val v = androidId?.trim()?.lowercase() ?: return null
        if (v.length < MIN_ANDROID_ID_CHARS) return null
        if (v == BROKEN_ANDROID_ID) return null
        if (v.all { it == v[0] }) return null
        return v
    }
}
