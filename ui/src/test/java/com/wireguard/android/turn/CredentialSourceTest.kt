package com.wireguard.android.turn

import com.wireguard.android.fragment.TunnelFailure
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CredentialSourceTest {
    @Test
    fun `the stored id reads back, anything else is no choice`() {
        assertEquals(CredentialSource.Source.ACCOUNT, CredentialSource.parse("account"))
        assertEquals(CredentialSource.Source.SERVER, CredentialSource.parse("server"))
        for (bad in listOf(null, "", "Server", "vk")) assertNull(bad.toString(), CredentialSource.parse(bad))
    }

    @Test
    fun `before a choice a start goes on with the VK account, as before the choice existed`() {
        assertEquals(CredentialSource.Source.ACCOUNT, CredentialSource.effective(null))
        assertEquals(CredentialSource.Source.SERVER, CredentialSource.effective(CredentialSource.Source.SERVER))
    }

    @Test
    fun `native hears server or vk`() {
        // wgSetCredsSource takes "server"; anything else is VK (server_creds.go).
        assertEquals("server", CredentialSource.nativeName(CredentialSource.Source.SERVER))
        assertEquals("vk", CredentialSource.nativeName(CredentialSource.Source.ACCOUNT))
    }

    @Test
    fun `a server refusal mid-session is told apart from a call needing an account`() {
        assertEquals(
            TunnelFailure.ServerRefused,
            TunnelFailure.fromTurnReason("SERVER_CREDS_UNAUTHORIZED: HTTP 401 \"subscription expired\""),
        )
        assertEquals(TunnelFailure.CallRequiresAuth, TunnelFailure.fromTurnReason("CALL_REQUIRES_AUTH: 960"))
        // An empty mint is waited out natively, never reported as a give-up; if it
        // were, it is a credential failure like any other.
        assertNull(TunnelFailure.fromTurnReason("SERVER_CREDS_UNAVAILABLE: HTTP 503"))
    }
}
