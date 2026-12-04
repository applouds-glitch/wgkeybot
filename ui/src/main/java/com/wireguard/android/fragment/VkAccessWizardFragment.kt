/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.fragment

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.os.bundleOf
import androidx.fragment.app.DialogFragment
import androidx.fragment.app.setFragmentResult
import com.wireguard.android.R
import com.wireguard.android.turn.CredentialSource

/**
 * The one-time choice of where access to VK calls comes from ([CredentialSource]):
 * why the app needs a VK account at all, the user's own one — recommended, with
 * its risks and the advice not to use the main account — or our server. Shown by
 * the main screen once a configuration is loaded and nothing is chosen yet; the
 * choice can be changed in Settings at any time. Like [SplitTunnelWizardFragment],
 * it only reports the choice ([setFragmentResult]); the host stores it and opens
 * the VK sign-in.
 */
class VkAccessWizardFragment : DialogFragment() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setStyle(STYLE_NORMAL, R.style.Theme_WGKeyBot_FullScreen)
    }

    override fun onStart() {
        super.onStart()
        dialog?.window?.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
    }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        val root = inflater.inflate(R.layout.vk_access_wizard_fragment, container, false)
        root.findViewById<View>(R.id.vk_access_card_account).setOnClickListener { deliver(CredentialSource.Source.ACCOUNT.id) }
        root.findViewById<View>(R.id.vk_access_card_server).setOnClickListener { deliver(CredentialSource.Source.SERVER.id) }
        root.findViewById<View>(R.id.vk_access_btn_later).setOnClickListener { deliver(null) }
        // On a TV the remote starts on the recommended choice.
        root.findViewById<View>(R.id.vk_access_card_account).requestFocus()
        return root
    }

    private fun deliver(source: String?) {
        setFragmentResult(REQUEST, bundleOf(KEY_SOURCE to source))
        dismissAllowingStateLoss()
    }

    companion object {
        const val REQUEST = "vk_access_wizard_request"

        /** A [CredentialSource.Source.id], or null for "decide later". */
        const val KEY_SOURCE = "source"
    }
}
