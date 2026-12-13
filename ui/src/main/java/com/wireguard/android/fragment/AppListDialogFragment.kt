/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.fragment

import android.Manifest
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PackageManager.PackageInfoFlags
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.databinding.Observable
import androidx.fragment.app.DialogFragment
import androidx.fragment.app.setFragmentResult
import androidx.lifecycle.lifecycleScope
import com.google.android.material.tabs.TabLayout
import com.wireguard.android.BR
import com.wireguard.android.R
import com.wireguard.android.databinding.AppListDialogFragmentBinding
import com.wireguard.android.databinding.ObservableKeyedArrayList
import com.wireguard.android.model.ApplicationData
import com.wireguard.android.util.ErrorMessages
import com.wireguard.android.util.VpnSeekingApps
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class AppListDialogFragment : DialogFragment() {
    private val appData = ObservableKeyedArrayList<String, ApplicationData>()
    private var currentlySelectedApps = emptyList<String>()
    private var initiallyExcluded = false
    private var wizardStart = false
    private var binding: AppListDialogFragmentBinding? = null
    private val allAppData = mutableListOf<ApplicationData>()
    private var showSystemApps = false
    private var lastQuery = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setStyle(STYLE_NORMAL, R.style.Theme_WGKeyBot_FullScreen)
        currentlySelectedApps = (arguments?.getStringArrayList(KEY_SELECTED_APPS) ?: emptyList())
        initiallyExcluded = arguments?.getBoolean(KEY_IS_EXCLUDED) ?: false
        wizardStart = arguments?.getBoolean(KEY_WIZARD_START) ?: false
    }

    override fun onStart() {
        super.onStart()
        dialog?.window?.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
    }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        val b = AppListDialogFragmentBinding.inflate(inflater, container, false)
        binding = b
        b.appData = appData

        b.tabs.selectTab(b.tabs.getTabAt(if (initiallyExcluded) 0 else 1))
        updateInfoBanner()

        b.tabs.addOnTabSelectedListener(object : TabLayout.OnTabSelectedListener {
            override fun onTabReselected(tab: TabLayout.Tab?) = Unit
            override fun onTabUnselected(tab: TabLayout.Tab?) = Unit
            override fun onTabSelected(tab: TabLayout.Tab?) {
                updateInfoBanner()
                updateButtons()
            }
        })

        b.searchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                lastQuery = s?.toString() ?: ""
                applyFilter()
                updateButtons()
            }
        })

        b.showSystemAppsCheckbox.setOnCheckedChangeListener { _, isChecked ->
            showSystemApps = isChecked
            applyFilter()
            updateButtons()
        }

        b.btnBack.setOnClickListener { dismissAllowingStateLoss() }

        b.btnFilter.setOnClickListener {
            val row = b.systemAppsRow
            val divider = b.systemAppsDivider
            if (row.visibility == View.GONE) {
                row.visibility = View.VISIBLE
                divider.visibility = View.VISIBLE
            } else {
                row.visibility = View.GONE
                divider.visibility = View.GONE
                if (showSystemApps) {
                    showSystemApps = false
                    b.showSystemAppsCheckbox.isChecked = false
                    applyFilter()
                    updateButtons()
                }
            }
        }

        b.btnToggleAll.setOnClickListener {
            val selectAll = allAppData.none { it.isSelected }
            allAppData.forEach { it.isSelected = selectAll }
            updateButtons()
        }

        b.btnVpnApps.setOnClickListener { selectVpnSeekingApps() }

        b.btnCancel.setOnClickListener { dismissAllowingStateLoss() }
        b.btnApply.setOnClickListener { setSelectionAndDismiss() }

        loadData()
        return b.root
    }

    override fun onDestroyView() {
        super.onDestroyView()
        binding = null
    }

    private fun loadData() {
        val activity = activity ?: return
        val pm = activity.packageManager
        lifecycleScope.launch(Dispatchers.Default) {
            try {
                val applicationData: MutableList<ApplicationData> = ArrayList()
                // The first-launch wizard's tab opens on the apps it preselects, ticked
                // only where installed (VpnSeekingApps.wizardStart); otherwise the saved list.
                var startSelection: Collection<String> = currentlySelectedApps
                withContext(Dispatchers.IO) {
                    val packageInfos = getPackagesHoldingPermissions(pm, arrayOf(Manifest.permission.INTERNET))
                    if (wizardStart) {
                        startSelection = VpnSeekingApps.wizardStart(
                            initiallyExcluded,
                            packageInfos.map { it.packageName }.filter { it != activity.packageName },
                        )
                    }
                    packageInfos.forEach {
                        val packageName = it.packageName
                        // Our own app must always route through the tunnel (config
                        // refresh); don't let the user exclude it via split tunneling.
                        if (packageName == activity.packageName) return@forEach
                        val appInfo = it.applicationInfo ?: return@forEach
                        val isSystem = (appInfo.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0 &&
                                (appInfo.flags and android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                        val data = ApplicationData(
                            appInfo.loadIcon(pm), appInfo.loadLabel(pm).toString(),
                            packageName, startSelection.contains(packageName), isSystem
                        )
                        applicationData.add(data)
                        data.addOnPropertyChangedCallback(object : Observable.OnPropertyChangedCallback() {
                            override fun onPropertyChanged(sender: Observable?, propertyId: Int) {
                                if (propertyId == BR.selected) updateButtons()
                            }
                        })
                    }
                }
                applicationData.sortWith(
                    compareByDescending<ApplicationData> { it.isSelected }
                        .thenBy(String.CASE_INSENSITIVE_ORDER) { it.name }
                )
                withContext(Dispatchers.Main.immediate) {
                    allAppData.clear()
                    allAppData.addAll(applicationData)
                    if (wizardStart) revealSystemApps(startSelection.toSet())
                    applyFilter()
                    updateButtons()
                }
            } catch (e: Throwable) {
                withContext(Dispatchers.Main.immediate) {
                    val error = ErrorMessages[e]
                    val message = activity.getString(R.string.error_fetching_apps, error)
                    Toast.makeText(activity, message, Toast.LENGTH_LONG).show()
                    dismissAllowingStateLoss()
                }
            }
        }
    }

    private fun getPackagesHoldingPermissions(pm: PackageManager, permissions: Array<String>): List<PackageInfo> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackagesHoldingPermissions(permissions, PackageInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackagesHoldingPermissions(permissions, 0)
        }
    }

    private fun applyFilter() {
        val q = lastQuery.trim().lowercase()
        appData.clear()
        appData.addAll(allAppData.filter { app ->
            (showSystemApps || !app.isSystem) &&
                    (q.isEmpty() || app.name.lowercase().contains(q) || app.packageName.lowercase().contains(q))
        })
    }

    private fun updateInfoBanner() {
        val b = binding ?: return
        val tabPos = b.tabs.selectedTabPosition
        b.infoText.text = getString(
            if (tabPos == 0) R.string.wgk_split_exclude_hint else R.string.wgk_split_include_hint
        )
        // Exclude tab only: in the Include tab these apps are outside the VPN by
        // being unselected, and a selection made there is left as it is.
        b.vpnAppsGroup.visibility = if (tabPos == 0) View.VISIBLE else View.GONE
    }

    /**
     * The preset of apps that look for a VPN (2026-12-12, the user): ticks the ones
     * the screen lists, adds to the selection, removes nothing; Apply still saves.
     */
    private fun selectVpnSeekingApps() {
        val b = binding ?: return
        // Still loading: nothing listed yet to match against.
        if (allAppData.isEmpty()) return
        val outcome = VpnSeekingApps.addTo(
            listed = allAppData.map { it.packageName },
            selected = allAppData.filter { it.isSelected }.map { it.packageName },
        )
        val added = outcome.added.toSet()
        allAppData.forEach { if (it.packageName in added) it.isSelected = true }
        revealSystemApps(added)
        updateButtons()
        val message = when (outcome.result) {
            VpnSeekingApps.Result.ADDED -> getString(R.string.wgk_split_vpn_apps_added, outcome.added.size)
            VpnSeekingApps.Result.ALREADY_SELECTED ->
                getString(R.string.wgk_split_vpn_apps_already, outcome.alreadySelected)
            VpnSeekingApps.Result.NONE_INSTALLED -> getString(R.string.wgk_split_vpn_apps_none)
        }
        Toast.makeText(requireContext(), message, Toast.LENGTH_SHORT).show()
    }

    private fun updateButtons() {
        val b = binding ?: return
        val numSelected = allAppData.count { it.isSelected }
        val total = allAppData.size

        b.subtitleText.text = if (total > 0)
            getString(R.string.wgk_split_selected_of, numSelected, total)
        else
            ""

        b.btnApply.text = if (numSelected == 0)
            getString(R.string.wgk_split_apply)
        else
            getString(R.string.wgk_split_apply_n, numSelected)
    }

    /**
     * A preinstalled app (Gosuslugi, Mir Pay on phones sold in Russia) may be a system
     * app the list hides by default. Show them when a preset ticked one, so every tick
     * the preset made is one the user can see and untick.
     */
    private fun revealSystemApps(ticked: Set<String>) {
        val b = binding ?: return
        if (showSystemApps || allAppData.none { it.isSystem && it.packageName in ticked }) return
        b.systemAppsRow.visibility = View.VISIBLE
        b.systemAppsDivider.visibility = View.VISIBLE
        // Its listener sets showSystemApps and filters the list again.
        b.showSystemAppsCheckbox.isChecked = true
    }

    private fun setSelectionAndDismiss() {
        val b = binding ?: return
        val selectedApps = allAppData.filter { it.isSelected }.map { it.packageName }
        setFragmentResult(
            REQUEST_SELECTION,
            Bundle().apply {
                putStringArray(KEY_SELECTED_APPS, selectedApps.toTypedArray())
                putBoolean(KEY_IS_EXCLUDED, b.tabs.selectedTabPosition == 0)
            }
        )
        dismiss()
    }

    companion object {
        const val KEY_SELECTED_APPS = "selected_apps"
        const val KEY_IS_EXCLUDED = "is_excluded"
        const val REQUEST_SELECTION = "request_selection"
        private const val KEY_WIZARD_START = "wizard_start"

        /**
         * @param wizardStart opened from the first-launch wizard: [selectedApps] is
         *   ignored and the tab starts from [VpnSeekingApps.wizardStart].
         */
        fun newInstance(
            selectedApps: ArrayList<String?>?,
            isExcluded: Boolean,
            wizardStart: Boolean = false,
        ): AppListDialogFragment {
            val extras = Bundle()
            extras.putStringArrayList(KEY_SELECTED_APPS, selectedApps)
            extras.putBoolean(KEY_IS_EXCLUDED, isExcluded)
            extras.putBoolean(KEY_WIZARD_START, wizardStart)
            val fragment = AppListDialogFragment()
            fragment.arguments = extras
            return fragment
        }
    }
}
