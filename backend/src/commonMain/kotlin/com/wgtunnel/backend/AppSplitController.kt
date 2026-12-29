package com.wgtunnel.backend

import co.touchlab.kermit.Logger
import com.wgtunnel.backend.model.split.AppSplit

/**
 * Decides which tunnel's [AppSplit] the host enforces. Rules are host-wide, so with more than one
 * VPN tunnel up the most recently started one wins.
 *
 * With no VPN tunnel up the last rules stay while the kill switch is on, so they're in place the
 * moment a tunnel comes back. Otherwise they're cleared. While the kill switch is on, apps the
 * rules would bypass reach only the local networks it allows: a bypass never becomes a leak.
 */
internal class AppSplitController(private val apply: (AppSplit?) -> Boolean = ::applyAppSplit) {
    private val log = Logger.withTag("AppSplit")

    private var applied: AppSplit? = null

    /**
     * @param vpnTunnels the active VPN-path tunnels' rules with the order they were started in
     *   (larger is newer, unchanged by an engine restart), null rules for a tunnel without app
     *   split
     * @return whether the rules this calls for are in force: false when applying them failed.
     */
    fun sync(vpnTunnels: List<Pair<Long, AppSplit?>>, killSwitchEnabled: Boolean): Boolean {
        val target =
            when {
                vpnTunnels.isNotEmpty() -> vpnTunnels.maxBy { it.first }.second
                killSwitchEnabled -> applied
                else -> null
            }
        if (target == applied) return true
        if (apply(target)) {
            log.i {
                target?.let {
                    "Applied ${it.mode ?: "block-only"} rules: ${it.apps.size} split, " +
                        "${it.block.size} blocked"
                } ?: "Cleared rules"
            }
            applied = target
            return true
        }
        // Left unchanged so the next sync tries again
        log.w { "Failed to apply app split rules" }
        return false
    }
}
