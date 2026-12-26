package com.wgtunnel.backend.model

/**
 * Android only. Desktop's firewall has no interface to configure. Local networks are set with
 * Backend.setAllowedLocalNetworks on both platforms.
 */
data class KillSwitchConfig(val metered: Boolean, val dualStack: Boolean)
