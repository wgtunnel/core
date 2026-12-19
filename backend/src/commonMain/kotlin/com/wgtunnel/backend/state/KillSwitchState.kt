package com.wgtunnel.backend.state

import com.wgtunnel.backend.model.KillSwitchConfig

data class KillSwitchState(val config: KillSwitchConfig? = null) {
    val enabled: Boolean
        get() = config != null
}
