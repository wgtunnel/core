package com.wgtunnel.backend.model

import com.wgtunnel.parser.Config

sealed class BackendMode {
    abstract val config: Config

    abstract fun withConfig(config: Config): BackendMode

    data class Vpn(override val config: Config) : BackendMode() {
        override fun withConfig(config: Config) = copy(config = config)
    }

    data class Proxy(override val config: Config, val proxyConfig: ProxyConfig) : BackendMode() {
        override fun withConfig(config: Config) = copy(config = config)
    }
}
