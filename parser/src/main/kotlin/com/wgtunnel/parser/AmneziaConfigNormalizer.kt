package com.wgtunnel.parser

object AmneziaConfigNormalizer {

    /**
     * If the config uses any Amnezia mimic fields (I1–I5), ensure the required base Amnezia 2.0
     * parameters are present. This helps make Amnezia 1.5 configs 2.0 compatible.
     */
    fun ensureAmneziaCompatibility(config: Config): Config {
        val iface = config.`interface`

        val hasAnyMimic =
            listOf(iface.i1, iface.i2, iface.i3, iface.i4, iface.i5).any { !it.isNullOrBlank() }

        if (!hasAnyMimic) return config

        return config.copy(`interface` = iface.withAmneziaBase())
    }
}
