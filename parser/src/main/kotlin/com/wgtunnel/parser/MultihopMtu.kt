package com.wgtunnel.parser

object MultihopMtu {
    const val DEFAULT_MTU = 1280
    const val MAX_ENTRY_MTU = 1500
    const val MIN_EXIT_MTU = 576

    /** IPv6 needs a link MTU of at least 1280. */
    const val IPV6_MIN_MTU = 1280

    /** What the entry adds around each exit packet: IPv4 (20) + UDP (8) + WireGuard (32). */
    const val WG_OVERHEAD_IPV4 = 60

    /** The same over IPv6 (40). */
    const val WG_OVERHEAD_IPV6 = 80

    // Default MTU used by other apps, also our cap for detected network MTU
    const val AUTO_MAX_MTU = 1420

    /**
     * The MTU for a tunnel that doesn't set one, sized from the network it runs over. Ranged to
     * [MIN_EXIT_MTU] and at most [AUTO_MAX_MTU]. An unknown link gets [AUTO_MAX_MTU]. A tunnel with
     * an IPv6 address also needs [IPV6_MIN_MTU], see [singleHopAutoMtu].
     */
    fun autoMtu(linkMtu: Int?): Int =
        linkMtu
            ?.takeIf { it > 0 }
            ?.let { (it - WG_OVERHEAD_IPV6).coerceIn(MIN_EXIT_MTU, AUTO_MAX_MTU) } ?: AUTO_MAX_MTU

    /** [autoMtu] for [config], kept at [IPV6_MIN_MTU] or more when it has an IPv6 address. */
    fun singleHopAutoMtu(config: Config, linkMtu: Int?): Int {
        val mtu = autoMtu(linkMtu)
        return if (mtu < IPV6_MIN_MTU && config.`interface`.hasIpv6Address) IPV6_MIN_MTU else mtu
    }

    /**
     * MTUs to run with. [adjustments] explains every value that differs from what the configs ask
     * for, so callers can log why.
     */
    data class Result(val exit: Config, val entry: Config?, val adjustments: List<String>)

    /**
     * Multihop wraps the exit hop's packets inside the entry hop's tunnel, so the entry must carry
     * a full exit packet plus its overhead.
     * - Entry MTU on auto: the entry grows to fit the exit, capped to [MAX_ENTRY_MTU] and, when
     *   [linkMtu] is known, to what the network carries (its MTU minus the IPv6 overhead). The exit
     *   shrinks to fit under that cap.
     * - Entry MTU set: the exit shrinks to fit inside it, since some entry providers can't carry
     *   larger packets. An exit with an IPv6 address stops at [IPV6_MIN_MTU] and the entry grows to
     *   fit it instead: fragmenting inside the entry is no fallback, as providers such as
     *   Cloudflare WARP drop the fragments.
     *
     * A configured MTU below [IPV6_MIN_MTU] on a tunnel with an IPv6 address is raised to it.
     * Android, Linux and Windows refuse such a tunnel, and macOS runs it with IPv6 dropping the
     * full-size packets every IPv6 link must carry. Single hop only gets this, plus
     * [singleHopDefault] when it sets no MTU. Multihop sizes both hops itself.
     */
    fun balance(
        exit: Config,
        entry: Config?,
        singleHopDefault: Int? = null,
        linkMtu: Int? = null,
    ): Result {
        val adjustments = mutableListOf<String>()

        fun floor(config: Config, mtu: Int, label: String): Int {
            if (mtu >= IPV6_MIN_MTU || !config.`interface`.hasIpv6Address) {
                return mtu
            }
            adjustments += "$label $mtu raised to $IPV6_MIN_MTU: IPv6 needs at least $IPV6_MIN_MTU"
            return IPV6_MIN_MTU
        }

        val requestedExit = exit.`interface`.mtu?.takeIf { it > 0 }
        if (entry == null) {
            if (requestedExit != null) {
                return Result(exit.withMtu(floor(exit, requestedExit, "MTU")), null, adjustments)
            }
            val default =
                singleHopDefault?.takeIf { it > 0 } ?: return Result(exit, null, adjustments)
            val mtu = floor(exit, default, "default MTU")
            adjustments += "MTU not set, using $mtu"
            return Result(exit.withMtu(mtu), null, adjustments)
        }

        var exitMtu = floor(exit, requestedExit ?: DEFAULT_MTU, "exit MTU")
        val overhead = exitOverhead(exit)
        val requestedEntry = entry.`interface`.mtu?.takeIf { it > 0 }
        var entryMtu: Int
        if (requestedEntry != null) {
            entryMtu = floor(entry, requestedEntry, "entry MTU")
            if (exitMtu + overhead > entryMtu) {
                val smallest = if (exit.`interface`.hasIpv6Address) IPV6_MIN_MTU else MIN_EXIT_MTU
                val fitted = (entryMtu - overhead).coerceAtLeast(minOf(smallest, exitMtu))
                if (fitted < exitMtu) {
                    adjustments +=
                        "exit MTU $exitMtu lowered to $fitted to fit the entry tunnel's MTU $entryMtu"
                    exitMtu = fitted
                }
                if (exitMtu + overhead > entryMtu) {
                    adjustments +=
                        "entry MTU $entryMtu raised to ${exitMtu + overhead}: the exit carries " +
                            "IPv6, which needs at least $IPV6_MIN_MTU"
                    entryMtu = exitMtu + overhead
                }
            }
        } else {
            val networkCap = linkMtu?.takeIf { it > 0 }?.let { it - WG_OVERHEAD_IPV6 }
            val cap = minOf(MAX_ENTRY_MTU, networkCap ?: MAX_ENTRY_MTU)
            val capLabel = if (cap < MAX_ENTRY_MTU) "the network's $linkMtu" else "a $cap entry"
            if (exitMtu + overhead > cap) {
                val smallest = if (exit.`interface`.hasIpv6Address) IPV6_MIN_MTU else MIN_EXIT_MTU
                val fitted = (cap - overhead).coerceAtLeast(minOf(smallest, exitMtu))
                if (fitted < exitMtu) {
                    adjustments += "exit MTU $exitMtu lowered to $fitted to fit $capLabel"
                    exitMtu = fitted
                }
            }
            entryMtu = floor(entry, exitMtu + overhead, "entry MTU")
            if (entryMtu > cap) {
                adjustments +=
                    "entry MTU $entryMtu is above what $capLabel carries ($cap): IPv6 needs " +
                        "at least $IPV6_MIN_MTU, so its packets may fragment"
            }
        }

        return Result(exit.withMtu(exitMtu), entry.withMtu(entryMtu), adjustments)
    }

    /**
     * Encapsulation the entry adds per exit packet. The exit endpoint's family is only certain for
     * a literal address here as a hostname is resolved later and may come back as IPv6.
     */
    private fun exitOverhead(exit: Config): Int =
        if (exit.peers.isNotEmpty() && exit.peers.all { it.endpoint?.isIpv4Literal() == true }) {
            WG_OVERHEAD_IPV4
        } else {
            WG_OVERHEAD_IPV6
        }

    private fun Config.withMtu(mtu: Int): Config =
        if (`interface`.mtu == mtu) this else copy(`interface` = `interface`.copy(mtu = mtu))

    private val IPV4_ENDPOINT = Regex("""^\d{1,3}(\.\d{1,3}){3}:\d+$""")

    private fun String.isIpv4Literal(): Boolean = IPV4_ENDPOINT.matches(trim())
}
