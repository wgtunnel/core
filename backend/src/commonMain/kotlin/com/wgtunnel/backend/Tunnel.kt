package com.wgtunnel.backend

import com.wgtunnel.backend.model.split.AppSplit

interface Tunnel {
    val id: Int
    val name: String
    val isMetered: Boolean
    val scriptsEnabled: Boolean

    /**
     * Android installs the strict split-tunnel filter when this is true. Desktop leaves it false.
     */
    val strictSplitTunnel: Boolean
        get() = false

    /** Desktop per-app split tunneling rules. Android splits apps from the config instead. */
    val appSplit: AppSplit?
        get() = null

    val ipStrategy: IpStrategy

    /** A multihop entry tunnel's own IP strategy, for its peers. Defaults to [ipStrategy]. */
    val entryIpStrategy: IpStrategy
        get() = ipStrategy

    /** Whether a multihop entry tunnel's own dynamic DNS recovery is on. */
    val entryDynamicDnsRecovery: Boolean
        get() = false

    val features: Set<Feature>

    fun updateState(state: State)

    sealed interface State {
        sealed class Up : State {
            data object Healthy : Up()

            data object HandshakeFailure : Up()
        }

        data object Down : State

        data object Starting : State

        data object Stopping : State

        companion object {
            fun fromNative(code: Int): State? {
                return when (code) {
                    0 -> Up.Healthy
                    1 -> Up.HandshakeFailure
                    99 -> Down
                    else -> null
                }
            }
        }

        fun toNativeCode(): Int {
            return when (this) {
                is Up.Healthy -> 0
                is Up.HandshakeFailure -> 1
                is Down -> 99
                is Starting,
                is Stopping -> -1
            }
        }
    }

    sealed interface IpStrategy {
        data object Ipv4Only : IpStrategy

        data class PreferIpv6(val recoveryEnabled: Boolean = true) : IpStrategy
    }

    sealed interface Feature {

        data class ActiveConfigMonitor(val intervalSeconds: Int = 3) : Feature

        /**
         * All recovery behaviour for this tunnel.
         *
         * @param seamlessRecovery full tunnel bounce after sustained HandshakeFailure, maintaining
         *   the current config and skipping deep device idle / Doze to prevent false positives
         *   (screen-off is allowed so background traffic can recover). Episodes arm only on
         *   HandshakeFailure (not Starting) and stay active until Healthy so bounce Down/Starting
         *   does not reset the retry budget.
         * @param dynamicDnsRecovery performs a fresh resolve bypassing the tunnel and updating the
         *   peers
         * @param ipv6Recovery based on IPStrategy settings. While Healthy, tries IPv6 endpoints
         *   once per network (including after an IPv4 fallback on that network). A failed try is
         *   not repeated until the network changes.
         * @param ipv4Fallback runs once per network when the tunnel is unhealthy and peers are on
         *   IPv6, forcing a switch to IPv4 endpoints.
         * @param ipv6Fallback runs once per failure episode when IPv4 peers still fail after the
         *   IPv4 attempts, trying their AAAA records and restoring IPv4 if IPv6 does not answer.
         * @param bounceDelaySeconds wait after HandshakeFailure before a full bounce.
         */
        data class Recovery(
            val seamlessRecovery: Boolean,
            val dynamicDnsRecovery: Boolean,
            internal val ipv4Fallback: Boolean = false,
            internal val ipv6Recovery: Boolean = false,
            internal val ipv6Fallback: Boolean = false,
            val bounceDelaySeconds: Int = 30,
        ) : Feature
    }
}
