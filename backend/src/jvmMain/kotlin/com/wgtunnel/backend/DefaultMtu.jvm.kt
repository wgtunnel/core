package com.wgtunnel.backend

import com.wgtunnel.backend.network.NetworkMonitorBridge
import com.wgtunnel.parser.MultihopMtu
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.map

internal actual fun defaultTunnelMtu(): Int = MultihopMtu.autoMtu(underlayLinkMtu())

internal actual fun underlayLinkMtu(): Int? =
    NetworkMonitorBridge.info.value.mtu.takeIf { it > 0 }
        ?: runCatching { NetworkMonitorBridge.current().mtu }.getOrNull()?.takeIf { it > 0 }

// Only real readings as losing the network says nothing about the next one's MTU.
internal actual fun underlayLinkMtuUpdates(): Flow<Int> =
    NetworkMonitorBridge.info.map { it.mtu }.filter { it > 0 }.distinctUntilChanged()
