package com.wgtunnel.backend

import com.wgtunnel.parser.MultihopMtu
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow

// Android doesn't expose the underlying network's MTU reliably, so we use the IPv6 minimum,
// which fits any path.
internal actual fun defaultTunnelMtu(): Int = MultihopMtu.DEFAULT_MTU

internal actual fun underlayLinkMtu(): Int? = null

internal actual fun underlayLinkMtuUpdates(): Flow<Int> = emptyFlow()
